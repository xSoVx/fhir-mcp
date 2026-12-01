import { describe, test, expect } from '@jest/globals';
import { readdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CANARY,
  CANARY_BASE64,
  CANARY_NUMERIC_ENTITIES,
  type JsonValue
} from './fixtures/canary.js';
import {
  clinician,
  expectMaskingEngineRan,
  maskViaEngine,
  maskViaGuard,
  restrictedAccessUser,
  type MaskingOutcome
} from './fixtures/masking-harness.js';

/**
 * ============================================================================
 *  GOLDEN-FILE CORPUS
 * ============================================================================
 *
 * Every resource shape that has ever surprised us, with its expected masked
 * output, replayed on every push. A detection system without one regresses
 * silently with each rule change, and no amount of unit testing substitutes
 * for it.
 *
 * Layout -- one directory per case under src/tests/golden/:
 *   case.json      what the case is, which path/user/mode to run it through,
 *                  and which leak surfaces it exercises
 *   input.json     the FHIR resource, verbatim
 *   expected.json  the masked output, plus a recorded leak status
 *
 * READ THIS BEFORE REGENERATING
 * -----------------------------
 * The corpus records NO LEAK. Every expected file has `canaryLeaks` all
 * `false`, and ANY `true` IN `canaryLeaks` IS A REGRESSION -- never a value to
 * record. Do not regenerate over a leak: fix the masking rule instead. (Earlier
 * revisions of this corpus recorded leaky behaviour on purpose; that state no
 * longer exists.)
 *
 * Every case runs through the production path: `path: guard`, `mode: safe`,
 * with the user the case names. Cases with `"expect": "denied"` assert that the
 * call is refused and that no resource is returned at all.
 *
 * A red golden case still needs a human: output changed, and someone has to
 * read the diff and say whether the change was intended. Regenerate with
 * `npm run golden:update -w @fhir-mcp/server`, then read the diff line by line
 * and confirm every `canaryLeaks` value is `false` before committing it.
 * Never regenerate in CI.
 *
 * HASH STABILITY
 * --------------
 * Hashed values are stored as the placeholder "<<HASH>>", never as a literal
 * digest, so the corpus survives any change of hashing scheme. Pseudonyms are
 * already HMAC tokens under a per-session key, which are not reproducible
 * across runs at all; a literal value could not be checked in.
 * The placeholder matches the PT_xxxxxxxxxxxx token forms (and the legacy
 * 16-hex form, kept so a regression to it is still recognised and compared).
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const GOLDEN_DIR = join(HERE, 'golden');
const UPDATE = process.env.GOLDEN_UPDATE === '1';

/**
 * Matches the current unsalted-sha256 form and the planned HMAC token form.
 *
 * EXTENDED AT LANE I with the two QUALIFIED token forms. References are now
 * rewritten in place rather than collapsed to a bare hash, so a masked
 * `subject` reads `Patient/PT_xxxxxxxxxxxx` and a fragment reads
 * `#PT_xxxxxxxxxxxx`. Both embed a token derived under a per-session random
 * key, so without these shapes every expected.json containing a reference would
 * differ on every run.
 *
 * KNOWN LIMIT, recorded because it matters for what this corpus can prove: the
 * placeholder erases token IDENTITY. `Patient/PT_aaa` and `Patient/PT_bbb`
 * both render as "<<HASH>>", so a golden file CANNOT catch one patient being
 * given two different tokens -- which is the central risk of unified
 * derivation, and is how the non-idempotence bug survived a clean-looking
 * golden diff. Token equality is asserted in phi-reidentification.test.ts
 * instead, and belongs there rather than here.
 */
const HASH_SHAPES = [
  /^[0-9a-f]{16}$/,
  /^PT_[A-Za-z0-9_-]{12}$/,
  /^[A-Z][A-Za-z]+\/PT_[A-Za-z0-9_-]{12}$/,
  /^#PT_[A-Za-z0-9_-]{12}$/
];

interface GoldenCase {
  description: string;
  path: 'guard' | 'engine';
  user: 'none' | 'clinician' | 'restricted';
  mode: string;
  /** 'denied': the call must be refused and return no resource. Default: masked. */
  expect?: 'masked' | 'denied';
  surfaces: string[];
}

function readJson<T>(file: string): T {
  return JSON.parse(readFileSync(file, 'utf8')) as T;
}

/**
 * Serialise the way the MCP tool path does.
 *
 * Load-bearing: maskingType 'remove' sets a field to `undefined` instead of
 * deleting the key (phi-masking-engine.ts:116) and relies on the caller
 * serialising it away. Comparing object graphs instead of their JSON would see
 * `undefined` keys that no real consumer ever sees.
 */
function normalise(value: unknown): JsonValue {
  return JSON.parse(JSON.stringify(value ?? null)) as JsonValue;
}

/**
 * Replace every value that looks like a pseudonym hash with "<<HASH>>", so the
 * corpus is stable across hashing-scheme changes.
 */
function placeholderiseHashes(value: JsonValue): JsonValue {
  if (typeof value === 'string') {
    return HASH_SHAPES.some((re) => re.test(value)) ? '<<HASH>>' : value;
  }
  if (Array.isArray(value)) return value.map(placeholderiseHashes);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, placeholderiseHashes(v)])
    );
  }
  return value;
}

async function runCase(name: string, def: GoldenCase, input: unknown): Promise<MaskingOutcome> {
  const user =
    def.user === 'clinician'
      ? clinician()
      : def.user === 'restricted'
        ? restrictedAccessUser()
        : undefined;

  if (def.path === 'guard') {
    return maskViaGuard(input, { user, mode: def.mode as 'safe' | 'trusted' });
  }
  return maskViaEngine(input, { user, mode: def.mode as never });
}

/** Which canary encodings survive into the output, recorded per case. */
function leakReport(masked: unknown): Record<string, boolean> {
  const blob = JSON.stringify(masked ?? null);
  return {
    plaintext: blob.includes(CANARY),
    numericEntities: blob.includes(CANARY_NUMERIC_ENTITIES),
    base64: blob.includes(CANARY_BASE64)
  };
}

const caseNames = existsSync(GOLDEN_DIR)
  ? readdirSync(GOLDEN_DIR, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort()
  : [];

describe('golden corpus', () => {
  test('the corpus is not empty', () => {
    // Guards against the corpus silently evaporating -- a directory rename or
    // a bad glob would otherwise turn every check below into zero checks, and
    // an empty suite passes.
    expect(caseNames.length).toBeGreaterThanOrEqual(8);
  });

  test('it is hermetic', () => {
    // Unlike test-basic-functionality.js -- the only test CI ran before this
    // work -- the corpus must never touch the network. Every input is a
    // checked-in JSON file; nothing here resolves a host.
    for (const name of caseNames) {
      const raw = readFileSync(join(GOLDEN_DIR, name, 'input.json'), 'utf8');
      // Reference *identifiers* like "Patient/<id>" are fine; a URL that
      // would be dereferenced is not. The only http(s) strings permitted are
      // FHIR system/canonical URIs, which are opaque identifiers, never
      // fetched.
      expect(raw).not.toMatch(/"(fullUrl|url)"\s*:\s*"https?:\/\/(?!fhir\.health\.gov\.il|loinc\.org|example\.org|www\.w3\.org)/);
    }
  });

  describe.each(caseNames)('%s', (name) => {
    const dir = join(GOLDEN_DIR, name);
    const def = readJson<GoldenCase>(join(dir, 'case.json'));
    const input = readJson<JsonValue>(join(dir, 'input.json'));
    const expectedPath = join(dir, 'expected.json');

    test(def.description.split('.')[0], async () => {
      const outcome = await runCase(name, def, input);

      if (def.expect === 'denied') {
        // An explicitly declared denial case (e.g. the anonymous caller). The
        // denial itself is the asserted behaviour, so the anti-vacuity guard
        // below does not apply -- but nothing may come back with it.
        expect(outcome.authorized).toBe(false);
        expect(outcome.maskedResource).toBeUndefined();
        const denied = { authorized: false, canaryLeaks: leakReport(outcome.maskedResource) };
        if (UPDATE) {
          writeFileSync(expectedPath, JSON.stringify(denied, null, 2) + '\n', 'utf8');
          return;
        }
        expect(existsSync(expectedPath)).toBe(true);
        expect(denied).toEqual(readJson(expectedPath));
        return;
      }

      // Anti-vacuity: a golden file recorded from a BLOCKED call would be a
      // snapshot of nothing, and would keep matching forever no matter what
      // the masking rules did. Only cases that declare `expect: "denied"` may
      // record a block.
      expectMaskingEngineRan(outcome);

      const actual = {
        masked: placeholderiseHashes(normalise(outcome.maskedResource)),
        canaryLeaks: leakReport(outcome.maskedResource)
      };

      // Any `true` in canaryLeaks is a regression, whatever the expected file
      // says: asserted outright, BEFORE anything is written, so a leak can
      // never be "recorded" by regenerating.
      expect(actual.canaryLeaks).toEqual({ plaintext: false, numericEntities: false, base64: false });

      if (UPDATE) {
        writeFileSync(expectedPath, JSON.stringify(actual, null, 2) + '\n', 'utf8');
        return;
      }

      expect(existsSync(expectedPath)).toBe(true);
      const expected = readJson<{ masked: JsonValue; canaryLeaks: Record<string, boolean> }>(expectedPath);

      // Compared separately so a failure says WHICH of the two changed: the
      // masked output, or whether the canary still leaks.
      expect(actual.canaryLeaks).toEqual(expected.canaryLeaks);
      expect(actual.masked).toEqual(expected.masked);
    });
  });
});