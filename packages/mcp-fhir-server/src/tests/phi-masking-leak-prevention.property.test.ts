import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { PhiGuard } from '../security/phi-guard.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PHILevel } from '../types/phi-types.js';
import { R4_RESOURCE_TYPES } from '../types/r4-resources.js';
import { levelOf } from '../types/resource-policy.js';
import { CANARY, CANARY_FORMS, CANARY_NUMERIC_ENTITIES, HEBREW_NAME_ENTITIES } from './fixtures/canary.js';
import { AUTHORIZED_USER } from './fixtures/phi-harness.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 1: Masking never leaks a canary from an authorized response.
 *
 * **Validates: Requirements 4.1, 4.2, 4.4, 4.5, 4.6**
 *
 * For any resource of any allowed type, carrying the Canary in free text,
 * Identifier-shaped objects, bare References, attachments, `contained`
 * resources or `text.div`, the response produced by the real PhiGuard for an
 * authorized caller contains the Canary in no serialised form.
 *
 * The only literal sensitive value comes from the shared Canary fixture;
 * generated filler is letters only.
 */

const NUM_RUNS = 100;

const NONE_TYPES = R4_RESOURCE_TYPES.filter((type) => levelOf(type) === PHILevel.NONE);

const RESOURCE_TYPES = [
  ...NONE_TYPES,
  'Patient',
  'Observation',
  'Condition',
  'DocumentReference',
  'ServiceRequest',
  'MedicationRequest'
];

const word = fc.stringMatching(/^[a-z]{1,10}$/);
const resourceType = fc.constantFrom(...RESOURCE_TYPES);
// Requirement 4.4 defines Identifier-shaped as `value` plus `system`, `use` or
// `type`. Every generated identifier carries at least one of those three, so a
// bare `{ value }` object (outside that definition) is deliberately not generated.
const identifierQualifier = fc.constantFrom<Record<string, unknown>>(
  { system: 'http://example.org/ids' },
  { system: 'urn:example:system' },
  { use: 'official' },
  { use: 'secondary' },
  { type: { text: 'identifier type' } },
  { system: 'http://example.org/ids', use: 'usual' }
);

/** Canary embedded in letters on either side, in any of the plain forms. */
const canaryText = fc
  .tuple(word, word, fc.constantFrom(CANARY, CANARY_NUMERIC_ENTITIES))
  .map(([before, after, c]) => `${before} ${c} ${after}`);

const canaryBase64 = canaryText.map((t) => Buffer.from(t, 'utf8').toString('base64'));

// ---- Surface generators: each yields [fieldName, value] to splice into a resource.

type Fragment = Record<string, unknown>;

const freeTextFragment: fc.Arbitrary<Fragment> = fc
  .tuple(
    canaryText,
    fc.constantFrom(
      'valueString',
      'description',
      'comment',
      'patientInstruction',
      'conclusion',
      'summary',
      'title'
    )
  )
  .chain(([text, key]) =>
    fc.constantFrom<Fragment>(
      { note: [{ text }] },
      { [key]: text },
      { code: { text } },
      { component: [{ valueString: text }] },
      { extension: [{ url: 'http://example.org/ext', valueString: text }] }
    )
  );

const identifierShaped = identifierQualifier.map(
  (qualifier): Record<string, unknown> => ({ value: CANARY, ...qualifier })
);

const identifierFragment: fc.Arbitrary<Fragment> = identifierShaped.chain((id) =>
  fc.constantFrom<Fragment>(
    { identifier: [id] },
    { groupIdentifier: id },
    { requisition: id },
    { extension: [{ url: 'http://example.org/ext', valueIdentifier: id }] },
    { extension: [{ url: 'http://example.org/ext', extension: [{ url: 'inner', valueIdentifier: id }] }] }
  )
);

const bareReferenceFragment: fc.Arbitrary<Fragment> = fc
  .tuple(identifierShaped, canaryText)
  .chain(([id, display]) =>
    fc.constantFrom<Fragment>(
      { requester: { identifier: id } },
      { basedOn: [{ identifier: id }] },
      { subject: { display } },
      { performer: [{ display, identifier: id }] }
    )
  );

const attachmentFragment: fc.Arbitrary<Fragment> = fc
  .tuple(canaryBase64, canaryText, fc.constantFrom('text/plain', 'application/pdf'))
  .chain(([data, title, contentType]) =>
    fc.constantFrom<Fragment>(
      { content: [{ attachment: { contentType, data, title } }] },
      { presentedForm: [{ contentType, data, title }] },
      { attachment: { contentType, data } },
      { extension: [{ url: 'http://example.org/ext', valueAttachment: { contentType, data } }] }
    )
  );

const containedFragment: fc.Arbitrary<Fragment> = fc
  .tuple(identifierShaped, canaryText, fc.constantFrom('Patient', 'RelatedPerson', 'Basic'))
  .map(([id, text, type]) => ({
    contained: [
      {
        resourceType: type,
        id: 'c1',
        identifier: [id],
        note: [{ text }]
      }
    ]
  }));

const textDivFragment: fc.Arbitrary<Fragment> = fc
  .tuple(canaryText, word, fc.boolean())
  .map(([text, name, withHebrew]) => ({
    text: {
      status: 'generated',
      div:
        '<div xmlns="http://www.w3.org/1999/xhtml">' +
        `${name} ${text}` +
        (withHebrew ? `<br/>${HEBREW_NAME_ENTITIES}` : '') +
        '</div>'
    }
  }));

const surface = fc.oneof(
  freeTextFragment,
  identifierFragment,
  bareReferenceFragment,
  attachmentFragment,
  containedFragment,
  textDivFragment
);

const carrierResource = fc
  .tuple(resourceType, word, fc.array(surface, { minLength: 1, maxLength: 4 }))
  .map(([type, id, fragments]) => {
    const base: Record<string, unknown> = { resourceType: type, id, status: 'active' };
    // Later fragments never delete earlier canaries; merge shallowly, but keep
    // every fragment by chaining colliding keys into `extension`.
    for (const fragment of fragments) {
      for (const [key, value] of Object.entries(fragment)) {
        if (key in base && key !== 'resourceType') {
          const existing = base.extension;
          base.extension = [
            ...(Array.isArray(existing) ? existing : []),
            { url: 'http://example.org/collision', [`value${'String'}`]: JSON.stringify({ [key]: value }) }
          ];
        } else {
          base[key] = value;
        }
      }
    }
    return base;
  });

function newGuard(): PhiGuard {
  return new PhiGuard(
    { mode: 'safe', maskFields: [], removeFields: [] },
    new AuditLogger(false)
  );
}

describe('Property 1: Masking never leaks a canary from an authorized response', () => {
  test('no serialised form of the canary survives the real PhiGuard', async () => {
    const guard = newGuard();
    await fc.assert(
      fc.asyncProperty(carrierResource, async (resource) => {
        const outcome = await guard.authorizeAndMaskResource(
          resource as never,
          AUTHORIZED_USER,
          'read',
          'property-session'
        );

        // Non-vacuity: either the resource was withheld entirely (nothing to
        // leak) or a masked resource was returned and must be inspected.
        if (!outcome.authorized) {
          expect(outcome.maskedResource).toBeUndefined();
          expect(JSON.stringify(outcome)).not.toContain(CANARY);
          return;
        }
        expect(outcome.maskedResource).toBeDefined();

        const serialised = JSON.stringify(outcome.maskedResource ?? null);
        for (const form of CANARY_FORMS) {
          expect({ form: form.label, leaked: serialised.includes(form.value) }).toEqual({
            form: form.label,
            leaked: false
          });
        }
        // Also catch base64 of any text that embeds the canary in a data blob.
        expect(serialised).not.toMatch(/MDAwMDAwMDE4/);
      }),
      { numRuns: NUM_RUNS }
    );
  });
});
