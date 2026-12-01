import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { buildResourcePath } from '../providers/url-safety.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 4: Resource path construction never escapes its segment and
 * round-trips cleanly.
 *
 * **Validates: Requirements 3.5, 3.6**
 *
 * All inputs are generated or are obvious placeholders; no identifiers,
 * phone-shaped or credential-shaped values are used.
 */

const BASE = 'https://fhir.example.org/fhir';
const BASE_URL = new URL(BASE);

const SAFE_TYPE = /^[A-Z][A-Za-z]{1,63}$/;
const SAFE_ID = /^[A-Za-z0-9\-.]{1,64}$/;

// Hostile fragments mixed into arbitrary strings.
const hostile = fc.constantFrom(
  '..', '/', '\\', '?', '#', '//', '@', ':', '%2e%2e', '%2F', '%00', ' ', '\n', '\u0000'
);

const arbitraryText = fc.oneof(
  fc.string({ maxLength: 80 }),
  fc.fullUnicodeString({ maxLength: 80 }),
  fc.array(fc.oneof(hostile, fc.string({ maxLength: 8 })), { maxLength: 8 }).map(a => a.join(''))
);

const safeType = fc.stringMatching(SAFE_TYPE);
const safeId = fc
  .stringMatching(SAFE_ID)
  .filter(s => !/^\.+$/.test(s) && !s.includes('..'));

/** Applies the path the same way the providers do: baseURL + path. */
function resolve(path: string): URL {
  return new URL(BASE + path);
}

describe('Property 4: buildResourcePath never escapes its segment and round-trips', () => {
  test('(a) any accepted type/id resolves under the same origin and base path', () => {
    fc.assert(
      fc.property(arbitraryText, fc.option(arbitraryText, { nil: undefined }), (type, id) => {
        let path: string;
        try {
          path = buildResourcePath(type, id);
        } catch {
          return true; // rejection is always safe
        }
        const url = resolve(path);
        expect(url.origin).toBe(BASE_URL.origin);
        expect(url.protocol).toBe(BASE_URL.protocol);
        expect(url.username).toBe('');
        expect(url.password).toBe('');
        expect(url.search).toBe('');
        expect(url.hash).toBe('');
        expect(url.pathname.startsWith(BASE_URL.pathname + '/')).toBe(true);
        const segments = url.pathname.slice(BASE_URL.pathname.length + 1).split('/');
        expect(segments.length).toBe(id === undefined ? 1 : 2);
        for (const segment of segments) {
          expect(segment).not.toBe('');
          expect(segment).not.toBe('.');
          expect(segment).not.toBe('..');
        }
        return true;
      }),
      { numRuns: 500 }
    );
  });

  test('(a) strings containing traversal or delimiter characters are rejected', () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 10 }),
        fc.constantFrom('..', '/', '\\', '?', '#'),
        fc.string({ maxLength: 10 }),
        fc.boolean(),
        (pre, bad, post, asType) => {
          const value = `${pre}${bad}${post}`;
          const call = () => (asType ? buildResourcePath(value) : buildResourcePath('Patient', value));
          expect(call).toThrow();
        }
      ),
      { numRuns: 300 }
    );
  });

  test('(b) safe-pattern type and id round-trip through the path segments', () => {
    fc.assert(
      fc.property(safeType, safeId, (type, id) => {
        const path = buildResourcePath(type, id);
        const rawSegments = path.slice(1).split('/');
        expect(rawSegments.length).toBe(2);
        expect(decodeURIComponent(rawSegments[0])).toBe(type);
        expect(decodeURIComponent(rawSegments[1])).toBe(id);

        const url = resolve(path);
        const resolved = url.pathname.slice(BASE_URL.pathname.length + 1).split('/');
        expect(decodeURIComponent(resolved[0])).toBe(type);
        expect(decodeURIComponent(resolved[1])).toBe(id);
        expect(url.origin).toBe(BASE_URL.origin);
      }),
      { numRuns: 300 }
    );
  });

  test('(b) type-only path round-trips', () => {
    fc.assert(
      fc.property(safeType, type => {
        const path = buildResourcePath(type);
        expect(path).toBe(`/${type}`);
        expect(decodeURIComponent(path.slice(1))).toBe(type);
      }),
      { numRuns: 200 }
    );
  });

  test.each([
    ['../x'],
    ['a/b'],
    ['a?b'],
    ['a#b'],
    ['//host/x'],
    ['..'],
    ['.']
  ])('rejects example id %s', id => {
    expect(() => buildResourcePath('Patient', id)).toThrow();
  });
});
