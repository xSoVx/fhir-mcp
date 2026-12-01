import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { isAllowedHost, isAllowedOrigin } from '../http-listener.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 8: Host/Origin allow-list enforcement is a precise membership check
 *
 * **Validates: Requirements 5.4**
 */

const NUM_RUNS = 200;

const label = fc.stringMatching(/^[a-z][a-z0-9-]{0,8}$/);
const hostName = fc
  .array(label, { minLength: 1, maxLength: 3 })
  .map((parts) => parts.join('.'));
const port = fc.integer({ min: 1, max: 65535 });

/** Allow-list entries: bare names (any port) and name:port (exact port). */
const hostEntry = fc.oneof(
  hostName,
  fc.tuple(hostName, port).map(([n, p]) => `${n}:${p}`)
);
const hostAllowList = fc.array(hostEntry, { minLength: 0, maxLength: 6 });

const origin = fc
  .tuple(fc.constantFrom('http', 'https'), hostName, fc.option(port, { nil: undefined }))
  .map(([scheme, name, p]) => `${scheme}://${name}${p === undefined ? '' : `:${p}`}`);
const originAllowList = fc.array(origin, { minLength: 0, maxLength: 6 });

/** Reference model of the documented contract for well-formed Host values. */
const WELL_FORMED = /^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d{1,5}))?$/;
function hostModel(header: string, list: readonly string[]): boolean {
  const value = header.toLowerCase();
  const m = WELL_FORMED.exec(value);
  if (!m) return false;
  if (m[2] !== undefined && Number(m[2]) > 65535) return false;
  return list.includes(value) || list.includes(m[1]);
}

describe('Property 8: Host/Origin allow-list is a precise membership check', () => {
  test('Host: a listed entry, or a bare-name entry with any port, is accepted (case-insensitively)', () => {
    fc.assert(
      fc.property(hostAllowList.filter((l) => l.length > 0), fc.nat(), port, fc.boolean(), (list, idx, p, upper) => {
        const entry = list[idx % list.length];
        const header = upper ? entry.toUpperCase() : entry;
        expect(isAllowedHost(header, list)).toBe(true);
        if (!entry.includes(':')) {
          expect(isAllowedHost(`${entry}:${p}`, list)).toBe(true);
        }
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Host: unlisted well-formed values are rejected', () => {
    fc.assert(
      fc.property(hostAllowList, hostName, port, (list, name, p) => {
        const candidates = [name, `${name}:${p}`];
        for (const c of candidates) {
          const expected = list.includes(c.toLowerCase()) || list.includes(name.toLowerCase());
          expect(isAllowedHost(c, list)).toBe(expected);
        }
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Host: listed names with decoration (userinfo, path, whitespace, scheme, extra port) are rejected', () => {
    fc.assert(
      fc.property(
        hostName,
        fc.constantFrom('u@', 'u:p@', ' ', '\t', 'http://', '//'),
        fc.constantFrom('', '/', '/x', '?q', '#f', ' ', ':', ':99999', ':1:2', ',other', '\u0000'),
        (name, prefix, suffix) => {
          fc.pre(prefix !== '' || suffix !== '');
          const header = `${prefix}${name}${suffix}`;
          expect(isAllowedHost(header, [name, `${name}:80`])).toBe(false);
        }
      ),
      { numRuns: NUM_RUNS }
    );
  });

  test('Host: absent and empty values are always rejected', () => {
    fc.assert(
      fc.property(hostAllowList, (list) => {
        expect(isAllowedHost(undefined, list)).toBe(false);
        expect(isAllowedHost('', list)).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Host: for arbitrary strings, acceptance equals the reference membership model', () => {
    fc.assert(
      fc.property(hostAllowList, fc.oneof(fc.string(), fc.fullUnicodeString(), hostEntry), (list, header) => {
        expect(isAllowedHost(header, list)).toBe(hostModel(header, list));
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Origin: absent header is allowed; present header is allowed iff it is in the list (case-insensitive)', () => {
    fc.assert(
      fc.property(originAllowList, (list) => {
        expect(isAllowedOrigin(undefined, list)).toBe(true);
      }),
      { numRuns: NUM_RUNS }
    );
    fc.assert(
      fc.property(originAllowList, fc.oneof(fc.string(), origin), (list, header) => {
        const expected = header.length > 0 && list.includes(header.toLowerCase());
        expect(isAllowedOrigin(header, list)).toBe(expected);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Origin: every listed origin is accepted, including upper-case variants', () => {
    fc.assert(
      fc.property(originAllowList.filter((l) => l.length > 0), fc.nat(), (list, idx) => {
        const entry = list[idx % list.length];
        expect(isAllowedOrigin(entry, list)).toBe(true);
        expect(isAllowedOrigin(entry.toUpperCase(), list)).toBe(true);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('Origin: null, empty, wildcard, and near-miss variants of a listed origin are rejected', () => {
    fc.assert(
      fc.property(
        origin,
        fc.constantFrom('/', '/path', ' ', '.', ':', ':1', '?x', '#x'),
        (o, suffix) => {
          const list = [o];
          expect(isAllowedOrigin('null', list)).toBe(false);
          expect(isAllowedOrigin('', list)).toBe(false);
          expect(isAllowedOrigin('*', list)).toBe(false);
          expect(isAllowedOrigin(`${o}${suffix}`, list)).toBe(false);
          expect(isAllowedOrigin(` ${o}`, list)).toBe(false);
        }
      ),
      { numRuns: NUM_RUNS }
    );
  });

  test('Origin: an empty allow-list rejects every present value', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), origin), (header) => {
        expect(isAllowedOrigin(header, [])).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });
});
