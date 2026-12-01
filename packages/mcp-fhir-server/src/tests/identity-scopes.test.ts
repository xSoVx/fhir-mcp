/**
 * Identity scopes: one local spelling per grant, no unenforced compartment
 * prefixes, and no emergency flag on a principal.
 *
 * Validates: Requirements 3.15, 3.16
 */
import { describe, test, expect } from '@jest/globals';
import { buildPrincipal, parseScopes, permissionsForScopes, SUPPORTED_SCOPES } from '../security/identity.js';

describe('identity scopes', () => {
  test('each grant has exactly one accepted spelling', () => {
    const perms = SUPPORTED_SCOPES.map(s => permissionsForScopes([s]).join(','));
    expect(new Set(perms).size).toBe(perms.length);
    expect(SUPPORTED_SCOPES).toEqual(['system/*.read', 'system/*.write', 'x-restricted/*.read']);
  });

  test.each(['patient/*.read', 'patient/*.write', 'user/*.read', 'user/*.write', 'patient/Patient.read'])(
    'rejects compartment scope %s with an explicit message',
    scope => {
      expect(() => parseScopes(scope, 'test')).toThrow(/not supported/);
      expect(() => parseScopes(`system/*.read ${scope}`, 'test')).toThrow(/every patient/);
    }
  );

  test('still rejects unknown scopes and empty input', () => {
    expect(() => parseScopes('system/*.rad', 'test')).toThrow(/unrecognised/);
    expect(() => parseScopes('', 'test')).toThrow(/no scopes/);
  });

  test('accepts the supported scopes and maps them to permissions', () => {
    expect(parseScopes('system/*.read, x-restricted/*.read', 'test')).toEqual(['system/*.read', 'x-restricted/*.read']);
    expect(permissionsForScopes(['system/*.read', 'x-restricted/*.read'])).toEqual(['patient:read', 'restricted:read']);
  });

  test('a built principal carries no emergency flag and no roles', () => {
    const p = buildPrincipal('svc-test', 'system/*.read', 'configured-service-identity', 'test');
    expect(p).not.toHaveProperty('emergencyAccessEnabled');
    expect(p.roles).toEqual([]);
  });
});
