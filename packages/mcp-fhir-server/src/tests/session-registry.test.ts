import { describe, test, expect } from '@jest/globals';
import {
  SessionRegistry,
  createTokenAuthenticator,
  fingerprintToken,
  fingerprintsEqual
} from '../session-registry.js';
import { parseHttpTransportConfig, MIN_AUTH_TOKEN_LENGTH } from '../http-listener.js';
import { servicePrincipalsFromEnv } from '../security/identity.js';

const tokenA = 'a'.repeat(MIN_AUTH_TOKEN_LENGTH);
const tokenB = 'b'.repeat(MIN_AUTH_TOKEN_LENGTH);

function registry(over: Partial<{ maxTotal: number; maxPerOwner: number; idle: number }> = {}) {
  const clock = { t: 1000 };
  const expired: string[] = [];
  const reg = new SessionRegistry<string>({
    maxTotal: over.maxTotal ?? 3,
    maxPerOwner: over.maxPerOwner ?? 2,
    idleTimeoutMs: over.idle ?? 100,
    now: () => clock.t,
    onExpire: (r) => expired.push(r.sessionId)
  });
  return { reg, clock, expired };
}

describe('SessionRegistry', () => {
  test('enforces total and per-owner caps and frees slots on remove', () => {
    const { reg } = registry();
    expect(reg.admit('s1', 'o1', 'f1', 'v').ok).toBe(true);
    expect(reg.admit('s2', 'o1', 'f1', 'v').ok).toBe(true);
    expect(reg.admit('s3', 'o1', 'f1', 'v')).toEqual({ ok: false, reason: 'owner' });
    expect(reg.admit('s3', 'o2', 'f2', 'v').ok).toBe(true);
    expect(reg.admit('s4', 'o3', 'f3', 'v')).toEqual({ ok: false, reason: 'total' });
    expect(reg.remove('s1')).toBe(true);
    expect(reg.countFor('o1')).toBe(1);
    expect(reg.admit('s4', 'o3', 'f3', 'v').ok).toBe(true);
  });

  test('POST lookup requires the opening fingerprint; foreign and unknown look identical', () => {
    const { reg } = registry();
    const fpA = fingerprintToken(tokenA);
    const fpB = fingerprintToken(tokenB);
    reg.admit('s1', 'o1', fpA, 'live');
    expect(reg.lookup('s1', fpA)).toBe('live');
    expect(reg.lookup('s1', fpB)).toBeUndefined();
    expect(reg.lookup('s1', undefined)).toBeUndefined();
    expect(reg.lookup('nope', fpA)).toBeUndefined();
  });

  test('idle sessions expire; activity keeps a session alive', () => {
    const { reg, clock, expired } = registry();
    reg.admit('idle', 'o1', 'f', 'v');
    reg.admit('busy', 'o2', 'f', 'v');
    clock.t += 80;
    expect(reg.lookup('busy', 'f')).toBe('v');
    clock.t += 50;
    expect(reg.lookup('idle', 'f')).toBeUndefined();
    expect(reg.expireIdle().map((r) => r.sessionId)).toEqual(['idle']);
    expect(expired).toEqual(['idle']);
    expect(reg.size).toBe(1);
  });
});

describe('token identity', () => {
  test('fingerprints are fixed length and compare in constant time', () => {
    expect(fingerprintToken('x')).toHaveLength(64);
    expect(fingerprintToken('x'.repeat(500))).toHaveLength(64);
    expect(fingerprintsEqual(fingerprintToken(tokenA), fingerprintToken(tokenA))).toBe(true);
    expect(fingerprintsEqual(fingerprintToken(tokenA), fingerprintToken(tokenB))).toBe(false);
  });

  test('each token maps to its own principal; wrong, short and missing tokens are refused', () => {
    const [pa, pb] = servicePrincipalsFromEnv(2, {
      MCP_SERVICE_PRINCIPAL_ID: 'svc-a, svc-b',
      MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read; system/*.read system/*.write'
    });
    const auth = createTokenAuthenticator([
      { token: tokenA, principal: pa },
      { token: tokenB, principal: pb }
    ]);
    const a = auth(`Bearer ${tokenA}`);
    const b = auth(`Bearer ${tokenB}`);
    expect(a.principal?.id).toBe('svc-a');
    expect(b.principal?.id).toBe('svc-b');
    expect(a.principal?.permissions).toEqual(['patient:read']);
    expect(b.principal?.permissions).toEqual(['patient:read', 'patient:write']);
    expect(a.fingerprint).not.toBe(b.fingerprint);
    expect(auth('Bearer short').allowed).toBe(false);
    expect(auth(`Bearer ${tokenA}x`).allowed).toBe(false);
    expect(auth(undefined).allowed).toBe(false);
    expect(auth(`Basic ${tokenA}`).allowed).toBe(false);
  });

  test('open bridge allows without binding a principal', () => {
    const r = createTokenAuthenticator([])(undefined);
    expect(r.allowed).toBe(true);
    expect(r.principal).toBeUndefined();
  });

  test('several tokens need one distinct principal id each', () => {
    expect(() => servicePrincipalsFromEnv(2, { MCP_SERVICE_PRINCIPAL_ID: 'svc-a', MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read' })).toThrow();
    expect(() => servicePrincipalsFromEnv(2, { MCP_SERVICE_PRINCIPAL_ID: 'svc-a,svc-a', MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read' })).toThrow();
    expect(servicePrincipalsFromEnv(2, {})).toEqual([undefined, undefined]);
  });
});

describe('parseHttpTransportConfig with several tokens and session settings', () => {
  test('parses comma-separated tokens and rejects weak or duplicate entries', () => {
    const ok = parseHttpTransportConfig({ AUTH_TOKEN: `${tokenA},${tokenB}` });
    expect(ok.ok && ok.config.authTokens).toEqual([tokenA, tokenB]);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: `${tokenA},short` }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: `${tokenA},${tokenA}` }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: `${tokenA},` }).ok).toBe(false);
  });

  test('session limits default and validate', () => {
    const d = parseHttpTransportConfig({ AUTH_TOKEN: tokenA });
    expect(d.ok && d.config.maxSessionsTotal).toBeGreaterThan(0);
    const c = parseHttpTransportConfig({ AUTH_TOKEN: tokenA, MAX_SESSIONS_TOTAL: '5', MAX_SESSIONS_PER_PRINCIPAL: '2', SESSION_IDLE_TIMEOUT_MS: '60000' });
    expect(c.ok && [c.config.maxSessionsTotal, c.config.maxSessionsPerPrincipal, c.config.sessionIdleTimeoutMs]).toEqual([5, 2, 60000]);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: tokenA, MAX_SESSIONS_TOTAL: '0' }).ok).toBe(false);
  });
});
