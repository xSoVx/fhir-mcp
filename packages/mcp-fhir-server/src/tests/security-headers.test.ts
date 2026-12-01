/**
 * SecurityHeadersManager: header generation per configuration flag, CORS
 * allow-list matching, request validation and the configuration report
 * (task 6.5, Requirement 9.3).
 */
import { describe, test, expect } from '@jest/globals';
import { SecurityHeadersManager } from '../security-headers.js';

const allOff = {
  enableCSP: false,
  enableHSTS: false,
  enableFrameProtection: false,
  enableContentTypeOptions: false,
  enableReferrerPolicy: false,
  enablePermissionsPolicy: false,
  healthcareCompliant: false
};

describe('SecurityHeadersManager.generateHeaders', () => {
  test('defaults: CSP, frame, referrer, permissions and no-store; no HSTS over plain HTTP', () => {
    const h = new SecurityHeadersManager().generateHeaders();
    expect(h['Content-Security-Policy']).toContain("default-src 'self'");
    expect(h['Content-Security-Policy']).toContain('upgrade-insecure-requests');
    expect(h['Strict-Transport-Security']).toBeUndefined();
    expect(h['X-Frame-Options']).toBe('DENY');
    expect(h['X-Content-Type-Options']).toBe('nosniff');
    expect(h['Referrer-Policy']).toBe('no-referrer');
    expect(h['Permissions-Policy']).toContain('geolocation=()');
    expect(h['Cache-Control']).toBe('no-store');
    expect(h['X-XSS-Protection']).toBeUndefined();
    expect(Object.keys(h).join(' ')).not.toMatch(/Access-Control/);
  });

  test('HSTS is emitted only for secure transport and never with preload', () => {
    const h = new SecurityHeadersManager({ secureTransport: true }).generateHeaders();
    expect(h['Strict-Transport-Security']).toBe('max-age=31536000; includeSubDomains');
    expect(h['Strict-Transport-Security']).not.toContain('preload');
    expect(new SecurityHeadersManager({ secureTransport: false }).generateHeaders()['Strict-Transport-Security']).toBeUndefined();
  });

  test('non-healthcare mode relaxes the referrer policy, drops no-store and the extra CSP directives', () => {
    const h = new SecurityHeadersManager({ ...allOff, enableCSP: true, enableReferrerPolicy: true }).generateHeaders();
    expect(h['Referrer-Policy']).toBe('strict-origin-when-cross-origin');
    expect(h['Cache-Control']).toBeUndefined();
    expect(h['Content-Security-Policy']).not.toContain('upgrade-insecure-requests');
  });

  test('every flag off still emits the standard hardening headers only', () => {
    const h = new SecurityHeadersManager(allOff).generateHeaders();
    expect(Object.keys(h).sort()).toEqual([
      'X-DNS-Prefetch-Control',
      'X-Content-Type-Options',
      'X-Download-Options',
      'X-Permitted-Cross-Domain-Policies'
    ].sort());
  });

  test('custom headers are applied last and can override', () => {
    const h = new SecurityHeadersManager({ customHeaders: { 'X-Frame-Options': 'SAMEORIGIN', 'X-Extra': '1' } }).generateHeaders();
    expect(h['X-Frame-Options']).toBe('SAMEORIGIN');
    expect(h['X-Extra']).toBe('1');
  });
});

describe('SecurityHeadersManager.generateCORSHeaders', () => {
  const m = new SecurityHeadersManager();

  test('no origin, empty list, unlisted origin and wildcard entries yield no headers', () => {
    expect(m.generateCORSHeaders(['https://a.test'])).toEqual({});
    expect(m.generateCORSHeaders([], 'https://a.test')).toEqual({});
    expect(m.generateCORSHeaders(['https://a.test'], 'https://b.test')).toEqual({});
    expect(m.generateCORSHeaders(['*'], '*')).toEqual({});
    expect(m.generateCORSHeaders(['*'], 'https://a.test')).toEqual({});
  });

  test('an exact (case-insensitive) match echoes only that origin, never credentials', () => {
    const h = m.generateCORSHeaders(['https://a.test', 'https://c.test'], 'HTTPS://A.TEST');
    expect(h['Access-Control-Allow-Origin']).toBe('HTTPS://A.TEST');
    expect(h['Vary']).toBe('Origin');
    expect(h['Access-Control-Allow-Methods']).toBe('GET, POST, OPTIONS');
    expect(h['Access-Control-Allow-Credentials']).toBeUndefined();
    expect(JSON.stringify(h)).not.toContain('c.test');
  });
});

describe('SecurityHeadersManager.validateRequest', () => {
  const m = new SecurityHeadersManager();
  const ok = { headers: { 'user-agent': 'client/1.0', authorization: 'present' }, method: 'GET', url: 'http://localhost/healthz' };

  test('a well-formed request is valid and low risk', () => {
    expect(m.validateRequest(ok)).toEqual({ valid: true, violations: [], riskLevel: 'low' });
  });

  test('missing user agent is medium risk', () => {
    const r = m.validateRequest({ ...ok, headers: { authorization: 'present' } });
    expect(r.valid).toBe(false);
    expect(r.riskLevel).toBe('medium');
    expect(r.violations).toContain('Missing User-Agent header');
  });

  test('automation user agents are flagged', () => {
    for (const userAgent of ['SomeBot/2', 'site-crawler', 'port-scanner', 'Wget/1', 'curl/8']) {
      const r = m.validateRequest({ ...ok, userAgent });
      expect(r.violations).toContain('Suspicious User-Agent detected');
    }
    expect(m.validateRequest({ ...ok, userAgent: 'client/1.0' }).valid).toBe(true);
  });

  test('a disallowed method is high risk, method names are case-insensitive', () => {
    const bad = m.validateRequest({ ...ok, method: 'TRACE' });
    expect(bad.riskLevel).toBe('high');
    expect(bad.violations[0]).toContain('TRACE');
    expect(m.validateRequest({ ...ok, method: 'get' }).valid).toBe(true);
  });

  test('PHI endpoints without authorization are high risk in healthcare mode only', () => {
    const noAuth = { headers: { 'user-agent': 'client/1.0' }, method: 'GET', url: 'http://localhost/Patient/1' };
    const hc = m.validateRequest(noAuth);
    expect(hc.riskLevel).toBe('high');
    expect(hc.violations).toContain('PHI endpoint accessed without authorization');
    expect(new SecurityHeadersManager({ healthcareCompliant: false }).validateRequest(noAuth).valid).toBe(true);
    expect(m.validateRequest({ ...noAuth, headers: { ...noAuth.headers, authorization: 'present' } }).valid).toBe(true);
    expect(m.validateRequest({ ...noAuth, url: 'http://localhost/metadata' }).valid).toBe(true);
  });

  test('plain HTTP is rejected in production for healthcare mode', () => {
    const saved = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = 'production';
      const r = m.validateRequest(ok);
      expect(r.violations).toContain('HTTPS required for healthcare compliance');
      expect(m.validateRequest({ ...ok, url: 'https://localhost/healthz' }).valid).toBe(true);
    } finally {
      process.env.NODE_ENV = saved;
    }
  });
});

describe('SecurityHeadersManager report and configuration', () => {
  test('a fully enabled healthcare configuration has no recommendations', () => {
    const r = new SecurityHeadersManager().generateSecurityReport();
    expect(r.complianceLevel).toBe('healthcare');
    expect(r.recommendations).toEqual([]);
  });

  test('disabled protections are listed and the level falls to basic', () => {
    const r = new SecurityHeadersManager(allOff).generateSecurityReport();
    expect(r.complianceLevel).toBe('basic');
    expect(r.recommendations).toHaveLength(3);
  });

  test('a non-healthcare configuration with many headers is enhanced', () => {
    const m = new SecurityHeadersManager({ healthcareCompliant: false, secureTransport: true, customHeaders: { 'X-Extra': '1' } });
    expect(m.generateSecurityReport().complianceLevel).toBe('enhanced');
  });

  test('updateConfig merges and getConfig returns a copy', () => {
    const m = new SecurityHeadersManager();
    m.updateConfig({ enableCSP: false });
    const c = m.getConfig();
    expect(c.enableCSP).toBe(false);
    c.enableCSP = true;
    expect(m.getConfig().enableCSP).toBe(false);
    expect(m.generateHeaders()['Content-Security-Policy']).toBeUndefined();
  });
});
