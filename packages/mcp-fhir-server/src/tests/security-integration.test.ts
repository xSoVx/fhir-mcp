import { describe, test, expect, beforeEach, jest } from '@jest/globals';
import { RateLimiter } from '../security/rate-limiter.js';
import { SecurityHeadersManager } from '../security-headers.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PHILevel } from '../types/phi-types.js';
import { authorizeAndPrepare } from '../tools/security-gate.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

describe('Security Integration Tests', () => {
  let rateLimiter: RateLimiter;
  let securityHeaders: SecurityHeadersManager;
  let securityMiddleware: SecurityMiddleware;
  let auditLogger: AuditLogger;

  beforeEach(() => {
    rateLimiter = new RateLimiter();
    securityHeaders = new SecurityHeadersManager({ healthcareCompliant: true, secureTransport: true });
    auditLogger = new AuditLogger(true);
    securityMiddleware = new SecurityMiddleware({
      healthcareCompliant: true,
      enableRateLimiting: true,
      enableAuditLogging: true
    }, auditLogger);
  });

  // The "Input Validation" cases (search params, resource types, clinical text
  // untouched, no SQL deny-list, body size limit) moved to
  // schemas.validation.test.ts with task 16.6: the zod schemas are the one
  // validator and SecurityMiddleware no longer validates input.

  describe('Rate Limiting', () => {
    test('should allow requests within rate limits', () => {
      const request = {
        userId: 'user-123',
        sessionId: 'session-123',
        operation: 'fhir.search',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      const result = rateLimiter.checkRateLimit(request);
      expect(result.allowed).toBe(true);
      expect(result.remainingRequests).toBeGreaterThan(0);
    });

    test('should block excessive requests', () => {
      const request = {
        userId: 'user-excessive',
        sessionId: 'session-excessive',
        operation: 'fhir.search',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      // Make requests up to the limit (20 for PHI access). The clock advances
      // 1s per call so the burst heuristic does not fire first.
      let clock = 1_000_000;
      const spaced = new RateLimiter({ now: () => clock });
      let lastResult;
      for (let i = 0; i < 25; i++) {
        lastResult = spaced.checkRateLimit(request);
        clock += 1000;
      }
      spaced.dispose();

      expect(lastResult?.allowed).toBe(false);
      expect(lastResult?.reason).toBe('rate_limited');
    });

    test('should apply different limits for different operations', () => {
      const searchRequest = {
        userId: 'user-limits',
        sessionId: 'session-limits',
        operation: 'fhir.search',
        resourceType: 'ValueSet',
        phiLevel: PHILevel.NONE
      };

      const writeRequest = {
        userId: 'user-limits',
        sessionId: 'session-limits',
        operation: 'fhir.create',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      const searchResult = rateLimiter.checkRateLimit(searchRequest);
      const writeResult = rateLimiter.checkRateLimit(writeRequest);

      expect(searchResult.remainingRequests).toBeGreaterThan(writeResult.remainingRequests);
    });

    test('should detect suspicious rapid-fire requests', () => {
      const rapidRequests = Array.from({ length: 15 }, () => ({
        userId: 'rapid-user',
        sessionId: 'rapid-session',
        operation: 'fhir.search',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      }));

      // Send requests in rapid succession
      const results = rapidRequests.map(req => rateLimiter.checkRateLimit(req));
      
      // Should eventually be blocked due to suspicious activity
      const blockedResults = results.filter(r => !r.allowed);
      expect(blockedResults.length).toBeGreaterThan(0);
    });
  });

  describe('Security Headers', () => {
    test('should generate healthcare-compliant security headers', () => {
      const headers = securityHeaders.generateHeaders();

      expect(headers['Content-Security-Policy']).toBeDefined();
      expect(headers['Strict-Transport-Security']).toBeDefined();
      expect(headers['X-Frame-Options']).toBe('DENY');
      expect(headers['X-Content-Type-Options']).toBe('nosniff');
      expect(headers['Referrer-Policy']).toBe('no-referrer'); // Strictest for healthcare
      expect(headers['Strict-Transport-Security']).not.toContain('preload');
      expect(headers['X-Healthcare-Compliant']).toBeUndefined();
      expect(headers['X-XSS-Protection']).toBeUndefined();
    });

    test('should include PHI protection headers', () => {
      const headers = securityHeaders.generateHeaders();

      expect(headers['X-PHI-Protection']).toBeUndefined();
      expect(headers['Cache-Control']).toContain('no-store');
    });

    test('should generate restrictive CORS headers for healthcare', () => {
      expect(securityHeaders.generateCORSHeaders()).toEqual({});
      expect(securityHeaders.generateCORSHeaders([], 'https://a.example')).toEqual({});
      expect(securityHeaders.generateHeaders()['Access-Control-Allow-Origin']).toBeUndefined();
      const corsHeaders = securityHeaders.generateCORSHeaders(['https://a.example'], 'https://a.example');
      expect(corsHeaders['Access-Control-Allow-Origin']).toBe('https://a.example');
      expect(corsHeaders['Access-Control-Allow-Credentials']).toBeUndefined();
      expect(securityHeaders.generateCORSHeaders(['https://a.example'], 'https://b.example')).toEqual({});
    });

    test('should validate request security requirements', () => {
      const secureRequest = {
        headers: {
          'user-agent': 'Mozilla/5.0 (legitimate browser)',
          'authorization': 'Bearer valid-token'
        },
        method: 'GET',
        url: 'https://api.example.com/Patient/123',
        userAgent: 'Mozilla/5.0 (legitimate browser)'
      };

      const result = securityHeaders.validateRequest(secureRequest);
      expect(result.valid).toBe(true);
      expect(result.riskLevel).toBe('low');
    });

    test('should detect suspicious requests', () => {
      // Authorization is present so the only violation is the user agent.
      const suspiciousRequest = {
        headers: {
          'user-agent': 'bot/1.0',
          'authorization': 'Bearer valid-token'
        },
        method: 'GET',
        url: 'https://api.example.com/Patient/123',
        userAgent: 'bot/1.0'
      };

      const result = securityHeaders.validateRequest(suspiciousRequest);
      expect(result.valid).toBe(false);
      expect(result.violations).toContain('Suspicious User-Agent detected');
      expect(result.riskLevel).toBe('medium');
    });

    test('should rate a suspicious request to a PHI endpoint without authorization as high risk', () => {
      const request = {
        headers: {
          'user-agent': 'bot/1.0'
        },
        method: 'GET',
        url: 'https://api.example.com/Patient/123',
        userAgent: 'bot/1.0'
      };

      const result = securityHeaders.validateRequest(request);
      expect(result.valid).toBe(false);
      expect(result.violations).toContain('Suspicious User-Agent detected');
      expect(result.violations).toContain('PHI endpoint accessed without authorization');
      expect(result.riskLevel).toBe('high');
    });
  });

  describe('Security Middleware Integration', () => {
    test('should process secure requests successfully', async () => {
      const securityContext = {
        sessionId: 'test-session-123',
        operation: 'fhir.search',
        resourceType: 'ValueSet',
        phiLevel: PHILevel.NONE
      };

      const result = await securityMiddleware.processRequest(securityContext);

      expect(result.allowed).toBe(true);
      // Response headers belong to the transport (task 16.7), not the middleware.
      expect(result).not.toHaveProperty('headers');
      expect(result.rateLimitInfo?.allowed).toBe(true);
    });

    test('should block PHI access without proper authorization', async () => {
      const securityContext = {
        sessionId: 'unauthorized-session',
        operation: 'fhir.search',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      const result = await securityMiddleware.processRequest(securityContext);

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe('compliance_violation');
      expect(result.riskLevel).toBe('high');
    });

    test('no longer exposes an emergency bypass', () => {
      expect((securityMiddleware as any).handleEmergencyBypass).toBeUndefined();
      expect((rateLimiter as any).emergencyBypass).toBeUndefined();
    });

    test('does not validate input: the schema stage rejects hostile arguments, the middleware never sees them', async () => {
      // A body that the schema refuses (no resourceType) is refused by the
      // gate before the middleware runs, with the fixed reply and no echo.
      const hostile = {
        resourceType: 'Patient',
        resource: {
          name: [{
            given: ["<script>alert('xss')</script>"],
            family: "'; DROP TABLE patients; --"
          }]
        }
      };
      const gateAudit = new AuditLogger(false);
      const decision = await authorizeAndPrepare(
        { toolName: 'fhir.create', connectionId: 'malicious-session', rawArgs: hostile },
        {
          identityProvider: new StaticIdentityProvider(
            buildPrincipal('svc-hostile', 'system/*.write', 'configured-service-identity', 'test')
          ),
          securityMiddleware,
          auditLogger: gateAudit,
          auditEnabled: true
        }
      );
      expect(decision).toMatchObject({ allowed: false, reason: 'resource_type_missing', message: 'Invalid arguments' });
      expect(JSON.stringify(decision)).not.toContain('script');
      expect(JSON.stringify(decision)).not.toContain('DROP TABLE');

      // The middleware itself takes no payload and has no validation outcome.
      const result = await securityMiddleware.processRequest({
        sessionId: 'malicious-session',
        operation: 'fhir.create',
        resourceType: 'Patient',
        userId: 'svc-hostile',
        phiLevel: PHILevel.IDENTIFIABLE
      });
      expect(result.reason).not.toBe('invalid_arguments');
    });

    test('should enforce rate limits across middleware', async () => {
      const baseContext = {
        userId: 'rate-limit-test-user',
        sessionId: 'rate-limit-session',
        operation: 'fhir.search',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      // Send many requests rapidly
      const results = [];
      for (let i = 0; i < 25; i++) {
        results.push(await securityMiddleware.processRequest(baseContext));
      }

      // Limits are keyed on the connection, so one connection is limited
      // (by the request limit or by the burst heuristic).
      const blockedCount = results.filter(
        r => !r.allowed && (r.reason === 'rate_limited' || r.reason === 'suspicious_activity')
      ).length;
      expect(blockedCount).toBeGreaterThan(0);

      // A different connection of the same user is not locked out.
      const other = await securityMiddleware.processRequest(
        { ...baseContext, sessionId: 'rate-limit-session-other' }
      );
      expect(other.rateLimitInfo?.allowed).toBe(true);
    });
  });

  describe('Performance and Scalability', () => {
    test('should process security checks within performance thresholds', async () => {
      const securityContext = {
        sessionId: 'performance-test',
        operation: 'fhir.search',
        resourceType: 'ValueSet',
        phiLevel: PHILevel.NONE
      };

      const startTime = Date.now();
      const result = await securityMiddleware.processRequest(securityContext);
      const duration = Date.now() - startTime;

      expect(result.allowed).toBe(true);
      expect(duration).toBeLessThan(100); // Should complete within 100ms
    });

    test('should handle concurrent requests efficiently', async () => {
      const promises = Array.from({ length: 50 }, (_, i) => {
        const securityContext = {
          sessionId: `concurrent-${i}`,
          operation: 'fhir.search',
          resourceType: 'ValueSet',
          phiLevel: PHILevel.NONE
        };

        return securityMiddleware.processRequest(securityContext);
      });

      const startTime = Date.now();
      const results = await Promise.all(promises);
      const duration = Date.now() - startTime;

      expect(results).toHaveLength(50);
      expect(results.filter(r => r.allowed)).toHaveLength(50);
      expect(duration).toBeLessThan(2000); // Should complete within 2 seconds
    });
  });

  describe('Audit and Compliance', () => {
    test('should log all security events properly', async () => {
      // Capture audit logs from console.ERROR, not console.log. Audit records
      // moved to stderr: stdout is the JSON-RPC channel on a stdio MCP server,
      // so audit output on stdout was interleaved with protocol frames. This
      // assertion tracks the sink; it is not a claim that stdout was right.
      const logSpy = jest.spyOn(console, 'error').mockImplementation(() => {});

      const securityContext = {
        userId: 'audit-test-user',
        sessionId: 'audit-session',
        operation: 'fhir.read',
        resourceType: 'Patient',
        phiLevel: PHILevel.IDENTIFIABLE
      };

      await securityMiddleware.processRequest({ ...securityContext, resourceId: 'test-patient' });

      // Should have logged security events
      expect(logSpy).toHaveBeenCalled();
      
      const auditLogs = logSpy.mock.calls
        .map(call => call[0])
        .filter(log => typeof log === 'string' && log.includes('security.'));

      expect(auditLogs.length).toBeGreaterThan(0);

      logSpy.mockRestore();
    });

    test('should provide comprehensive security statistics', () => {
      const stats = securityMiddleware.getStats();

      // Input validation is not a middleware concern any more (task 16.6).
      expect(stats).not.toHaveProperty('inputValidation');
      expect(stats).toHaveProperty('rateLimiting');
      // Headers are the transport's concern (task 16.7): the middleware reports
      // none, and the compliance report comes from SecurityHeadersManager below.
      expect(stats).not.toHaveProperty('securityHeaders');
    });

    test('should generate security compliance report', () => {
      const report = securityHeaders.generateSecurityReport();

      expect(report.complianceLevel).toBe('healthcare');
      expect(report.configuration.healthcareCompliant).toBe(true);
      expect(report.headers['X-Healthcare-Compliant']).toBeUndefined();
      expect(report.headers['X-PHI-Protection']).toBeUndefined();
      expect(report.recommendations).toBeInstanceOf(Array);
    });
  });
});

describe('Header logic lives in the transport layer (task 16.7)', () => {
  test('SecurityMiddleware neither imports nor names the header manager', async () => {
    const { readFileSync } = await import('node:fs');
    const { join, dirname } = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const src = join(dirname(fileURLToPath(import.meta.url)), '..');
    const middleware = readFileSync(join(src, 'security', 'security-middleware.ts'), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|[^:])\/\/.*$/gm, '$1');
    expect(middleware).not.toMatch(/security-headers|SecurityHeaders/);

    // And the manager sits next to the listener that uses it.
    const listener = readFileSync(join(src, 'http-listener.ts'), 'utf8');
    expect(listener).toMatch(/from '\.\/security-headers\.js'/);
  });
});
