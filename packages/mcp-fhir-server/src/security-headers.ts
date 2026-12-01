import { isR4ResourceType } from './types/r4-resources.js';
import { levelOf } from './types/resource-policy.js';
import { PHILevel } from './types/phi-types.js';

export interface SecurityHeadersConfig {
  enableCSP: boolean;
  enableHSTS: boolean;
  enableFrameProtection: boolean;
  enableContentTypeOptions: boolean;
  enableReferrerPolicy: boolean;
  enablePermissionsPolicy: boolean;
  customHeaders?: Record<string, string>;
  healthcareCompliant?: boolean;
  /**
   * True only when responses are served over TLS (directly or by a trusted
   * terminating proxy). HSTS is never emitted over plain HTTP, and `preload`
   * is never emitted at all (it is a domain-registry decision, not a default).
   */
  secureTransport?: boolean;
}

export interface SecurityHeaders {
  [key: string]: string;
}

/**
 * Security Headers Manager
 * Provides OWASP-compliant security headers for healthcare applications
 */
export class SecurityHeadersManager {
  private config: SecurityHeadersConfig;

  constructor(config: Partial<SecurityHeadersConfig> = {}) {
    this.config = {
      enableCSP: true,
      enableHSTS: true,
      enableFrameProtection: true,
      enableContentTypeOptions: true,
      enableReferrerPolicy: true,
      enablePermissionsPolicy: true,
      healthcareCompliant: true,
      ...config
    };
  }

  /**
   * Generate security headers based on configuration
   */
  public generateHeaders(): SecurityHeaders {
    const headers: SecurityHeaders = {};

    if (this.config.enableCSP) {
      headers['Content-Security-Policy'] = this.generateCSP();
    }

    if (this.config.enableHSTS && this.config.secureTransport === true) {
      headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
    }

    if (this.config.enableFrameProtection) {
      headers['X-Frame-Options'] = 'DENY';
    }

    if (this.config.enableContentTypeOptions) {
      headers['X-Content-Type-Options'] = 'nosniff';
    }

    if (this.config.enableReferrerPolicy) {
      headers['Referrer-Policy'] = this.config.healthcareCompliant 
        ? 'no-referrer' // Strictest for healthcare
        : 'strict-origin-when-cross-origin';
    }

    if (this.config.enablePermissionsPolicy) {
      headers['Permissions-Policy'] = this.generatePermissionsPolicy();
    }

    // Additional healthcare-specific headers
    if (this.config.healthcareCompliant) {
      this.addHealthcareHeaders(headers);
    }

    // Standard security headers
    this.addStandardSecurityHeaders(headers);

    // Custom headers
    if (this.config.customHeaders) {
      Object.assign(headers, this.config.customHeaders);
    }

    return headers;
  }

  /**
   * Generate Content Security Policy
   */
  private generateCSP(): string {
    const directives = [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'", // Allow inline styles for minimal styling
      "img-src 'self' data: https:",
      "font-src 'self'",
      "connect-src 'self'",
      "media-src 'none'",
      "object-src 'none'",
      "child-src 'none'",
      "frame-src 'none'",
      "worker-src 'none'",
      "manifest-src 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ];

    if (this.config.healthcareCompliant) {
      // Additional restrictions for healthcare compliance
      directives.push(
        "upgrade-insecure-requests",
        "block-all-mixed-content"
      );
    }

    return directives.join('; ');
  }

  /**
   * Generate Permissions Policy (formerly Feature Policy)
   */
  private generatePermissionsPolicy(): string {
    const policies = [
      'accelerometer=()',
      'ambient-light-sensor=()',
      'autoplay=()',
      'battery=()',
      'camera=()',
      'cross-origin-isolated=()',
      'display-capture=()',
      'document-domain=()',
      'encrypted-media=()',
      'execution-while-not-rendered=()',
      'execution-while-out-of-viewport=()',
      'fullscreen=()',
      'geolocation=()',
      'gyroscope=()',
      'keyboard-map=()',
      'magnetometer=()',
      'microphone=()',
      'midi=()',
      'navigation-override=()',
      'payment=()',
      'picture-in-picture=()',
      'publickey-credentials-get=()',
      'screen-wake-lock=()',
      'sync-xhr=()',
      'usb=()',
      'web-share=()',
      'xr-spatial-tracking=()'
    ];

    return policies.join(', ');
  }

  /**
   * Add healthcare-specific security headers
   */
  private addHealthcareHeaders(headers: SecurityHeaders): void {
    // Prevent caching of sensitive data. Self-attesting headers (compliance or
    // PHI-protection claims) are deliberately not emitted: a header proves nothing.
    headers['Cache-Control'] = 'no-store';
    headers['Pragma'] = 'no-cache';
    headers['Expires'] = '0';
  }

  /**
   * Add standard security headers
   */
  private addStandardSecurityHeaders(headers: SecurityHeaders): void {
    // Prevent MIME type confusion attacks
    headers['X-Content-Type-Options'] = 'nosniff';
    
    // X-XSS-Protection is intentionally omitted: the legacy auditor is removed
    // from browsers and `1; mode=block` can introduce XSS-filter side channels.

    // DNS Prefetch Control
    headers['X-DNS-Prefetch-Control'] = 'off';
    
    // Download Options (IE)
    headers['X-Download-Options'] = 'noopen';
    
    // Prevent Adobe Flash/Acrobat from loading
    headers['X-Permitted-Cross-Domain-Policies'] = 'none';
    // No CORS headers here: CORS is emitted only by generateCORSHeaders for an
    // origin that is in the configured allow-list.
  }

  /**
   * Generate CORS headers for a request.
   *
   * Returns an EMPTY object unless `requestOrigin` exactly matches an entry of
   * `allowedOrigins` (case-insensitive). There is no `*` or `null` fallback and
   * credentials are never allowed. The matched origin is echoed (never the
   * whole list) with `Vary: Origin`.
   */
  public generateCORSHeaders(
    allowedOrigins: readonly string[] = [],
    requestOrigin?: string
  ): SecurityHeaders {
    const headers: SecurityHeaders = {};
    if (!requestOrigin) {
      return headers;
    }
    const wanted = requestOrigin.toLowerCase();
    if (!allowedOrigins.some((o) => o !== '*' && o.toLowerCase() === wanted)) {
      return headers;
    }

    headers['Access-Control-Allow-Origin'] = requestOrigin;
    headers['Vary'] = 'Origin';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
    headers['Access-Control-Max-Age'] = '300';
    return headers;
  }

  /**
   * Validate request against security requirements
   */
  public validateRequest(request: {
    headers: Record<string, string>;
    method: string;
    url: string;
    userAgent?: string;
  }): {
    valid: boolean;
    violations: string[];
    riskLevel: 'low' | 'medium' | 'high';
  } {
    const violations: string[] = [];
    let riskLevel: 'low' | 'medium' | 'high' = 'low';

    // Check for required security headers in requests
    if (!request.headers['user-agent']) {
      violations.push('Missing User-Agent header');
      riskLevel = 'medium';
    }

    // Check for suspicious patterns in User-Agent
    if (request.userAgent) {
      const suspiciousPatterns = [
        /bot/i,
        /crawler/i,
        /scanner/i,
        /wget/i,
        /curl/i
      ];

      if (suspiciousPatterns.some(pattern => pattern.test(request.userAgent!))) {
        violations.push('Suspicious User-Agent detected');
        riskLevel = 'medium';
      }
    }

    // Check for HTTP method restrictions
    const allowedMethods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'HEAD'];
    if (!allowedMethods.includes(request.method.toUpperCase())) {
      violations.push(`HTTP method ${request.method} not allowed`);
      riskLevel = 'high';
    }

    // Healthcare-specific validations
    if (this.config.healthcareCompliant) {
      // Check for HTTPS requirement (in production)
      if (!request.url.startsWith('https://') && process.env.NODE_ENV === 'production') {
        violations.push('HTTPS required for healthcare compliance');
        riskLevel = 'high';
      }

      // Check for PHI-related endpoints without proper authorization
      if (this.isPHIEndpoint(request.url) && !request.headers.authorization) {
        violations.push('PHI endpoint accessed without authorization');
        riskLevel = 'high';
      }
    }

    return {
      valid: violations.length === 0,
      violations,
      riskLevel
    };
  }

  /**
   * Check if endpoint handles PHI data
   */
  private isPHIEndpoint(url: string): boolean {
    // Derived from the R4 registry: any path segment naming a resource type
    // whose PHI level is IDENTIFIABLE or RESTRICTED. (Previously a hand-kept
    // list of eight types, which missed the other patient-linked R4 types.)
    const segments = url.split(/[?#]/)[0].split('/');
    return segments.some(segment => {
      if (!isR4ResourceType(segment)) return false;
      const level = levelOf(segment);
      return level === PHILevel.IDENTIFIABLE || level === PHILevel.RESTRICTED;
    });
  }

  /**
   * Generate security report
   */
  public generateSecurityReport(): {
    configuration: SecurityHeadersConfig;
    headers: SecurityHeaders;
    complianceLevel: 'basic' | 'enhanced' | 'healthcare';
    recommendations: string[];
  } {
    const headers = this.generateHeaders();
    const recommendations: string[] = [];

    // Check configuration completeness
    if (!this.config.enableCSP) {
      recommendations.push('Enable Content Security Policy for XSS protection');
    }

    if (!this.config.enableHSTS) {
      recommendations.push('Enable HTTP Strict Transport Security');
    }

    if (!this.config.healthcareCompliant) {
      recommendations.push('Enable healthcare compliance mode for enhanced security');
    }

    // Determine compliance level
    let complianceLevel: 'basic' | 'enhanced' | 'healthcare' = 'basic';
    
    if (this.config.healthcareCompliant) {
      complianceLevel = 'healthcare';
    } else if (Object.keys(headers).length >= 10) {
      complianceLevel = 'enhanced';
    }

    return {
      configuration: this.config,
      headers,
      complianceLevel,
      recommendations
    };
  }

  /**
   * Update configuration
   */
  public updateConfig(updates: Partial<SecurityHeadersConfig>): void {
    this.config = { ...this.config, ...updates };
  }

  /**
   * Get current configuration
   */
  public getConfig(): SecurityHeadersConfig {
    return { ...this.config };
  }
}