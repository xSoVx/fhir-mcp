import { PHILevel } from '../types/phi-types.js';
import type { RateLimitDenialReason } from './denial-reasons.js';

export interface RateLimitConfig {
  windowMs: number; // Time window in milliseconds
  maxRequests: number; // Max requests per window
  skipSuccessfulRequests?: boolean;
  skipFailedRequests?: boolean;
  keyGenerator?: (request: RateLimitRequest) => string;
  onLimitReached?: (key: string, request: RateLimitRequest) => void;
}

export interface RateLimitRequest {
  userId?: string;
  sessionId: string;
  /**
   * Stable per-connection id supplied by the transport. Limits and the burst
   * heuristic are keyed on this value. `sessionId` is the fallback for callers
   * that have not been migrated yet.
   */
  connectionId?: string;
  operation: string;
  resourceType?: string;
  phiLevel?: PHILevel;
  ipAddress?: string;
  userAgent?: string;
}

/** Per-minute ceiling of the built-in `phi_access` bucket. */
export const PHI_ACCESS_MAX_REQUESTS = 20;

/**
 * The `phi_strict` override registered by both entry points.
 *
 * Keyed on the transport's connection id (falling back to the session id),
 * never on `userId`, so one principal cannot widen its budget by opening more
 * connections and anonymous callers do not share one bucket. Its ceiling is
 * capped at `phi_access`: a "strict" bucket must never be looser than the
 * bucket it replaces, whatever the PHI mode.
 */
export function phiStrictRateLimit(phiMode: string): RateLimitConfig {
  return {
    windowMs: 60 * 1000,
    maxRequests: Math.min(phiMode === 'safe' ? 10 : 50, PHI_ACCESS_MAX_REQUESTS),
    keyGenerator: (req: RateLimitRequest) => `phi_strict:${req.connectionId || req.sessionId}`
  };
}

export interface RateLimitResult {
  allowed: boolean;
  remainingRequests: number;
  resetTime: Date;
  /** A typed code, never free text. Present only when `allowed` is false. */
  reason?: RateLimitDenialReason;
}

export interface RateLimitStats {
  totalRequests: number;
  allowedRequests: number;
  blockedRequests: number;
  activeKeys: number;
}

export interface RateLimiterOptions {
  /** Clock returning epoch milliseconds. Injectable for deterministic tests. */
  now?: () => number;
  /** Max entries kept in each of `requestCounts` and `suspiciousActivity`. */
  maxEntries?: number;
  /** Suspicion entries idle longer than this are deleted, regardless of score. */
  suspicionTtlMs?: number;
  /** Duration of a block applied for suspicious activity. */
  blockDurationMs?: number;
  /** Suspicion points removed per minute of elapsed time. */
  decayPerMinute?: number;
  /** Cleanup interval; the timer is unref'd so it never keeps the process alive. */
  cleanupIntervalMs?: number;
}

interface RequestCountEntry {
  count: number;
  resetTime: number;
}

interface SuspicionEntry {
  score: number;
  lastActivity: number;
  blockedUntil?: number;
}

const SUSPICION_THRESHOLD = 100;
const ABUSE_PENALTY = 20;

/**
 * Rate Limiting and Abuse Prevention System
 * Provides configurable rate limiting with PHI-aware restrictions
 */
export class RateLimiter {
  // Map iteration order is used as LRU order: entries are re-inserted on touch.
  private requestCounts = new Map<string, RequestCountEntry>();
  // Manually blocked IPs: address -> expiry (epoch ms), or null for no expiry.
  private blockedIPs = new Map<string, number | null>();
  private suspiciousActivity = new Map<string, SuspicionEntry>();

  // Default configurations for different operation types
  private configs = new Map<string, RateLimitConfig>();

  private readonly now: () => number;
  private readonly maxEntries: number;
  private readonly suspicionTtlMs: number;
  private readonly blockDurationMs: number;
  private readonly decayPerMinute: number;
  private cleanupTimer?: NodeJS.Timeout;

  constructor(options: RateLimiterOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.maxEntries = options.maxEntries ?? 10_000;
    this.suspicionTtlMs = options.suspicionTtlMs ?? 60 * 60 * 1000;
    this.blockDurationMs = options.blockDurationMs ?? 15 * 60 * 1000;
    this.decayPerMinute = options.decayPerMinute ?? 10;

    this.initializeDefaultConfigs();

    // Clean up expired entries every minute. unref() so an idle limiter does
    // not keep the process (or a test run) alive.
    this.cleanupTimer = setInterval(() => this.cleanup(), options.cleanupIntervalMs ?? 60 * 1000);
    this.cleanupTimer.unref();
  }

  /**
   * Stop the cleanup timer.
   */
  public dispose(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = undefined;
    }
  }

  /**
   * Identity that limits are keyed on.
   */
  private connectionKey(request: RateLimitRequest): string {
    return request.connectionId || request.sessionId;
  }

  /**
   * Initialize default rate limiting configurations
   */
  private initializeDefaultConfigs(): void {
    // General API operations
    this.configs.set('default', {
      windowMs: 60 * 1000, // 1 minute
      maxRequests: 100,
      keyGenerator: (req) => `default:${this.connectionKey(req)}`
    });

    // PHI-sensitive operations (stricter limits)
    this.configs.set('phi_access', {
      windowMs: 60 * 1000, // 1 minute
      maxRequests: PHI_ACCESS_MAX_REQUESTS,
      keyGenerator: (req) => `phi:${this.connectionKey(req)}`
    });

    // Search operations
    this.configs.set('search', {
      windowMs: 60 * 1000, // 1 minute
      maxRequests: 50,
      keyGenerator: (req) => `search:${this.connectionKey(req)}`
    });

    // Create/Update operations (write operations)
    this.configs.set('write', {
      windowMs: 60 * 1000, // 1 minute
      maxRequests: 10,
      keyGenerator: (req) => `write:${this.connectionKey(req)}`
    });

    // IP-based limiting (for anonymous requests)
    this.configs.set('ip_based', {
      windowMs: 60 * 1000, // 1 minute
      maxRequests: 200,
      keyGenerator: (req) => `ip:${req.ipAddress || 'unknown'}`
    });
  }

  /**
   * Check if request should be rate limited
   */
  public checkRateLimit(request: RateLimitRequest): RateLimitResult {
    const nowMs = this.now();

    // Check if IP is blocked (time-limited when a duration was given)
    if (request.ipAddress && this.isIPBlockedAt(request.ipAddress, nowMs)) {
      const expiry = this.blockedIPs.get(request.ipAddress);
      return {
        allowed: false,
        remainingRequests: 0,
        resetTime: new Date(expiry ?? nowMs + 24 * 60 * 60 * 1000),
        reason: 'ip_blocked'
      };
    }

    // Check for suspicious activity
    const suspiciousResult = this.checkSuspiciousActivity(request, nowMs);
    if (!suspiciousResult.allowed) {
      return suspiciousResult;
    }

    // Determine which rate limit configuration to use
    const configKey = this.selectConfig(request);
    const config = this.configs.get(configKey) || this.configs.get('default')!;

    // Generate rate limit key
    const rateLimitKey = this.rateLimitKeyFor(configKey, config, request);

    let requestData = this.requestCounts.get(rateLimitKey);

    // Initialize or reset if outside window
    if (!requestData || requestData.resetTime <= nowMs) {
      requestData = { count: 0, resetTime: nowMs + config.windowMs };
    }
    this.touch(this.requestCounts, rateLimitKey, requestData);

    // Check if limit exceeded
    if (requestData.count >= config.maxRequests) {
      // Record abuse attempt
      this.recordAbuseAttempt(request, nowMs);

      return {
        allowed: false,
        remainingRequests: 0,
        resetTime: new Date(requestData.resetTime),
        reason: 'rate_limited'
      };
    }

    // Increment request count
    requestData.count++;

    return {
      allowed: true,
      remainingRequests: config.maxRequests - requestData.count,
      resetTime: new Date(requestData.resetTime)
    };
  }

  private rateLimitKeyFor(configKey: string, config: RateLimitConfig, request: RateLimitRequest): string {
    return config.keyGenerator
      ? config.keyGenerator(request)
      : `${configKey}:${this.connectionKey(request)}`;
  }

  /**
   * Insert or refresh an entry as most recently used, evicting the least
   * recently used entries once the map exceeds its bound.
   */
  private touch<V>(map: Map<string, V>, key: string, value: V): void {
    map.delete(key);
    map.set(key, value);
    while (map.size > this.maxEntries) {
      const oldest = map.keys().next();
      if (oldest.done) break;
      map.delete(oldest.value);
    }
  }

  /**
   * Select appropriate rate limit configuration
   */
  private selectConfig(request: RateLimitRequest): string {
    // PHI-sensitive operations. `phi_strict` is registered by the server
    // (via rateLimitOverrides) from the PHI mode; use it when present.
    if (request.phiLevel === PHILevel.IDENTIFIABLE || request.phiLevel === PHILevel.RESTRICTED) {
      return this.configs.has('phi_strict') ? 'phi_strict' : 'phi_access';
    }

    // Write operations
    if (request.operation.includes('create') || request.operation.includes('update')) {
      return 'write';
    }

    // Search operations
    if (request.operation.includes('search')) {
      return 'search';
    }

    // IP-based limiting for anonymous requests
    if (!request.userId && request.ipAddress) {
      return 'ip_based';
    }

    return 'default';
  }

  /**
   * Score after applying time-based decay up to `nowMs`. Pure; does not mutate.
   */
  private decayedScore(entry: SuspicionEntry, nowMs: number): number {
    const minutes = Math.max(0, nowMs - entry.lastActivity) / 60_000;
    return Math.max(0, entry.score - this.decayPerMinute * minutes);
  }

  /**
   * Check for suspicious activity patterns. Keyed per connection, so one
   * connection's burst cannot lock out other connections of the same principal.
   */
  private checkSuspiciousActivity(request: RateLimitRequest, nowMs: number): RateLimitResult {
    const key = this.connectionKey(request);

    const existing = this.suspiciousActivity.get(key);

    // Enforce an active time-limited block without extending it.
    if (existing?.blockedUntil !== undefined) {
      if (existing.blockedUntil > nowMs) {
        this.touch(this.suspiciousActivity, key, existing);
        return {
          allowed: false,
          remainingRequests: 0,
          resetTime: new Date(existing.blockedUntil),
          reason: 'suspicious_activity'
        };
      }
      // Block expired
      existing.blockedUntil = undefined;
    }

    let suspicious: SuspicionEntry;
    if (!existing) {
      // First sight of a connection is never a burst.
      suspicious = { score: 0, lastActivity: nowMs };
    } else {
      const timeDiff = nowMs - existing.lastActivity;
      suspicious = {
        score: this.decayedScore(existing, nowMs),
        lastActivity: nowMs,
        blockedUntil: existing.blockedUntil
      };

      // Rapid fire requests (< 100ms apart) increase suspicion score
      if (timeDiff < 100) {
        suspicious.score += 10;
      } else if (timeDiff < 1000) {
        suspicious.score += 5;
      }
    }

    if (suspicious.score > SUSPICION_THRESHOLD) {
      suspicious.blockedUntil = nowMs + this.blockDurationMs;
      this.touch(this.suspiciousActivity, key, suspicious);

      return {
        allowed: false,
        remainingRequests: 0,
        resetTime: new Date(suspicious.blockedUntil),
        reason: 'suspicious_activity'
      };
    }

    this.touch(this.suspiciousActivity, key, suspicious);

    return {
      allowed: true,
      remainingRequests: 100,
      resetTime: new Date(nowMs)
    };
  }

  /**
   * Record abuse attempt: raises the connection's suspicion score.
   * No console output: this runs on a stdio server where stderr is shared.
   */
  private recordAbuseAttempt(request: RateLimitRequest, nowMs: number): void {
    const key = this.connectionKey(request);
    const suspicious = this.suspiciousActivity.get(key);
    if (suspicious) {
      // Fold decay in first so the penalty is added to the current score.
      suspicious.score = this.decayedScore(suspicious, nowMs) + ABUSE_PENALTY;
      suspicious.lastActivity = nowMs;
      this.touch(this.suspiciousActivity, key, suspicious);
    }
  }

  /**
   * Add custom rate limit configuration
   */
  public addConfig(name: string, config: RateLimitConfig): void {
    this.configs.set(name, config);
  }

  /**
   * Update existing rate limit configuration
   */
  public updateConfig(name: string, updates: Partial<RateLimitConfig>): void {
    const existing = this.configs.get(name);
    if (existing) {
      this.configs.set(name, { ...existing, ...updates });
    }
  }

  /**
   * Block an IP address. With a duration the block expires by time (checked on
   * read, no timer); without one it lasts until `unblockIP`.
   */
  public blockIP(ipAddress: string, duration?: number): void {
    this.blockedIPs.set(ipAddress, duration ? this.now() + duration : null);
  }

  /**
   * Unblock an IP address
   */
  public unblockIP(ipAddress: string): void {
    this.blockedIPs.delete(ipAddress);
  }

  private isIPBlockedAt(ipAddress: string, nowMs: number): boolean {
    if (!this.blockedIPs.has(ipAddress)) return false;
    const expiry = this.blockedIPs.get(ipAddress);
    if (expiry === null || expiry === undefined) return true;
    if (expiry > nowMs) return true;
    this.blockedIPs.delete(ipAddress);
    return false;
  }

  /**
   * Check if IP is blocked
   */
  public isIPBlocked(ipAddress: string): boolean {
    return this.isIPBlockedAt(ipAddress, this.now());
  }

  /**
   * Get current rate limit status for a request
   */
  public getStatus(request: RateLimitRequest): {
    configUsed: string;
    currentCount: number;
    maxRequests: number;
    resetTime: Date;
    isBlocked: boolean;
  } {
    const nowMs = this.now();
    const configKey = this.selectConfig(request);
    const config = this.configs.get(configKey) || this.configs.get('default')!;
    const rateLimitKey = this.rateLimitKeyFor(configKey, config, request);

    const requestData = this.requestCounts.get(rateLimitKey);
    const suspicion = this.suspiciousActivity.get(this.connectionKey(request));
    const isBlocked =
      (request.ipAddress ? this.isIPBlockedAt(request.ipAddress, nowMs) : false) ||
      (suspicion?.blockedUntil !== undefined && suspicion.blockedUntil > nowMs);

    return {
      configUsed: configKey,
      currentCount: requestData?.count || 0,
      maxRequests: config.maxRequests,
      resetTime: new Date(requestData?.resetTime ?? nowMs),
      isBlocked
    };
  }

  /**
   * Get rate limiter statistics
   */
  public getStats(): RateLimitStats {
    let totalRequests = 0;
    let allowedRequests = 0;

    for (const data of this.requestCounts.values()) {
      totalRequests += data.count;
      allowedRequests += data.count; // All stored requests were allowed
    }

    return {
      totalRequests,
      allowedRequests,
      blockedRequests: 0, // TODO: Implement blocked request counter
      activeKeys: this.requestCounts.size
    };
  }

  /**
   * Clean up expired entries
   */
  private cleanup(): void {
    const nowMs = this.now();

    // Clean up expired request counts
    for (const [key, data] of this.requestCounts.entries()) {
      if (data.resetTime <= nowMs) {
        this.requestCounts.delete(key);
      }
    }

    // Suspicion entries are deleted by age alone (idle longer than the TTL),
    // never by score: a zero score must not be required for eviction.
    for (const [key, data] of this.suspiciousActivity.entries()) {
      if (nowMs - data.lastActivity > this.suspicionTtlMs) {
        this.suspiciousActivity.delete(key);
      }
    }

    // Drop expired IP blocks
    for (const ip of Array.from(this.blockedIPs.keys())) {
      this.isIPBlockedAt(ip, nowMs);
    }
  }

  /**
   * Reset rate limits for a specific key
   */
  public resetLimits(key: string): void {
    // Find and remove matching keys
    for (const rateLimitKey of Array.from(this.requestCounts.keys())) {
      if (rateLimitKey.includes(key)) {
        this.requestCounts.delete(rateLimitKey);
      }
    }

    // Reset suspicious activity
    this.suspiciousActivity.delete(key);
  }

  /**
   * Clear both the request-count and suspicion maps.
   */
  public resetAll(): void {
    this.requestCounts.clear();
    this.suspiciousActivity.clear();
  }
}
