import rateLimit, { MemoryStore } from 'express-rate-limit';
import slowDown from 'express-slow-down';
import { Request, Response, NextFunction } from 'express';

/** Address of the client as Express sees it (the socket address unless `trust proxy` names a proxy). */
function clientAddress(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

/**
 * Key limits on the authenticated identity when the route ran after
 * authentication, otherwise on the client address. Header values are never
 * used as keys, so rotating `X-API-Key` values cannot mint fresh buckets.
 */
function keyFor(prefix: string) {
  return (req: Request, res: Response): string => {
    const identity: unknown = res.locals.identity;
    return typeof identity === 'string' ? `${prefix}:${identity}` : `${prefix}:ip:${clientAddress(req)}`;
  };
}

export interface LimiterOptions {
  /** Unique name; used as the key prefix. */
  name: string;
  windowMs: number;
  max: number;
  message: string;
}

/**
 * Create one rate limiter with its own store, window and key prefix.
 * Limiters never share a store, so a burst on one route cannot consume another route's budget.
 */
export function createRateLimiter(options: LimiterOptions) {
  return rateLimit({
    windowMs: options.windowMs,
    max: options.max,
    message: {
      error: 'Too many requests',
      message: options.message,
      timestamp: new Date().toISOString()
    },
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: keyFor(options.name),
    store: new MemoryStore(),
    skip: (req: Request) => req.path === '/health'
  });
}

/** Pre-authentication limiter keyed on the client address; protects the auth check itself. */
export const createGeneralRateLimit = () => createRateLimiter({
  name: 'general',
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'Rate limit exceeded. Maximum 100 requests per 15 minutes.'
});

/** Limits read-style routes. Create one per route so each route has its own store. */
export function createReadLimiter(name: string) {
  return createRateLimiter({
    name,
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: 'Rate limit exceeded. Maximum 50 requests per 15 minutes.'
  });
}

/** Limits write routes. Create one per route so each route has its own store. */
export function createWriteLimiter(name: string) {
  return createRateLimiter({
    name,
    windowMs: 60 * 60 * 1000,
    max: 10,
    message: 'Write rate limit exceeded. Maximum 10 write operations per hour.'
  });
}

/** Progressive delay for repeated requests, keyed on the client address. */
export const createProgressiveDelay = () => slowDown({
  windowMs: 5 * 60 * 1000,
  delayAfter: 10,
  delayMs: (used: number) => (used - 10) * 500,
  maxDelayMs: 10000,
  keyGenerator: keyFor('delay'),
  store: new MemoryStore(),
  skip: (req: Request) => req.path === '/health'
});

// Suspicious activity detection
export class SuspiciousActivityDetector {
  private failedAttempts: Map<string, { count: number; firstAttempt: number }> = new Map();
  private blockedIPs: Map<string, number> = new Map(); // address -> block expiry time

  recordFailedAttempt(ip: string): void {
    const now = Date.now();
    const existing = this.failedAttempts.get(ip);

    if (!existing || now - existing.firstAttempt > 60000) {
      this.failedAttempts.set(ip, { count: 1, firstAttempt: now });
      return;
    }

    existing.count++;
    // Block after 5 failed attempts in 1 minute, for 15 minutes.
    if (existing.count >= 5) {
      this.blockedIPs.set(ip, now + 15 * 60 * 1000);
      this.failedAttempts.delete(ip);
      console.warn('Suspicious activity detected; client address temporarily blocked');
    }
  }

  isBlocked(ip: string): boolean {
    const blockExpiry = this.blockedIPs.get(ip);
    if (blockExpiry && Date.now() < blockExpiry) return true;
    if (blockExpiry) this.blockedIPs.delete(ip);
    return false;
  }

  clearIP(ip: string): void {
    this.blockedIPs.delete(ip);
    this.failedAttempts.delete(ip);
  }
}

// Middleware to check for blocked client addresses
export const createCheckBlocked = (detector: SuspiciousActivityDetector) => (req: Request, res: Response, next: NextFunction): void => {
  if (detector.isBlocked(clientAddress(req))) {
    res.status(429).json({
      error: 'Client temporarily blocked',
      message: 'Your address has been temporarily blocked due to suspicious activity',
      retryAfter: '15 minutes',
      timestamp: new Date().toISOString()
    });
    return;
  }
  next();
};

// Middleware that exposes a failed-attempt recorder to later middleware (e.g. authentication)
export const createRecordFailedAttempt = (detector: SuspiciousActivityDetector) => (req: Request, res: Response, next: NextFunction): void => {
  const ip = clientAddress(req);
  res.locals.recordFailedAttempt = () => {
    detector.recordFailedAttempt(ip);
  };
  next();
};

interface HttpError {
  status?: number;
  statusCode?: number;
}

// Error handler that records failed attempts for certain error types
// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function handleSuspiciousErrors(err: HttpError, req: Request, res: Response, next: NextFunction): void {
  const statusCode = err.status || err.statusCode || 500;

  if (statusCode === 400 || statusCode === 401 || statusCode === 403) {
    if (typeof res.locals.recordFailedAttempt === 'function') {
      res.locals.recordFailedAttempt();
    }
  }

  next(err);
}
