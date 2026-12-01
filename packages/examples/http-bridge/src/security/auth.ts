import { createHash, timingSafeEqual } from 'crypto';
import { Request, Response, NextFunction } from 'express';

function sha256(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

/** Extract a presented credential from `Authorization: Bearer` or `X-API-Key`. */
function presentedCredential(req: Request): string | undefined {
  const authorization = req.get('Authorization');
  if (authorization) {
    const match = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
    if (match) return match[1];
  }
  const apiKey = req.get('X-API-Key');
  return apiKey && apiKey.trim() !== '' ? apiKey.trim() : undefined;
}

/**
 * Build middleware that requires a configured bearer token or API key.
 * Credentials are compared by SHA-256 digest with a constant-time comparison.
 * On success `res.locals.identity` holds a stable, non-reversible identity
 * (a digest prefix) that rate limiters key on; the credential itself is never stored.
 */
export function createAuthenticator(tokens: string[]) {
  const accepted = tokens.map(token => {
    const digest = sha256(token);
    return { digest, identity: `key:${digest.toString('hex').slice(0, 16)}` };
  });

  return (req: Request, res: Response, next: NextFunction): void => {
    const presented = presentedCredential(req);
    let matched: string | undefined;

    if (presented !== undefined) {
      const presentedDigest = sha256(presented);
      // Compare against every configured credential; do not stop early.
      for (const entry of accepted) {
        if (timingSafeEqual(presentedDigest, entry.digest)) matched = entry.identity;
      }
    }

    if (matched === undefined) {
      if (typeof res.locals.recordFailedAttempt === 'function') res.locals.recordFailedAttempt();
      res.setHeader('WWW-Authenticate', 'Bearer');
      res.status(401).json({
        error: 'Unauthorized',
        message: 'A valid bearer token or API key is required',
        timestamp: new Date().toISOString()
      });
      return;
    }

    res.locals.identity = matched;
    res.locals.authenticated = true;
    next();
  };
}
