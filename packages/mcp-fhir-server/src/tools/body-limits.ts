/**
 * Request body limits, checked by the security gate BEFORE any schema parse so
 * a pathological argument object is refused without being walked by zod.
 *
 * This is the only part of the former `InputValidator` that cannot be a zod
 * refinement: a refinement runs after the parse, and the point here is to bound
 * the work done before it.
 */

export interface BodyLimits {
  /** Largest accepted body (UTF-8 bytes of its JSON form). Default 1 MiB. */
  maxBytes?: number;
  /** Deepest accepted object/array nesting. Default 32. */
  maxDepth?: number;
}

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
export const DEFAULT_MAX_BODY_DEPTH = 32;

/** A value-free reason; never the offending content. */
export type BodyLimitFailure = 'body_too_deep' | 'body_too_large' | 'body_not_serialisable';

/**
 * Check body depth and size. Depth is measured first and iteratively, so a
 * pathological or cyclic structure is rejected without recursion or
 * serialisation. Returns the failure code, or null when the body is within limits.
 * Non-object values have nothing to bound and pass (the schema rejects them).
 */
export function checkBodyLimits(body: unknown, limits: BodyLimits = {}): BodyLimitFailure | null {
  if (body === null || typeof body !== 'object') {
    return null;
  }
  const maxBytes = limits.maxBytes ?? DEFAULT_MAX_BODY_BYTES;
  const maxDepth = limits.maxDepth ?? DEFAULT_MAX_BODY_DEPTH;

  const stack: Array<{ node: object; depth: number }> = [{ node: body, depth: 1 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (depth > maxDepth) {
      return 'body_too_deep';
    }
    for (const child of Object.values(node)) {
      if (child !== null && typeof child === 'object') {
        stack.push({ node: child as object, depth: depth + 1 });
      }
    }
  }

  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(body);
  } catch {
    return 'body_not_serialisable';
  }
  if (serialized !== undefined && Buffer.byteLength(serialized, 'utf8') > maxBytes) {
    return 'body_too_large';
  }
  return null;
}
