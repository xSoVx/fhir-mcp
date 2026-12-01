import type { JsonObject } from '../json-types.js';

/**
 * Deep clone an object.
 *
 * Cycle-aware: a self-referencing `contained[]` would otherwise recurse until
 * the stack blows. Shared references are preserved (the same input node maps to
 * the same cloned node), which is why every pass is visited-once.
 */
export function deepClone(obj: unknown, seen: WeakMap<object, unknown> = new WeakMap()): unknown {
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }

  if (obj instanceof Date) {
    return new Date(obj.getTime());
  }

  const existing = seen.get(obj);
  if (existing) {
    return existing;
  }

  if (Array.isArray(obj)) {
    const clonedArray: unknown[] = [];
    seen.set(obj, clonedArray);
    obj.forEach(item => clonedArray.push(deepClone(item, seen)));
    return clonedArray;
  }

  const cloned: JsonObject = {};
  seen.set(obj, cloned);
  Object.keys(obj).forEach(key => {
    cloned[key] = deepClone((obj as JsonObject)[key], seen);
  });

  return cloned;
}
