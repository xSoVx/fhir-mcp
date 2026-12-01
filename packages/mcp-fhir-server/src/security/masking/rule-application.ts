import type { MaskingRule } from '../../types/phi-types.js';
import type { JsonObject } from '../json-types.js';
import { hashReferenceAware } from './reference-pass.js';
import type { PseudonymSource } from './types.js';

/**
 * Declared-rule application: walks a `MaskingRule` dot-path and applies one of
 * the five masking types (`remove`, `replace`, `hash`, `partial`, `aggregate`).
 * The structural passes are separate modules; this is only the rule layer.
 */

interface FieldMaskingOptions {
  preserveFormat?: boolean;
  replacement?: string;
  condition?: string;
}

/** Apply a rule list to one resource, without recursing into nested ones. */
export function applyOwnRules(
  resource: JsonObject,
  rules: MaskingRule[],
  p: PseudonymSource
): void {
  if (!Array.isArray(rules) || rules.length === 0) {
    return;
  }
  rules.forEach(rule => {
    applyMaskingRule(resource, rule, p);
  });
}

/**
 * Apply a single masking rule
 */
function applyMaskingRule(resource: JsonObject, rule: MaskingRule, p: PseudonymSource): void {
  const { field, maskingType, preserveFormat, replacement, condition } = rule;

  // Handle wildcard masking (remove all fields except resourceType)
  if (field === '*') {
    // `id` is spared so a fully-stripped resource still tells the consumer
    // WHICH resource it was, and is distinguishable from redactedStub()'s
    // bare `{ resourceType }` fail-closed marker.
    //
    // That was a LEAK until lane I: the audit found a RESTRICTED resource
    // reduced to `{ resourceType, id }` where `id` was the real,
    // dereferenceable server id -- the wildcard deleted every field and then
    // handed back the primary key. It is safe now only because
    // pseudonymiseLogicalIds() has already replaced `id` with a session
    // token before this runs. Do not reorder those two.
    Object.keys(resource).forEach(key => {
      if (key !== 'resourceType' && key !== 'id') {
        delete resource[key];
      }
    });
    return;
  }

  // Apply field-specific masking
  applyFieldMasking(resource, field, maskingType, p, {
    preserveFormat,
    replacement,
    condition
  });
}

/**
 * Apply masking to specific fields
 */
function applyFieldMasking(
  rawObj: unknown,
  fieldPath: string,
  maskingType: MaskingRule['maskingType'],
  p: PseudonymSource,
  options: FieldMaskingOptions = {}
): void {
  if (!rawObj || typeof rawObj !== 'object') return;
  const obj = rawObj as JsonObject;

  // Handle array indices in field path
  const pathParts = fieldPath.split('.');
  const currentField = pathParts[0];
  const remainingPath = pathParts.slice(1).join('.');

  // If this is the target field, apply masking
  if (pathParts.length === 1) {
    if (Object.prototype.hasOwnProperty.call(obj, currentField)) {
      obj[currentField] = maskValue(obj[currentField], maskingType, p, options);
    }
    return;
  }

  // Navigate deeper into the object structure
  if (obj[currentField]) {
    if (Array.isArray(obj[currentField])) {
      // Handle array fields
      (obj[currentField] as unknown[]).forEach((item: unknown) => {
        if (typeof item === 'object') {
          applyFieldMasking(item, remainingPath, maskingType, p, options);
        }
      });
    } else if (typeof obj[currentField] === 'object') {
      // Handle nested objects
      applyFieldMasking(obj[currentField], remainingPath, maskingType, p, options);
    }
  }
}

/**
 * Mask a specific value based on masking type
 */
function maskValue(
  value: unknown,
  maskingType: MaskingRule['maskingType'],
  p: PseudonymSource,
  options: FieldMaskingOptions = {}
): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  switch (maskingType) {
    case 'remove':
      return undefined; // Will be deleted by JSON.stringify

    case 'replace':
      return options.replacement || '***';

    case 'hash':
      // Reference-aware: see hashReferenceAware(). A 'hash' aimed at a
      // Reference must produce the SAME token the structural pass produced,
      // not an HMAC of the stringified object.
      return hashReferenceAware(value, p);

    case 'partial':
      return partialMask(value, options.preserveFormat);

    case 'aggregate':
      return aggregateValue(value);

    default:
      return value;
  }
}

/**
 * Apply partial masking to preserve some information
 */
function partialMask(value: unknown, preserveFormat: boolean = false): string {
  const stringValue = String(value);

  if (stringValue.length <= 2) {
    return '*'.repeat(stringValue.length);
  }

  // Handle different value types
  if (preserveFormat) {
    // Preserve format for structured data
    if (stringValue.includes('@')) {
      // Email: show first letter and domain
      const [local, domain] = stringValue.split('@');
      return `${local[0]}***@${domain}`;
    }

    if (stringValue.includes('-')) {
      // Phone/ID numbers: mask middle parts
      const parts = stringValue.split('-');
      return parts.map((part, index) =>
        index === 0 || index === parts.length - 1
          ? part
          : '*'.repeat(part.length)
      ).join('-');
    }
  }

  // Default partial masking: show first and last character
  if (stringValue.length <= 4) {
    return stringValue[0] + '*'.repeat(stringValue.length - 2) + stringValue.slice(-1);
  }

  return stringValue.substring(0, 2) +
         '*'.repeat(stringValue.length - 4) +
         stringValue.slice(-2);
}

/**
 * Aggregate value for statistical use
 */
function aggregateValue(value: unknown): string {
  if (typeof value === 'number') {
    // Round numbers to ranges
    if (value < 10) return '<10';
    if (value < 100) return `${Math.floor(value / 10) * 10}-${Math.floor(value / 10) * 10 + 9}`;
    return `${Math.floor(value / 100) * 100}+`;
  }

  if (typeof value === 'string') {
    // Categorize strings
    if (/\d{4}-\d{2}-\d{2}/.test(value)) {
      // Date: show year only
      return value.substring(0, 4);
    }

    if (value.length < 5) return 'short';
    if (value.length < 20) return 'medium';
    return 'long';
  }

  return 'aggregated';
}

/**
 * Validate that masking was applied correctly
 */
export function validateMasking(original: unknown, masked: unknown, rules: MaskingRule[]): {
  valid: boolean;
  violations: string[];
} {
  const violations: string[] = [];

  rules.forEach(rule => {
    const originalValue = getFieldValue(original, rule.field);
    const maskedValue = getFieldValue(masked, rule.field);

    // Check that sensitive data was properly masked
    if (rule.maskingType === 'remove' && maskedValue !== undefined) {
      violations.push(`Field ${rule.field} should have been removed`);
    }

    if (rule.maskingType === 'replace' && maskedValue === originalValue) {
      violations.push(`Field ${rule.field} should have been replaced`);
    }

    if (rule.maskingType === 'hash' && maskedValue === originalValue) {
      violations.push(`Field ${rule.field} should have been hashed`);
    }
  });

  return {
    valid: violations.length === 0,
    violations
  };
}

/**
 * Get field value using dot notation path
 */
function getFieldValue(obj: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>((current, key) => {
    const record = current as JsonObject | null | undefined;
    return record && record[key] !== undefined ? record[key] : undefined;
  }, obj);
}
