/**
 * URL safety helpers shared by the FHIR and terminology providers.
 *
 * Every function throws a fixed-message Error before any network request is
 * made. Messages never echo the rejected value.
 */

const RESOURCE_TYPE_PATTERN = /^[A-Z][A-Za-z]{1,63}$/;
const RESOURCE_ID_PATTERN = /^[A-Za-z0-9\-.]{1,64}$/;
const IF_MATCH_PATTERN = /^[A-Za-z0-9\-_.]{1,64}$/;

/**
 * The ONE definition of a valid `_elements` entry (FHIR element path). The tool
 * schemas (`tools/schemas.ts`) and the provider both use these.
 */
export const ELEMENT_PATTERN = /^[a-zA-Z][a-zA-Z0-9]*(\.[a-zA-Z][a-zA-Z0-9]*)*$/;
export const ELEMENT_MAX_LENGTH = 128;

function rejectUnsafeChars(value: string): void {
  if (
    value.includes('..') ||
    value.includes('/') ||
    value.includes('\\') ||
    value.includes('?') ||
    value.includes('#') ||
    value.startsWith('//')
  ) {
    throw new Error('Unsafe URL segment');
  }
}

export function assertSafeResourceType(value: string): string {
  if (typeof value !== 'string') throw new Error('Invalid resource type');
  rejectUnsafeChars(value);
  if (!RESOURCE_TYPE_PATTERN.test(value)) throw new Error('Invalid resource type');
  return value;
}

export function assertSafeResourceId(value: string): string {
  if (typeof value !== 'string') throw new Error('Invalid resource id');
  rejectUnsafeChars(value);
  // A segment made only of dots ('.') would be normalised away by URL parsers.
  if (!RESOURCE_ID_PATTERN.test(value) || /^\.+$/.test(value)) {
    throw new Error('Invalid resource id');
  }
  return value;
}

export function assertSafeIfMatch(value: string): string {
  if (typeof value !== 'string' || !IF_MATCH_PATTERN.test(value) || value.includes('..')) {
    throw new Error('Invalid version id');
  }
  return value;
}

/** True for a FHIR element path: the single element-name rule, shared with the tool schemas. */
export function isValidElementParam(element: string): boolean {
  return typeof element === 'string' && element.length <= ELEMENT_MAX_LENGTH && ELEMENT_PATTERN.test(element);
}

export function assertSafeElements(elements: string[] | undefined): string[] | undefined {
  if (!elements) return elements;
  for (const element of elements) {
    if (!isValidElementParam(element)) throw new Error('Invalid elements parameter');
  }
  return elements;
}

/** Builds `/Type` or `/Type/id`, validating and encoding each segment. */
export function buildResourcePath(resourceType: string, id?: string): string {
  let path = `/${encodeURIComponent(assertSafeResourceType(resourceType))}`;
  if (id !== undefined) {
    path += `/${encodeURIComponent(assertSafeResourceId(id))}`;
  }
  return path;
}
