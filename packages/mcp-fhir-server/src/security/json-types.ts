/**
 * Shared structural types for code that walks JSON/FHIR data whose shape is
 * not statically known. These replace `any`: members are `unknown` and must be
 * narrowed (or explicitly asserted) before use.
 */

/** A JSON object whose members have not been inspected yet. */
export type JsonObject = Record<string, unknown>;
