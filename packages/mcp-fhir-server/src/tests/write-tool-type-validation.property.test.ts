import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { TOOL_REGISTRY } from '../tools/tool-registry.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 3: Write-tool type validation accepts only matching, allow-listed types.
 *
 * **Validates: Requirements 3.3, 3.4**
 *
 * Intended behaviour (Requirements 3.3 and 3.4): a fhir.create / fhir.update call
 * is accepted only when
 *   (a) args.resourceType === args.resource.resourceType, AND
 *   (b) that type is on the allow-list.
 *
 * Task 16.6: these rules are refinements of the registry's zod schemas (the one
 * validator), so the property runs against `TOOL_REGISTRY.get(op).schema`. The
 * gate applies the same schema (and maps the refinement codes to audit reason
 * codes, covered in security-gate.test.ts).
 */

// Mirror of the write allow-list (isWritable in types/resource-policy.ts).
const ALLOWED_TYPES = [
  'Patient', 'Observation', 'Condition', 'MedicationRequest', 'Encounter',
  'Procedure', 'DiagnosticReport', 'AllergyIntolerance', 'CarePlan',
  'Organization', 'Practitioner', 'Location', 'Device',
  'ValueSet', 'CodeSystem', 'StructureDefinition', 'CapabilityStatement',
  'Coverage', 'ExplanationOfBenefit', 'Claim'
] as const;

const NUM_RUNS = 100;

const allowedType = fc.constantFrom(...ALLOWED_TYPES);

// Strings that are never on the allow-list: wrong case, unknown names, path-like text.
const disallowedType = fc
  .oneof(
    fc.stringMatching(/^[A-Z][A-Za-z]{1,20}$/),
    allowedType.map(t => t.toLowerCase()),
    allowedType.map(t => `${t}X`),
    fc.constantFrom('../x', 'a/b', 'a?b', 'a#b', '//host/x', '', ' Patient')
  )
  .filter(t => !(ALLOWED_TYPES as readonly string[]).includes(t));

const resourceIdArb = fc.stringMatching(/^[A-Za-z0-9]{1,16}$/);

function body(resourceType: string): Record<string, unknown> {
  // Minimal body that satisfies resource-specific rules (e.g. Observation).
  return { resourceType, status: 'final', code: { text: 'placeholder' } };
}

type Op = 'fhir.create' | 'fhir.update';
const opArb = fc.constantFrom<Op>('fhir.create', 'fhir.update');

function buildArgs(op: Op, argType: string, resourceBodyType: string, id: string) {
  const base = { resourceType: argType, resource: body(resourceBodyType) };
  return op === 'fhir.update' ? { ...base, id } : base;
}

describe('Property 3: write-tool type validation', () => {
  /** What the gate's one schema parse decides for a write tool. */
  const validator = {
    validateApiInput: (op: Op, args: unknown) => ({
      valid: TOOL_REGISTRY.get(op)!.schema.safeParse(args).success
    })
  };

  test('accepts matching, allow-listed types', () => {
    fc.assert(
      fc.property(opArb, allowedType, resourceIdArb, (op, type, id) => {
        const result = validator.validateApiInput(op, buildArgs(op, type, type, id));
        expect(result.valid).toBe(true);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('[INTENDED: equality] rejects args.resourceType that differs from resource.resourceType, even when both are allow-listed', () => {
    fc.assert(
      fc.property(
        opArb,
        fc.tuple(allowedType, allowedType).filter(([a, b]) => a !== b),
        resourceIdArb,
        (op, [argType, bodyType], id) => {
          const result = validator.validateApiInput(op, buildArgs(op, argType, bodyType, id));
          expect(result.valid).toBe(false);
        }
      ),
      { numRuns: NUM_RUNS }
    );
  });

  test('rejects matching types that are not allow-listed', () => {
    fc.assert(
      fc.property(opArb, disallowedType, resourceIdArb, (op, type, id) => {
        const result = validator.validateApiInput(op, buildArgs(op, type, type, id));
        expect(result.valid).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('rejects a non-allow-listed body type, whatever args.resourceType says', () => {
    fc.assert(
      fc.property(opArb, allowedType, disallowedType, resourceIdArb, (op, argType, bodyType, id) => {
        const result = validator.validateApiInput(op, buildArgs(op, argType, bodyType, id));
        expect(result.valid).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('[INTENDED: equality] rejects a non-allow-listed args.resourceType paired with an allow-listed body type', () => {
    fc.assert(
      fc.property(opArb, disallowedType, allowedType, resourceIdArb, (op, argType, bodyType, id) => {
        const result = validator.validateApiInput(op, buildArgs(op, argType, bodyType, id));
        expect(result.valid).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });
});
