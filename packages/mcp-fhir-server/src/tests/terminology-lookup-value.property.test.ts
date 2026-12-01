import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { TerminologyProvider } from '../providers/terminology-provider.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 18: Terminology lookup preserves every present value, including falsy ones.
 *
 * **Validates: Requirements 12.10**
 *
 * The provider's HTTP client is replaced with a stub returning a generated
 * Parameters resource, so no network or handler wiring is involved. Inputs are
 * generated placeholders only.
 */

type ValueKey = 'valueString' | 'valueBoolean' | 'valueInteger';

const stubbedProvider = (body: unknown): TerminologyProvider => {
  const provider = new TerminologyProvider('http://fhir.invalid');
  (provider as unknown as { client: { get: () => Promise<{ data: unknown }> } }).client = {
    get: async () => ({ data: body })
  };
  return provider;
};

const propertyCode = fc.stringMatching(/^prop-[a-z]{1,6}$/);

const variant = fc.oneof(
  fc.record({
    key: fc.constant<ValueKey>('valueString'),
    // includes the empty string
    value: fc.oneof(fc.constant(''), fc.stringMatching(/^[a-z ]{0,12}$/))
  }),
  fc.record({ key: fc.constant<ValueKey>('valueBoolean'), value: fc.boolean() }),
  fc.record({
    key: fc.constant<ValueKey>('valueInteger'),
    // includes 0 and negatives
    value: fc.oneof(fc.constant(0), fc.integer({ min: -1000, max: 1000 }))
  })
);

const lookupBody = (code: string, valuePart: Record<string, unknown>) => ({
  resourceType: 'Parameters',
  parameter: [
    {
      name: 'property',
      part: [{ name: 'code', valueCode: code }, valuePart]
    }
  ]
});

describe('Property 18: lookup preserves every present value', () => {
  test('selected value equals the input for any present value[x] key, including false, 0 and ""', async () => {
    await fc.assert(
      fc.asyncProperty(propertyCode, variant, async (code, { key, value }) => {
        const provider = stubbedProvider(lookupBody(code, { name: 'value', [key]: value }));
        const result = await provider.lookup('http://example.invalid/cs', 'c1');

        expect(result.properties).toBeDefined();
        expect(Object.prototype.hasOwnProperty.call(result.properties, code)).toBe(true);
        expect(result.properties![code]).toBe(value);
      }),
      { numRuns: 100 }
    );
  });

  test('value is absent only when no value[x] key is present', async () => {
    await fc.assert(
      fc.asyncProperty(propertyCode, async (code) => {
        const provider = stubbedProvider(lookupBody(code, { name: 'value' }));
        const result = await provider.lookup('http://example.invalid/cs', 'c1');

        expect(Object.prototype.hasOwnProperty.call(result.properties ?? {}, code)).toBe(false);
      }),
      { numRuns: 50 }
    );
  });
});
