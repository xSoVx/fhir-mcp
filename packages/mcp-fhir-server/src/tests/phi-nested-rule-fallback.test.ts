import { describe, test, expect, jest } from '@jest/globals';
import { PHIClassifier } from '../security/phi-classifier.js';
import { PHIAuthorizationEngine } from '../security/phi-authorization-engine.js';
import { DEFAULT_MASKING_RULES, PHILevel } from '../types/phi-types.js';
import { CANARY } from './fixtures/canary.js';
import { AUTHORIZED_USER, authorizeAndMask, createAuthEngine, serialize } from './fixtures/phi-harness.js';

/**
 * Requirement 4.13: when nested rule selection throws, the RESTRICTED rule
 * set is applied. It is not a weaker, type-table floor.
 */
function outerWithNestedObservation(): Record<string, unknown> {
  return {
    resourceType: 'Patient',
    id: 'outer-1',
    identifier: [{ value: CANARY }],
    contained: [
      {
        resourceType: 'Observation',
        id: 'nested-1',
        // A field no per-type Observation rule names. Only the RESTRICTED
        // wildcard removes it, so it discriminates the two fallbacks.
        unlistedField: CANARY,
        status: 'final'
      }
    ]
  };
}

describe('nested rule selection failure applies the RESTRICTED rule set (4.13)', () => {
  test('getRestrictedMaskingRules is the RESTRICTED defaults plus the global rules', () => {
    const rules = new PHIClassifier().getRestrictedMaskingRules();

    for (const restricted of DEFAULT_MASKING_RULES[PHILevel.RESTRICTED]) {
      expect(rules).toContainEqual(restricted);
    }
    expect(rules.some(r => r.field === '*' && r.maskingType === 'remove')).toBe(true);
    expect(rules.length).toBeGreaterThan(DEFAULT_MASKING_RULES[PHILevel.RESTRICTED].length);
  });

  test('a nested resource that makes the classifier throw is masked with RESTRICTED rules', async () => {
    const engine: PHIAuthorizationEngine = createAuthEngine('strict');
    const classifier = (engine as unknown as { phiClassifier: PHIClassifier }).phiClassifier;
    const real = classifier.classifyResource.bind(classifier);

    // Throw only for the nested Observation; the outer Patient classifies normally.
    const spy = jest.spyOn(classifier, 'classifyResource').mockImplementation((resource: any) => {
      if (resource?.resourceType === 'Observation') {
        throw new Error('classification exploded');
      }
      return real(resource);
    });

    try {
      const outcome = await authorizeAndMask(engine, outerWithNestedObservation(), AUTHORIZED_USER);

      // The throwing path really ran.
      expect(spy.mock.calls.some(([r]) => (r as any)?.resourceType === 'Observation')).toBe(true);

      expect(outcome.authorized).toBe(true);
      const masked = outcome.maskedResource as { contained?: Array<Record<string, unknown>> };
      expect(masked.contained).toHaveLength(1);

      // RESTRICTED wildcard: everything but resourceType and id is gone.
      expect(masked.contained![0].resourceType).toBe('Observation');
      expect(masked.contained![0].unlistedField).toBeUndefined();
      expect(masked.contained![0].status).toBeUndefined();
      expect(serialize(masked)).not.toContain(CANARY);
    } finally {
      spy.mockRestore();
    }
  });

  test('a nested resource with no resourceType (real classifier throw) is masked, not passed through', async () => {
    const engine = createAuthEngine('strict');
    const resource = outerWithNestedObservation();
    (resource.contained as Array<Record<string, unknown>>)[0] = {
      id: 'nested-2',
      unlistedField: CANARY
    };

    const outcome = await authorizeAndMask(engine, resource, AUTHORIZED_USER);

    expect(outcome.authorized).toBe(true);
    expect(serialize(outcome.maskedResource)).not.toContain(CANARY);
  });
});
