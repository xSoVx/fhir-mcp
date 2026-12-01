import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { PHIClassifier } from '../security/phi-classifier.js';
import { PHILevel } from '../types/phi-types.js';
import { R4_RESOURCE_TYPES } from '../types/r4-resources.js';
import { levelOf } from '../types/resource-policy.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 2: NONE-level classification is structure-aware, not type-only.
 *
 * **Validates: Requirements 4.2**
 *
 * For any resource whose type-level default PHI classification is NONE, if the
 * resource has a `contained` array, a `text.div`, or an attachment-shaped object
 * with a `data` field, the classifier returns IDENTIFIABLE or higher regardless
 * of the declared resourceType.
 *
 * Generated values are letters only so no digit run or credential-shaped
 * value can appear.
 */

const NUM_RUNS = 100;

const NONE_TYPES = R4_RESOURCE_TYPES.filter((type) => levelOf(type) === PHILevel.NONE);

const AT_OR_ABOVE_IDENTIFIABLE: PHILevel[] = [PHILevel.IDENTIFIABLE, PHILevel.RESTRICTED];

const noneType = fc.constantFrom(...NONE_TYPES);
const word = fc.stringMatching(/^[a-z]{1,12}$/);

// Base resource: NONE-level type, harmless scalar fields, no embedded content.
const baseResource = fc
  .record({ resourceType: noneType, status: fc.constantFrom('active', 'draft', 'retired'), title: word })
  .map((r) => ({ ...r }) as Record<string, unknown>);

// Each strategy adds exactly one of the three embedded-content shapes.
const withContained = fc
  .tuple(baseResource, fc.array(fc.record({ resourceType: fc.constantFrom('Basic', 'Binary'), note: word }), { minLength: 1, maxLength: 3 }))
  .map(([r, contained]) => ({ ...r, contained }));

const withTextDiv = fc
  .tuple(baseResource, word)
  .map(([r, txt]) => ({ ...r, text: { status: 'generated', div: `<div xmlns="http://www.w3.org/1999/xhtml">${txt}</div>` } }));

const withAttachmentData = fc
  .tuple(baseResource, word, fc.constantFrom('text/plain', 'application/pdf', 'application/json'), fc.constantFrom('top', 'content', 'nested'))
  .map(([r, data, contentType, where]) => {
    const attachment = { contentType, data };
    if (where === 'top') return { ...r, attachment };
    if (where === 'content') return { ...r, content: [{ attachment }] };
    return { ...r, extension: [{ url: 'http://example.org/ext', valueAttachment: attachment }] };
  });

const embeddedResource = fc.oneof(withContained, withTextDiv, withAttachmentData);

describe('Property 2: NONE-level classification is structure-aware, not type-only', () => {
  test('there are NONE-level types to exercise (including the B-3 probe types)', () => {
    for (const t of ['Library', 'ValueSet', 'Measure', 'PlanDefinition']) {
      expect(NONE_TYPES).toContain(t);
    }
  });

  test('NONE-level type with contained / text.div / attachment data is classified IDENTIFIABLE or higher', () => {
    fc.assert(
      fc.property(embeddedResource, (resource) => {
        const classifier = new PHIClassifier();
        const result = classifier.classifyResource(resource);
        expect(AT_OR_ABOVE_IDENTIFIABLE).toContain(result.phiLevel);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('NONE-level type without embedded content stays NONE (type default preserved)', () => {
    fc.assert(
      fc.property(baseResource, (resource) => {
        const classifier = new PHIClassifier();
        expect(classifier.classifyResource(resource).phiLevel).toBe(PHILevel.NONE);
      }),
      { numRuns: NUM_RUNS }
    );
  });
});
