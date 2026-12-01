import { describe, test, expect, beforeEach } from '@jest/globals';
import { existsSync } from 'fs';
import { PHIClassifier } from '../security/phi-classifier.js';
import { PHIAuthorizationEngine } from '../security/phi-authorization-engine.js';
import {
  CANARY,
  CANARY_ENTITY,
  CANARY_NAME,
  CANARY_NAME_ENTITY,
  CANARY_NAME_ENTITY_FRAGMENT
} from './fixtures/canary.js';
import { authorizeAndMask, createAuthEngine, serialize } from './fixtures/phi-harness.js';

const XHTML = 'http://www.w3.org/1999/xhtml';

function patientWithNarrative(div: string): Record<string, unknown> {
  return {
    resourceType: 'Patient',
    id: 'p1',
    text: { status: 'generated', div },
    identifier: [{ value: CANARY }]
  };
}

describe('Finding 3 - the narrative is not a field, it is untrusted HTML', () => {
  let engine: PHIAuthorizationEngine;

  beforeEach(() => {
    engine = createAuthEngine('strict');
  });

  describe('safe mode (the only policy: remove)', () => {
    test('removes text entirely in safe mode', async () => {
      const resource = patientWithNarrative(
        '<div xmlns="' + XHTML + '">' + CANARY_NAME + ' ' + CANARY + '</div>'
      );

      const outcome = await authorizeAndMask(engine, resource);

      expect(outcome.authorized).toBe(true);
      expect(outcome.maskedResource).toBeDefined();
      expect((outcome.maskedResource as { text?: unknown }).text).toBeUndefined();
    });

    test('does not leak the canary through text.div', async () => {
      const resource = patientWithNarrative(
        '<div xmlns="' + XHTML + '">' + CANARY_NAME + ' ' + CANARY + '</div>'
      );

      const outcome = await authorizeAndMask(engine, resource);

      expect(outcome.authorized).toBe(true);
      expect(outcome.maskedResource).toBeDefined();
      const blob = serialize(outcome.maskedResource);
      expect(blob).not.toContain(CANARY);
      expect(blob).not.toContain(CANARY_NAME);
    });

    test('does not leak the canary as numeric character references', async () => {
      const resource = patientWithNarrative(
        '<div xmlns="' + XHTML + '">' + CANARY_NAME_ENTITY + ' ' + CANARY_ENTITY + '</div>'
      );

      const outcome = await authorizeAndMask(engine, resource);

      expect(outcome.authorized).toBe(true);
      expect(outcome.maskedResource).toBeDefined();
      const blob = serialize(outcome.maskedResource);
      expect(blob).not.toContain(CANARY);
      expect(blob).not.toContain(CANARY_ENTITY);
      expect(blob).not.toContain(CANARY_NAME_ENTITY_FRAGMENT);
    });

    test('the text rule is attached to a resource type with no case in the switch', () => {
      const classification = new PHIClassifier().classifyResource({
        resourceType: 'Condition',
        id: 'c1',
        text: { status: 'generated', div: '<div>x</div>' }
      });

      expect(
        classification.requiredMasking.some(
          rule => rule.field === 'text' && rule.maskingType === 'remove'
        )
      ).toBe(true);
    });

    test('there is no scrub policy: no replace rule ever targets text.div or text.status', () => {
      const classification = new PHIClassifier().classifyResource(
        patientWithNarrative('<div xmlns="' + XHTML + '">' + CANARY_NAME + '</div>')
      );

      expect(
        classification.requiredMasking.some(
          rule => rule.field === 'text.div' || rule.field === 'text.status'
        )
      ).toBe(false);
      expect(
        (new PHIClassifier() as unknown as Record<string, unknown>).getNarrativePolicy
      ).toBeUndefined();
    });

    test('an attempt to select a scrub policy is ignored and the narrative is still removed', async () => {
      // The constructor takes only cache options now; a legacy options object
      // must not enable any narrative rewriting.
      const classifier = new (PHIClassifier as unknown as new (o: unknown) => PHIClassifier)({
        narrativePolicy: 'scrub'
      });
      const classification = classifier.classifyResource(
        patientWithNarrative('<div xmlns="' + XHTML + '">' + CANARY_NAME + '</div>')
      );

      expect(
        classification.requiredMasking.some(
          rule => rule.field === 'text' && rule.maskingType === 'remove'
        )
      ).toBe(true);
      expect(
        classification.requiredMasking.some(rule => rule.field === 'text.div')
      ).toBe(false);
    });

    test('narrative-scrubber is not part of the build', () => {
      expect(existsSync(new URL('../security/narrative-scrubber.ts', import.meta.url))).toBe(false);
    });
  });
});
