import { describe, test, expect } from '@jest/globals';
import { PHIMaskingEngine } from '../security/phi-masking-engine.js';
import {
  MASKING_PASSES,
  MASKING_PASS_ORDER,
  runMaskingPasses
} from '../security/masking/pass-pipeline.js';
import { PseudonymDeriver } from '../security/masking/pseudonym.js';
import { DefaultNestedMaskingRuleResolver } from '../security/masking/rule-resolution.js';
import { MaskingRule } from '../types/phi-types.js';
import { CANARY } from './fixtures/canary.js';

/**
 * Task 16.7: the engine is a thin facade over named pass modules, and the ORDER
 * they run in is behaviour. These tests pin that order (the table, and the
 * observable consequences of each load-bearing ordering).
 */

/** Same value as CANARY with the last two digits swapped, built at run time. */
const OTHER_ID = CANARY.slice(0, -2) + CANARY.slice(-2).split('').reverse().join('');

describe('masking pass order (task 16.7)', () => {
  test('the pass table is in the documented order', () => {
    expect(MASKING_PASS_ORDER).toEqual([
      'extensions',
      'bare-references',
      'identifier-shapes',
      'free-text',
      'references',
      'logical-ids',
      'safe-harbor',
      'nested',
      'rules',
      'id-shaped-strings'
    ]);
    expect(new Set(MASKING_PASS_ORDER).size).toBe(MASKING_PASSES.length);
  });

  function trace(safeHarbor: boolean): string[] {
    const names: string[] = [];
    runMaskingPasses(
      {
        root: { resourceType: 'Patient' },
        rootResourceType: 'Patient',
        rules: [],
        ctx: {
          pseudonyms: new PseudonymDeriver(Buffer.alloc(32, 7), 1000, 10),
          ruleResolver: new DefaultNestedMaskingRuleResolver(),
          maxNestingDepth: 20,
          logicalIdPolicy: 'tokenize',
          safeHarbor
        }
      },
      MASKING_PASSES,
      name => names.push(name)
    );
    return names;
  }

  test('the runner executes them in table order, and safe-harbor only when enabled', () => {
    expect(trace(true)).toEqual([...MASKING_PASS_ORDER]);
    expect(trace(false)).toEqual(MASKING_PASS_ORDER.filter(n => n !== 'safe-harbor'));
  });

  test('logical ids are tokenised before the wildcard rule (which spares `id`) runs', () => {
    const engine = new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 1) });
    const out = engine.applyMasking(
      { resourceType: 'Coverage', id: 'cov-1', note: 'x' },
      [{ field: '*', maskingType: 'remove' }] as MaskingRule[]
    ) as Record<string, unknown>;
    expect(out.id).toBe(engine.tokenForSubject('Coverage', 'cov-1'));
    expect(out).not.toHaveProperty('note');
  });

  test('references are rewritten before a declared `subject: hash` rule, so one patient keeps one token', () => {
    const engine = new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 1) });
    const out = engine.applyMasking(
      { resourceType: 'Condition', subject: { reference: 'Patient/p-1', display: 'Someone' } },
      [{ field: 'subject', maskingType: 'hash' }] as MaskingRule[]
    ) as { subject: { reference: string } };
    expect(out.subject.reference).toBe(`Patient/${engine.tokenForSubject('Patient', 'p-1')}`);
  });

  test('id-shaped redaction runs last: hash rules tokenise the REAL value, not the marker', () => {
    const engine = new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 1) });
    const rules = [{ field: 'identifier', maskingType: 'hash' }] as MaskingRule[];
    const a = engine.applyMasking({ resourceType: 'Patient', identifier: CANARY }, rules) as {
      identifier: string;
    };
    const b = engine.applyMasking({ resourceType: 'Patient', identifier: OTHER_ID }, rules) as {
      identifier: string;
    };
    // Had the value-level pass run first, both would be '[REDACTED-ID]' and
    // hash to the SAME token.
    expect(a.identifier).not.toBe(b.identifier);
  });

  test('extensions are rebuilt before free-text, so an Extension.url survives', () => {
    const engine = new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 1) });
    const out = engine.applyMasking(
      {
        resourceType: 'Patient',
        extension: [{ url: 'http://example.org/ext', title: 'x', valueString: 'y' }]
      },
      [] as MaskingRule[]
    ) as { extension: Array<Record<string, unknown>> };
    expect(out.extension).toEqual([{ url: 'http://example.org/ext' }]);
  });
});
