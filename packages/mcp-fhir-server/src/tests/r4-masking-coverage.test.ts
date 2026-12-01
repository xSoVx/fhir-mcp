import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { R4_RESOURCES, R4_RESOURCE_TYPES, type R4Category } from '../types/r4-resources.js';
import {
  CANARY,
  CANARY_BASE64,
  CANARY_NUMERIC_ENTITIES
} from './fixtures/canary.js';
import {
  clinician,
  restrictedAccessUser,
  maskViaGuard,
  expectMaskingActuallyRan
} from './fixtures/masking-harness.js';

/**
 * Masking coverage across all R4 resource types (task 15.2).
 *
 * Part 1: one representative per category plus every clinical type that became
 * reachable when all of R4 was opened for reads. The canary is planted in an
 * identifier value, free text, a reference (id and display) and attachment-like
 * data. Each is masked through PhiGuard in safe mode and must not leak.
 *
 * Part 2: a property over ALL types in the registry.
 *
 * Anti-vacuity: every case calls expectMaskingActuallyRan before asserting
 * absence, so a denial cannot pass as "masked".
 */

type Res = Record<string, unknown>;

const FORMS = [CANARY, CANARY_NUMERIC_ENTITIES, CANARY_BASE64];

/** Fields common to most resources, each carrying the canary somewhere. */
function common(resourceType: string): Res {
  return {
    resourceType,
    id: 'case-1',
    identifier: [{ system: 'urn:example:ids', value: CANARY }],
    text: { status: 'generated', div: `<div xmlns="http://www.w3.org/1999/xhtml">ref ${CANARY}</div>` },
    subject: { reference: `Patient/${CANARY}`, display: `Name ${CANARY}` },
    note: [{ text: `free text ${CANARY}` }],
    comment: `comment ${CANARY}`,
    description: `description ${CANARY}`
  };
}

const attachment = {
  contentType: 'text/plain',
  data: CANARY_BASE64,
  title: `file-${CANARY}`,
  url: 'urn:uuid:11111111-1111-1111-1111-111111111111'
};

const SPECIFIC: Record<string, Res> = {
  Immunization: {
    ...common('Immunization'),
    patient: { reference: `Patient/${CANARY}`, display: CANARY },
    lotNumber: CANARY,
    performer: [{ actor: { display: `Nurse ${CANARY}` } }]
  },
  Specimen: {
    ...common('Specimen'),
    accessionIdentifier: { system: 'urn:example:acc', value: CANARY },
    collection: { collector: { display: `Collector ${CANARY}` }, bodySite: { text: CANARY } }
  },
  Communication: {
    ...common('Communication'),
    recipient: [{ reference: `Patient/${CANARY}`, display: CANARY }],
    payload: [{ contentString: `message ${CANARY}` }, { contentAttachment: attachment }]
  },
  QuestionnaireResponse: {
    ...common('QuestionnaireResponse'),
    item: [{ linkId: '1', text: `question ${CANARY}`, answer: [{ valueString: CANARY }, { valueAttachment: attachment }] }]
  },
  Consent: {
    ...common('Consent'),
    patient: { reference: `Patient/${CANARY}`, display: CANARY },
    sourceAttachment: attachment,
    policyRule: { text: CANARY }
  },
  ImagingStudy: {
    ...common('ImagingStudy'),
    description: `study ${CANARY}`,
    series: [{ uid: '1.2.3', description: CANARY, bodySite: { display: CANARY } }]
  },
  Media: {
    ...common('Media'),
    content: attachment,
    operator: { display: `Operator ${CANARY}` }
  },
  Task: {
    ...common('Task'),
    for: { reference: `Patient/${CANARY}`, display: CANARY },
    input: [{ type: { text: 'in' }, valueString: CANARY }],
    output: [{ type: { text: 'out' }, valueAttachment: attachment }]
  },
  Provenance: {
    ...common('Provenance'),
    target: [{ reference: `Patient/${CANARY}`, display: CANARY }],
    agent: [{ who: { display: `Agent ${CANARY}` } }],
    signature: [{ who: { display: CANARY }, data: CANARY_BASE64 }]
  },
  Composition: {
    ...common('Composition'),
    title: `Title ${CANARY}`,
    section: [{ title: CANARY, text: { status: 'generated', div: `<div>${CANARY}</div>` } }]
  },
  List: {
    ...common('List'),
    title: `List ${CANARY}`,
    entry: [{ item: { reference: `Patient/${CANARY}`, display: CANARY } }]
  },
  Group: {
    ...common('Group'),
    name: `Group ${CANARY}`,
    member: [{ entity: { reference: `Patient/${CANARY}`, display: CANARY } }]
  }
};

/** One representative per category (clinical is covered by the list above). */
const CATEGORY_REPRESENTATIVE: Record<R4Category, string[]> = {
  clinical: ['Observation', 'Patient'],
  administrative: ['Organization'],
  financial: ['Claim', 'Coverage'],
  conformance: ['CodeSystem', 'ValueSet'],
  infrastructure: ['Bundle', 'Binary', 'AuditEvent']
};

function resourceFor(type: string): Res {
  return SPECIFIC[type] ?? common(type);
}

async function maskFor(type: string, res: Res) {
  const level = R4_RESOURCES[type].phiLevel;
  const user = level === 'restricted' ? restrictedAccessUser() : clinician();
  return maskViaGuard(res, { user, mode: 'safe' });
}

describe('R4 masking coverage (task 15.2)', () => {
  test('representatives cover every category and exist in the registry', () => {
    for (const [category, types] of Object.entries(CATEGORY_REPRESENTATIVE)) {
      for (const t of types) {
        expect(R4_RESOURCES[t]).toBeDefined();
        expect(R4_RESOURCES[t].category).toBe(category);
      }
    }
  });

  const clinicalNew = Object.keys(SPECIFIC);
  const representatives = Object.values(CATEGORY_REPRESENTATIVE).flat();

  test.each([...clinicalNew, ...representatives])('%s: canary absent after masking', async (type) => {
    const outcome = await maskFor(type, resourceFor(type));
    expectMaskingActuallyRan(outcome);
    const blob = JSON.stringify(outcome.maskedResource);
    for (const form of FORMS) {
      expect(blob.includes(form)).toBe(false);
    }
  });

  describe('property: no registered type returns the canary from a free string field', () => {
    // Keys excluded because they are technical elements that are legitimately
    // left alone and are not free text.
    const TECHNICAL = new Set(['code', 'system', 'url', 'id', 'reference', 'version', 'resourceType']);
    const fieldName = fc
      .stringMatching(/^[a-z][A-Za-z]{2,12}$/)
      .filter((k) => !TECHNICAL.has(k));
    // Non-digit padding so the canary stays a standalone 9-digit run.
    const pad = fc.stringMatching(/^[A-Za-z ,.-]{0,12}$/);

    test('all types, safe mode, PhiGuard', async () => {
      expect(R4_RESOURCE_TYPES.length).toBe(146);
      let authorizedCount = 0;
      for (const type of R4_RESOURCE_TYPES) {
        await fc.assert(
          fc.asyncProperty(fieldName, pad, pad, async (key, pre, post) => {
            const res: Res = {
              resourceType: type,
              id: 'p-1',
              [key]: `${pre}${CANARY}${post}`
            };
            const outcome = await maskFor(type, res);
            if (outcome.authorized) {
              authorizedCount++;
              const blob = JSON.stringify(outcome.maskedResource ?? null);
              if (blob.includes(CANARY)) {
                throw new Error(`leak: type=${type} field=${key}`);
              }
            }
          }),
          { numRuns: 4 }
        );
      }
      // Anti-vacuity: the property must have exercised masking, not only denials.
      expect(authorizedCount).toBeGreaterThan(146);
    }, 120000);
  });
});
