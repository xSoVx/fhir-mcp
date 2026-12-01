import { describe, test, expect } from '@jest/globals';
import {
  CANARY,
  CANARY_FORMS,
  serialise,
  asObject,
  type JsonObject
} from './fixtures/canary.js';
import {
  clinician,
  expectMaskingEngineRan,
  expectNotLeaked,
  maskViaGuard
} from './fixtures/masking-harness.js';

/**
 * H-7 golden probe cases (Requirement 4.7).
 *
 * One case per probe the review ran by hand. Each plants the synthetic Canary
 * in exactly one surface that the pre-fix structural passes missed, drives it
 * through the real `PhiGuard.authorizeAndMaskResource` path as an authorised
 * clinician in safe mode, and asserts three things:
 *
 *   1. masking actually ran (anti-vacuity, see masking-harness.ts),
 *   2. no form of the Canary survives in the serialised output,
 *   3. a sibling element that is NOT PHI survives, so the case cannot pass
 *      because the whole resource was wiped.
 *
 * The control case (`performer.identifier`, `dosageInstruction.text`) was
 * masked before the fix too; it pins that the new passes did not regress it.
 */

const CODE = { coding: [{ system: 'http://loinc.org', code: '24627-2', display: 'Chest CT' }] };

interface Probe {
  surface: string;
  build: () => JsonObject;
  /** Reads a value that must still be present after masking. */
  survivor: (masked: JsonObject) => unknown;
  survivorValue: unknown;
}

const PROBES: Probe[] = [
  {
    surface: 'Observation.valueString',
    build: () => ({
      resourceType: 'Observation',
      id: 'h7-obs-1',
      status: 'final',
      code: CODE,
      valueString: `Reported by ${CANARY}`
    }),
    survivor: (m) => m.status,
    survivorValue: 'final'
  },
  {
    surface: 'Observation.component[].valueString',
    build: () => ({
      resourceType: 'Observation',
      id: 'h7-obs-2',
      status: 'final',
      code: CODE,
      component: [{ code: CODE, valueString: `Component note ${CANARY}` }]
    }),
    survivor: (m) => m.status,
    survivorValue: 'final'
  },
  {
    surface: 'ServiceRequest.patientInstruction',
    build: () => ({
      resourceType: 'ServiceRequest',
      id: 'h7-sr-1',
      status: 'active',
      intent: 'order',
      code: CODE,
      patientInstruction: `Bring card ${CANARY}`
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  },
  {
    surface: 'MedicationRequest.dosageInstruction[].patientInstruction',
    build: () => ({
      resourceType: 'MedicationRequest',
      id: 'h7-mr-1',
      status: 'active',
      intent: 'order',
      dosageInstruction: [{ patientInstruction: `Take with ${CANARY}` }]
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  },
  {
    surface: 'ServiceRequest.requisition (Identifier under another name)',
    build: () => ({
      resourceType: 'ServiceRequest',
      id: 'h7-sr-2',
      status: 'active',
      intent: 'order',
      code: CODE,
      requisition: { system: 'http://example.org/requisition', value: CANARY }
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  },
  {
    surface: 'ServiceRequest.requester.identifier (identifier-only Reference)',
    build: () => ({
      resourceType: 'ServiceRequest',
      id: 'h7-sr-3',
      status: 'active',
      intent: 'order',
      code: CODE,
      requester: {
        identifier: { system: 'http://example.org/practitioner', value: CANARY },
        display: `Dr ${CANARY}`
      }
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  },
  {
    surface: 'ServiceRequest.basedOn[].identifier (identifier-only Reference)',
    build: () => ({
      resourceType: 'ServiceRequest',
      id: 'h7-sr-4',
      status: 'active',
      intent: 'order',
      code: CODE,
      basedOn: [{ identifier: { system: 'http://example.org/plan', value: CANARY } }]
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  },
  {
    surface: 'MedicationRequest.groupIdentifier (Identifier under another name)',
    build: () => ({
      resourceType: 'MedicationRequest',
      id: 'h7-mr-2',
      status: 'active',
      intent: 'order',
      groupIdentifier: { system: 'http://example.org/group', value: CANARY }
    }),
    survivor: (m) => m.status,
    survivorValue: 'active'
  }
];

describe('H-7 golden probe cases through PhiGuard (safe mode, authorised clinician)', () => {
  test.each(PROBES)('$surface leaves no Canary form in the masked output', async (probe) => {
    const input = probe.build();
    // The probe must actually carry the Canary, or the absence check is vacuous.
    expect(serialise(input)).toContain(CANARY);

    const outcome = await maskViaGuard(input, { user: clinician(), mode: 'safe' });

    expectMaskingEngineRan(outcome);
    expectNotLeaked(outcome, CANARY_FORMS);

    // Anti-wipe guard: non-PHI content must still be there.
    const masked = asObject(JSON.parse(serialise(outcome.maskedResource)));
    expect(probe.survivor(masked)).toBe(probe.survivorValue);
  });

  test('an identifier-only Reference loses its identifier and display, not the resource', async () => {
    const outcome = await maskViaGuard(
      PROBES[5].build(),
      { user: clinician(), mode: 'safe' }
    );
    expectMaskingEngineRan(outcome);

    const masked = asObject(JSON.parse(serialise(outcome.maskedResource)));
    const requester = masked.requester as JsonObject | undefined;
    expect(requester?.identifier).toBeUndefined();
    expect(requester?.display).toBeUndefined();
  });

  test('control: performer.identifier and dosageInstruction.text stay masked', async () => {
    const input: JsonObject = {
      resourceType: 'MedicationRequest',
      id: 'h7-ctl-1',
      status: 'active',
      intent: 'order',
      dosageInstruction: [{ text: `Dispense to ${CANARY}` }],
      performer: { identifier: { system: 'http://example.org/performer', value: CANARY } }
    };
    const outcome = await maskViaGuard(input, { user: clinician(), mode: 'safe' });

    expectMaskingEngineRan(outcome);
    expectNotLeaked(outcome, CANARY_FORMS);
  });
});
