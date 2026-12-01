import { describe, test, expect } from '@jest/globals';
import {
  R4_RESOURCES,
  R4_RESOURCE_TYPES,
  R4_CATEGORY_DEFAULT_LEVEL,
  isR4ResourceType
} from '../types/r4-resources.js';
import { PHILevel } from '../types/phi-types.js';
import { levelOf, isWritable } from '../types/resource-policy.js';
import { FhirReadSchema } from '../tools/schemas.js';
import { TOOL_REGISTRY, ToolDefinition } from '../tools/tool-registry.js';
import { PHIMaskingEngine } from '../security/phi-masking-engine.js';
import { PHIClassifier } from '../security/phi-classifier.js';
import { authorizeAndPrepare, GateDependencies, GateRequest } from '../tools/security-gate.js';
import { AuditLogger } from '../security/audit-logger.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';
import { CANARY } from './fixtures/canary.js';
import { authorizeAndMask, createAuthEngine, serialize } from './fixtures/phi-harness.js';

/**
 * INDEPENDENT copy of the 146 concrete resource names in the normative FHIR
 * 4.0.1 code system https://hl7.org/fhir/R4/codesystem-resource-types.json
 * (148 codes minus the abstract `Resource` and `DomainResource`). It is
 * deliberately NOT derived from the module under test.
 */
const OFFICIAL_R4_RESOURCE_TYPES: readonly string[] = [
  'Account', 'ActivityDefinition', 'AdverseEvent', 'AllergyIntolerance', 'Appointment', 'AppointmentResponse',
  'AuditEvent', 'Basic', 'Binary', 'BiologicallyDerivedProduct', 'BodyStructure', 'Bundle',
  'CapabilityStatement', 'CarePlan', 'CareTeam', 'CatalogEntry', 'ChargeItem', 'ChargeItemDefinition',
  'Claim', 'ClaimResponse', 'ClinicalImpression', 'CodeSystem', 'Communication', 'CommunicationRequest',
  'CompartmentDefinition', 'Composition', 'ConceptMap', 'Condition', 'Consent', 'Contract',
  'Coverage', 'CoverageEligibilityRequest', 'CoverageEligibilityResponse', 'DetectedIssue', 'Device', 'DeviceDefinition',
  'DeviceMetric', 'DeviceRequest', 'DeviceUseStatement', 'DiagnosticReport', 'DocumentManifest', 'DocumentReference',
  'EffectEvidenceSynthesis', 'Encounter', 'Endpoint', 'EnrollmentRequest', 'EnrollmentResponse', 'EpisodeOfCare',
  'EventDefinition', 'Evidence', 'EvidenceVariable', 'ExampleScenario', 'ExplanationOfBenefit', 'FamilyMemberHistory',
  'Flag', 'Goal', 'GraphDefinition', 'Group', 'GuidanceResponse', 'HealthcareService',
  'ImagingStudy', 'Immunization', 'ImmunizationEvaluation', 'ImmunizationRecommendation', 'ImplementationGuide', 'InsurancePlan',
  'Invoice', 'Library', 'Linkage', 'List', 'Location', 'Measure',
  'MeasureReport', 'Media', 'Medication', 'MedicationAdministration', 'MedicationDispense', 'MedicationKnowledge',
  'MedicationRequest', 'MedicationStatement', 'MedicinalProduct', 'MedicinalProductAuthorization', 'MedicinalProductContraindication', 'MedicinalProductIndication',
  'MedicinalProductIngredient', 'MedicinalProductInteraction', 'MedicinalProductManufactured', 'MedicinalProductPackaged', 'MedicinalProductPharmaceutical', 'MedicinalProductUndesirableEffect',
  'MessageDefinition', 'MessageHeader', 'MolecularSequence', 'NamingSystem', 'NutritionOrder', 'Observation',
  'ObservationDefinition', 'OperationDefinition', 'OperationOutcome', 'Organization', 'OrganizationAffiliation', 'Parameters',
  'Patient', 'PaymentNotice', 'PaymentReconciliation', 'Person', 'PlanDefinition', 'Practitioner',
  'PractitionerRole', 'Procedure', 'Provenance', 'Questionnaire', 'QuestionnaireResponse', 'RelatedPerson',
  'RequestGroup', 'ResearchDefinition', 'ResearchElementDefinition', 'ResearchStudy', 'ResearchSubject', 'RiskAssessment',
  'RiskEvidenceSynthesis', 'Schedule', 'SearchParameter', 'ServiceRequest', 'Slot', 'Specimen',
  'SpecimenDefinition', 'StructureDefinition', 'StructureMap', 'Subscription', 'Substance', 'SubstanceNucleicAcid',
  'SubstancePolymer', 'SubstanceProtein', 'SubstanceReferenceInformation', 'SubstanceSourceMaterial', 'SubstanceSpecification', 'SupplyDelivery',
  'SupplyRequest', 'Task', 'TerminologyCapabilities', 'TestReport', 'TestScript', 'ValueSet',
  'VerificationResult', 'VisionPrescription'
];

/** The 20 types that were write-allowed before the registry existed. */
const PREVIOUS_WRITE_ALLOW_LIST: readonly string[] = [
  'Patient', 'Observation', 'Condition', 'MedicationRequest', 'Encounter',
  'Procedure', 'DiagnosticReport', 'AllergyIntolerance', 'CarePlan',
  'Organization', 'Practitioner', 'Location', 'Device',
  'ValueSet', 'CodeSystem', 'StructureDefinition', 'CapabilityStatement',
  'Coverage', 'ExplanationOfBenefit', 'Claim'
];

/**
 * The levels the hand-written 38-entry matrix gave. Every one must survive
 * except Media (RESTRICTED -> IDENTIFIABLE, recorded in r4-resources.ts).
 */
const PREVIOUS_LEVELS: Readonly<Record<string, PHILevel>> = {
  Patient: PHILevel.IDENTIFIABLE, Observation: PHILevel.IDENTIFIABLE, Condition: PHILevel.IDENTIFIABLE,
  MedicationRequest: PHILevel.IDENTIFIABLE, MedicationDispense: PHILevel.IDENTIFIABLE,
  MedicationStatement: PHILevel.IDENTIFIABLE, Encounter: PHILevel.IDENTIFIABLE,
  AllergyIntolerance: PHILevel.IDENTIFIABLE, Procedure: PHILevel.IDENTIFIABLE,
  DiagnosticReport: PHILevel.IDENTIFIABLE, DocumentReference: PHILevel.IDENTIFIABLE,
  CarePlan: PHILevel.IDENTIFIABLE, CareTeam: PHILevel.IDENTIFIABLE, Goal: PHILevel.IDENTIFIABLE,
  ImmunizationRecommendation: PHILevel.IDENTIFIABLE, ServiceRequest: PHILevel.IDENTIFIABLE,
  Organization: PHILevel.MINIMAL, Location: PHILevel.MINIMAL, Practitioner: PHILevel.MINIMAL,
  PractitionerRole: PHILevel.MINIMAL, Device: PHILevel.MINIMAL, HealthcareService: PHILevel.MINIMAL,
  ValueSet: PHILevel.NONE, CodeSystem: PHILevel.NONE, StructureDefinition: PHILevel.NONE,
  CapabilityStatement: PHILevel.NONE, ImplementationGuide: PHILevel.NONE, SearchParameter: PHILevel.NONE,
  CompartmentDefinition: PHILevel.NONE, OperationDefinition: PHILevel.NONE, ConceptMap: PHILevel.NONE,
  NamingSystem: PHILevel.NONE,
  Coverage: PHILevel.RESTRICTED, ExplanationOfBenefit: PHILevel.RESTRICTED, Claim: PHILevel.RESTRICTED,
  ClaimResponse: PHILevel.RESTRICTED, PaymentNotice: PHILevel.RESTRICTED,
  PaymentReconciliation: PHILevel.RESTRICTED, RelatedPerson: PHILevel.RESTRICTED,
  Person: PHILevel.RESTRICTED, Bundle: PHILevel.RESTRICTED, Binary: PHILevel.RESTRICTED,
  ResearchStudy: PHILevel.MINIMAL, ResearchSubject: PHILevel.IDENTIFIABLE, Measure: PHILevel.NONE,
  MeasureReport: PHILevel.MINIMAL, Library: PHILevel.NONE, PlanDefinition: PHILevel.NONE
};

describe('R4 resource registry', () => {
  test('lists exactly the official 146 R4 resource names (no omission, no invention)', () => {
    expect(OFFICIAL_R4_RESOURCE_TYPES).toHaveLength(146);
    expect(new Set(OFFICIAL_R4_RESOURCE_TYPES).size).toBe(146);
    expect([...R4_RESOURCE_TYPES].sort()).toEqual([...OFFICIAL_R4_RESOURCE_TYPES].sort());
  });

  test('the abstract base types and non-R4 names are not resource types', () => {
    for (const name of ['Resource', 'DomainResource', 'Foo', 'patient', 'PATIENT', 'Patient ', '', 'constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      expect(isR4ResourceType(name)).toBe(false);
    }
    for (const value of [undefined, null, 7, {}, ['Patient']]) {
      expect(isR4ResourceType(value)).toBe(false);
    }
  });

  test('allow-list and resource policy are in step: every R4 type is allowed and classified, bogus names are neither', () => {
    // The read allow-list is the one the tool schemas enforce (a read of the type is shape-valid).
    const readable = (type: string) => FhirReadSchema.safeParse({ resourceType: type, id: 'a1' }).success;
    for (const type of R4_RESOURCE_TYPES) {
      expect(readable(type)).toBe(true);
      expect(isR4ResourceType(type)).toBe(true);
    }
    // Names outside R4 are not allowed and classify RESTRICTED (fail closed).
    for (const bogus of ['Bogus', 'Resource', 'DomainResource', 'constructor']) {
      expect(readable(bogus)).toBe(false);
      expect(levelOf(bogus)).toBe(PHILevel.RESTRICTED);
    }
  });

  test('policy levels equal registry levels and are valid PHILevel values', () => {
    const valid = new Set<string>(Object.values(PHILevel));
    for (const [type, info] of Object.entries(R4_RESOURCES)) {
      expect(valid.has(info.phiLevel)).toBe(true);
      expect(levelOf(type)).toBe(info.phiLevel);
    }
  });

  test('every previously classified type keeps its level, except Media (recorded change)', () => {
    for (const [type, level] of Object.entries(PREVIOUS_LEVELS)) {
      expect({ type, level: levelOf(type) }).toEqual({ type, level });
    }
    expect(levelOf('Media')).toBe(PHILevel.IDENTIFIABLE);
  });

  describe('per-category policy', () => {
    test('each category follows its default level unless a documented override says otherwise', () => {
      for (const [type, info] of Object.entries(R4_RESOURCES)) {
        if (info.category === 'infrastructure') continue;
        const expected = R4_CATEGORY_DEFAULT_LEVEL[info.category];
        if (info.phiLevel !== expected) {
          expect({ type, reasoned: typeof info.reason === 'string' && info.reason.length > 10 })
            .toEqual({ type, reasoned: true });
        }
      }
    });

    test('every infrastructure type is an explicit, reasoned choice', () => {
      const infra = Object.entries(R4_RESOURCES).filter(([, i]) => i.category === 'infrastructure');
      expect(infra.map(([t]) => t).sort()).toEqual([
        'AuditEvent', 'Basic', 'Binary', 'Bundle', 'Linkage', 'MessageHeader',
        'OperationOutcome', 'Parameters', 'Provenance', 'Subscription'
      ]);
      for (const [, info] of infra) {
        expect(info.reason).toBeTruthy();
      }
    });

    test('financial types are RESTRICTED without exception', () => {
      const financial = Object.entries(R4_RESOURCES).filter(([, i]) => i.category === 'financial');
      expect(financial.length).toBeGreaterThan(10);
      for (const [type, info] of financial) {
        expect({ type, level: info.phiLevel }).toEqual({ type, level: 'restricted' });
      }
    });

    test('conformance types are NONE and never patient-linked clinical names', () => {
      const conformance = Object.entries(R4_RESOURCES).filter(([, i]) => i.category === 'conformance');
      for (const [type, info] of conformance) {
        expect({ type, level: info.phiLevel }).toEqual({ type, level: 'none' });
      }
      for (const type of ['ValueSet', 'CodeSystem', 'StructureDefinition', 'Questionnaire', 'PlanDefinition']) {
        expect(R4_RESOURCES[type].category).toBe('conformance');
      }
    });

    test('clinical types named by the policy are IDENTIFIABLE', () => {
      for (const type of [
        'Patient', 'Observation', 'Immunization', 'Specimen', 'Communication', 'QuestionnaireResponse',
        'Flag', 'DetectedIssue', 'ImagingStudy', 'Media', 'Consent', 'DocumentReference', 'Composition',
        'List', 'Group', 'Task'
      ]) {
        expect({ type, level: levelOf(type) }).toEqual({ type, level: PHILevel.IDENTIFIABLE });
      }
    });

    test('administrative types are MINIMAL, apart from the documented people/identity types', () => {
      for (const type of ['Organization', 'Location', 'Practitioner', 'PractitionerRole', 'HealthcareService', 'Endpoint', 'Medication', 'Slot']) {
        expect({ type, level: levelOf(type) }).toEqual({ type, level: PHILevel.MINIMAL });
      }
      for (const type of ['Person', 'RelatedPerson', 'Linkage', 'Basic', 'AuditEvent', 'Subscription', 'Binary', 'Bundle', 'Parameters']) {
        expect({ type, level: levelOf(type) }).toEqual({ type, level: PHILevel.RESTRICTED });
      }
    });
  });
});

describe('write allow-list is NOT widened', () => {
  test('writable set is exactly the previous 20 types', () => {
    const writable = R4_RESOURCE_TYPES.filter(t => R4_RESOURCES[t].writable);
    expect([...writable].sort()).toEqual([...PREVIOUS_WRITE_ALLOW_LIST].sort());
    expect(isWritable('Immunization')).toBe(false);
    expect(isWritable('Binary')).toBe(false);
    expect(isWritable('Patient')).toBe(true);
  });

  test('the tool schemas accept reads of new types but reject their create/update', () => {
    const valid = (op: string, args: unknown) => (TOOL_REGISTRY.get(op) as ToolDefinition).schema.safeParse(args).success;
    expect(valid('fhir.read', { resourceType: 'Immunization', id: 'a1' })).toBe(true);
    expect(valid('fhir.search', { resourceType: 'Specimen' })).toBe(true);

    const body = { resourceType: 'Immunization', status: 'completed' };
    expect(valid('fhir.create', { resourceType: 'Immunization', resource: body })).toBe(false);
    expect(valid('fhir.create', { resource: body })).toBe(false);
    expect(valid('fhir.update', { id: 'a1', resource: body })).toBe(false);
    expect(valid('fhir.update', { resourceType: 'Immunization', id: 'a1', resource: body })).toBe(false);
    // A previously allowed type is unaffected.
    expect(valid('fhir.create', {
      resourceType: 'Observation',
      resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } }
    })).toBe(true);
  });

  test('the gate refuses writes to an R4 type outside the write allow-list, and still allows reads', async () => {
    const auditLogger = new AuditLogger(false);
    const d = (scopes: string): GateDependencies => ({
      identityProvider: new StaticIdentityProvider(buildPrincipal('svc-test', scopes, 'configured-service-identity', 'test')),
      securityMiddleware: new SecurityMiddleware({}, auditLogger),
      auditLogger,
      auditEnabled: true
    });
    const write = (type: string): GateRequest => ({
      toolName: 'fhir.create',
      connectionId: 'conn-1',
      rawArgs: { resourceType: type, resource: { resourceType: type, status: 'completed' } }
    });
    expect((await authorizeAndPrepare(write('Immunization'), d('system/*.write'))).reason).toBe('resource_type_not_allowed');
    expect((await authorizeAndPrepare(write('Binary'), d('system/*.write'))).reason).toBe('resource_type_not_allowed');

    const read: GateRequest = {
      toolName: 'fhir.read',
      connectionId: 'conn-1',
      rawArgs: { resourceType: 'Immunization', id: 'a1' }
    };
    expect((await authorizeAndPrepare(read, d('system/*.read'))).allowed).toBe(true);
    const outside: GateRequest = { ...read, rawArgs: { resourceType: 'NotAnR4Resource', id: 'a1' } };
    expect((await authorizeAndPrepare(outside, d('system/*.read'))).allowed).toBe(false);
  });
});

describe('attachments and containers cannot leak through newly reachable types', () => {
  const BLOB = 'JVBERi0xLjQKJSBzZW50aW5lbC1ibG9i';
  const URL_ = 'https://files.example.invalid/blob/sentinel-path';
  const engine = createAuthEngine();

  async function mask(resource: Record<string, unknown>): Promise<string> {
    const outcome = await authorizeAndMask(engine, resource);
    // Anti-vacuity: masking must actually have produced output.
    expect(outcome.authorized).toBe(true);
    expect(outcome.maskedResource).toBeDefined();
    return serialize(outcome.maskedResource);
  }

  test('DocumentReference: attachment data, url and title never pass through', async () => {
    const out = await mask({
      resourceType: 'DocumentReference',
      id: 'd1',
      status: 'current',
      subject: { reference: 'Patient/p1', display: CANARY },
      description: CANARY,
      content: [{ attachment: { contentType: 'application/pdf', data: BLOB, url: URL_, title: CANARY, size: 12 } }],
      context: { related: [{ identifier: { value: CANARY } }] }
    });
    expect(out).not.toContain(BLOB);
    expect(out).not.toContain(URL_);
    expect(out).not.toContain(CANARY);
    // The existence of the document is still reported.
    expect(out).toContain('application/pdf');
  });

  test('Media: content.data and content.url never pass through', async () => {
    const out = await mask({
      resourceType: 'Media',
      id: 'm1',
      status: 'completed',
      subject: { reference: 'Patient/p1' },
      content: { contentType: 'image/png', data: BLOB, url: URL_, title: CANARY }
    });
    expect(out).not.toContain(BLOB);
    expect(out).not.toContain(URL_);
    expect(out).not.toContain(CANARY);
  });

  test('Binary: base64 data is never returned, however it is shaped', async () => {
    const out = await mask({
      resourceType: 'Binary',
      id: 'b1',
      contentType: 'application/pdf',
      securityContext: { reference: 'Patient/p1' },
      data: BLOB
    });
    expect(out).not.toContain(BLOB);
    expect(out).not.toContain('Patient/p1');
    expect(JSON.parse(out).data).toBeUndefined();
  });

  test('attachments at undeclared depth (Task, Provenance, Contract) are stripped structurally', async () => {
    const task = await mask({
      resourceType: 'Task',
      id: 't1',
      status: 'requested',
      intent: 'order',
      input: [{ type: { coding: [{ code: 'x' }] }, valueAttachment: { contentType: 'application/pdf', data: BLOB, url: URL_ } }]
    });
    expect(task).not.toContain(BLOB);
    expect(task).not.toContain(URL_);

    const prov = await mask({
      resourceType: 'Provenance',
      id: 'pv1',
      recorded: '2024-01-01T00:00:00Z',
      agent: [{ who: { reference: 'Practitioner/x', display: CANARY } }],
      signature: [{ type: [{ code: 's' }], when: '2024-01-01T00:00:00Z', who: { reference: 'Practitioner/x' }, data: BLOB }]
    });
    expect(prov).not.toContain(BLOB);
    expect(prov).not.toContain(CANARY);
  });

  test('a nested Narrative (Composition.section.text) does not carry the patient banner', async () => {
    const out = await mask({
      resourceType: 'Composition',
      id: 'c1',
      status: 'final',
      subject: { reference: 'Patient/p1' },
      section: [{ title: CANARY, text: { status: 'generated', div: `<div>patient ${CANARY}</div>` } }]
    });
    expect(out).not.toContain(CANARY);
  });

  test('SampledData.data (not an attachment) is left alone by the structural attachment pass', () => {
    const masked = new PHIMaskingEngine().applyMasking(
      { resourceType: 'Observation', id: 'o1', valueSampledData: { origin: { value: 0 }, period: 1, dimensions: 1, data: '1 2 3' } },
      []
    ) as { valueSampledData: { data?: string } };
    expect(masked.valueSampledData.data).toBe('1 2 3');
  });

  test('OperationOutcome diagnostics and Endpoint/Subscription headers are removed', async () => {
    const oo = await mask({
      resourceType: 'OperationOutcome',
      id: 'oo1',
      issue: [{ severity: 'error', code: 'not-found', diagnostics: `Resource not found for ${CANARY}`, details: { text: CANARY } }]
    });
    expect(oo).not.toContain(CANARY);

    const ep = await mask({
      resourceType: 'Endpoint',
      id: 'e1',
      status: 'active',
      connectionType: { code: 'hl7-fhir-rest' },
      payloadType: [{ text: 'any' }],
      address: 'https://example.invalid/fhir',
      header: ['Authorization: Bearer sentinel-token']
    });
    expect(ep).not.toContain('sentinel-token');
  });

  test('a name outside R4 still classifies RESTRICTED and is stripped', () => {
    const classifier = new PHIClassifier();
    const result = classifier.classifyResource({ resourceType: 'NotAnR4Resource', id: 'x1', note: [{ text: CANARY }] });
    expect(result.phiLevel).toBe(PHILevel.RESTRICTED);
    const stripped = JSON.stringify(new PHIMaskingEngine().applyMasking(
      { resourceType: 'NotAnR4Resource', id: 'x1', note: [{ text: CANARY }] },
      result.requiredMasking
    ));
    expect(stripped).not.toContain(CANARY);
  });
});
