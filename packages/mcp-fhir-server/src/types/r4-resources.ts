/**
 * FHIR R4 (4.0.1) resource-type registry: the SINGLE source of truth.
 *
 * Everything that needs to know "is this a resource type we serve", "how
 * sensitive is it" or "may it be written" derives from this module, but ONLY through
 * resource-policy.ts (`levelOf`, `isWritable`, `requiredReadGrant`), the single
 * reader of `R4_RESOURCES` for level and write decisions. Only the membership
 * predicate `isR4ResourceType` and the name list are used directly elsewhere
 * (InputValidator.isValidResourceType, audit resource-type allow-listing).
 *
 * COVERAGE
 * --------
 * 146 concrete resource types. That is every code in the normative
 * `http://hl7.org/fhir/resource-types` code system of FHIR 4.0.1
 * (https://hl7.org/fhir/R4/codesystem-resource-types.html) except the two
 * abstract base types `Resource` and `DomainResource`, which can never appear
 * as the `resourceType` of an instance. (The spec's own list has 148 codes; the
 * "145" figure sometimes quoted for R4 is off by one.) A unit test pins this
 * list against an independent copy of the official names, so an omission or an
 * invented name fails the build.
 *
 * Names outside this list are NOT served and classify RESTRICTED (fail closed)
 * wherever a level is looked up.
 *
 * CLASSIFICATION POLICY
 * ---------------------
 *   category        default PHI level   meaning
 *   clinical        IDENTIFIABLE        patient-linked clinical/workflow data
 *   administrative  MINIMAL             organisations, people-as-staff, catalogues,
 *                                       products, scheduling slots
 *   financial       RESTRICTED          claims, coverage, billing, pricing
 *   conformance     NONE                conformance, terminology, definitional
 *   infrastructure  (explicit per type) containers and cross-cutting resources;
 *                                       every one is a deliberate choice
 *
 * A type may deviate from its category default only through `OVERRIDES`, and
 * every override carries a one-line reason. A unit test enforces that.
 *
 * WRITES
 * ------
 * `fhir.create` / `fhir.update` are NOT widened by this registry. They stay
 * limited to the 20 types that were write-allowed before all of R4 became
 * readable (`WRITABLE_TYPES` below). That set already contains three financial
 * (RESTRICTED) types and four conformance types; narrowing it further is a
 * separate, recommended decision (see docs/SECURITY.md) and is deliberately not
 * made silently here.
 *
 * LEVEL VALUES are the same strings as the `PHILevel` enum in phi-types.ts. They
 * are spelled as a string-literal union here so that this module has no import
 * from phi-types (which imports this module) and no cycle can form.
 */

export type R4PhiLevel = 'none' | 'minimal' | 'identifiable' | 'restricted';

export type R4Category =
  | 'clinical'
  | 'administrative'
  | 'financial'
  | 'conformance'
  | 'infrastructure';

export interface R4ResourceInfo {
  readonly category: R4Category;
  readonly phiLevel: R4PhiLevel;
  /** One-line justification. Present on every deliberate deviation from the category default. */
  readonly reason?: string;
  /** May fhir.create / fhir.update target this type? */
  readonly writable: boolean;
}

const CATEGORY_DEFAULT_LEVEL: Readonly<Record<Exclude<R4Category, 'infrastructure'>, R4PhiLevel>> = {
  clinical: 'identifiable',
  administrative: 'minimal',
  financial: 'restricted',
  conformance: 'none'
};

/** Types per category. Names only; levels come from the category default or OVERRIDES. */
const CLINICAL: readonly string[] = [
  'AdverseEvent', 'AllergyIntolerance', 'Appointment', 'AppointmentResponse',
  'BiologicallyDerivedProduct', 'BodyStructure', 'CarePlan', 'CareTeam',
  'ClinicalImpression', 'Communication', 'CommunicationRequest', 'Composition',
  'Condition', 'Consent', 'DetectedIssue', 'DeviceRequest', 'DeviceUseStatement',
  'DiagnosticReport', 'DocumentManifest', 'DocumentReference', 'Encounter',
  'EpisodeOfCare', 'FamilyMemberHistory', 'Flag', 'Goal', 'GuidanceResponse',
  'Group', 'ImagingStudy', 'Immunization', 'ImmunizationEvaluation',
  'ImmunizationRecommendation', 'List', 'Media', 'MedicationAdministration',
  'MedicationDispense', 'MedicationRequest', 'MedicationStatement',
  'MolecularSequence', 'NutritionOrder', 'Observation', 'Patient', 'Procedure',
  'QuestionnaireResponse', 'RequestGroup', 'ResearchSubject', 'RiskAssessment',
  'Schedule', 'ServiceRequest', 'Specimen', 'SupplyDelivery', 'SupplyRequest',
  'Task', 'VisionPrescription'
];

const ADMINISTRATIVE: readonly string[] = [
  'CatalogEntry', 'Device', 'DeviceDefinition', 'DeviceMetric', 'Endpoint',
  'HealthcareService', 'Location', 'MeasureReport', 'Medication',
  'MedicationKnowledge', 'MedicinalProduct', 'MedicinalProductAuthorization',
  'MedicinalProductContraindication', 'MedicinalProductIndication',
  'MedicinalProductIngredient', 'MedicinalProductInteraction',
  'MedicinalProductManufactured', 'MedicinalProductPackaged',
  'MedicinalProductPharmaceutical', 'MedicinalProductUndesirableEffect',
  'Organization', 'OrganizationAffiliation', 'Person', 'Practitioner',
  'PractitionerRole', 'RelatedPerson', 'ResearchStudy', 'Slot', 'Substance',
  'SubstanceNucleicAcid', 'SubstancePolymer', 'SubstanceProtein',
  'SubstanceReferenceInformation', 'SubstanceSourceMaterial',
  'SubstanceSpecification', 'VerificationResult'
];

const FINANCIAL: readonly string[] = [
  'Account', 'ChargeItem', 'ChargeItemDefinition', 'Claim', 'ClaimResponse',
  'Contract', 'Coverage', 'CoverageEligibilityRequest',
  'CoverageEligibilityResponse', 'EnrollmentRequest', 'EnrollmentResponse',
  'ExplanationOfBenefit', 'InsurancePlan', 'Invoice', 'PaymentNotice',
  'PaymentReconciliation'
];

const CONFORMANCE: readonly string[] = [
  'ActivityDefinition', 'CapabilityStatement', 'CodeSystem',
  'CompartmentDefinition', 'ConceptMap', 'EffectEvidenceSynthesis',
  'EventDefinition', 'Evidence', 'EvidenceVariable', 'ExampleScenario',
  'GraphDefinition', 'ImplementationGuide', 'Library', 'Measure',
  'MessageDefinition', 'NamingSystem', 'ObservationDefinition',
  'OperationDefinition', 'PlanDefinition', 'Questionnaire',
  'ResearchDefinition', 'ResearchElementDefinition', 'RiskEvidenceSynthesis',
  'SearchParameter', 'SpecimenDefinition', 'StructureDefinition',
  'StructureMap', 'TerminologyCapabilities', 'TestReport', 'TestScript',
  'ValueSet'
];

/**
 * Infrastructure / cross-cutting types. No category default: each is a
 * deliberate choice, recorded in OVERRIDES.
 */
const INFRASTRUCTURE: readonly string[] = [
  'AuditEvent', 'Basic', 'Binary', 'Bundle', 'Linkage', 'MessageHeader',
  'OperationOutcome', 'Parameters', 'Provenance', 'Subscription'
];

/**
 * Deliberate per-type choices. Every entry has a reason; `level` is the final
 * PHI level. Only Media changed level versus the old 49-type matrix.
 */
const OVERRIDES: Readonly<Record<string, { level: R4PhiLevel; reason: string }>> = {
  // --- infrastructure: every one explicit --------------------------------
  AuditEvent: {
    level: 'restricted',
    reason: 'Security log: user ids, network addresses and base64 query strings that cannot be masked reliably.'
  },
  Basic: {
    level: 'restricted',
    reason: 'Arbitrary, extension-defined content of unknown shape; cannot be classified, so it fails closed.'
  },
  Binary: {
    level: 'restricted',
    reason: 'Raw base64 payload (often a PDF or scan). Body stripped wholesale so `data` never reaches the caller.'
  },
  Bundle: {
    level: 'restricted',
    reason: 'Container; its content is whatever is in entry[].resource. Stripped wholesale (see the Bundle note in phi-types.ts).'
  },
  Linkage: {
    level: 'restricted',
    reason: 'Asserts that records belong to the same person; an identity-resolution (re-identification) aid, like Person.'
  },
  MessageHeader: {
    level: 'identifiable',
    reason: 'Points at the focus resources of a message and names sender/receiver contacts.'
  },
  OperationOutcome: {
    level: 'identifiable',
    reason: 'Servers echo request values (identifiers, search terms) into issue.diagnostics and details.text.'
  },
  Parameters: {
    level: 'restricted',
    reason: 'Container whose parameter[].value[x] and parameter[].resource can be anything; stripped wholesale like Bundle.'
  },
  Provenance: {
    level: 'identifiable',
    reason: 'Names the agents (people) and target records of an action; signature.data is a base64 blob.'
  },
  Subscription: {
    level: 'restricted',
    reason: 'channel.header and channel.endpoint routinely carry credentials; it is operational configuration, not data for a model.'
  },

  // --- deviations from the category default ------------------------------
  Person: {
    level: 'restricted',
    reason: 'Existing level kept. Cross-record identity (same IL-Core national-ID slice as Patient), so not a MINIMAL administrative type.'
  },
  RelatedPerson: {
    level: 'restricted',
    reason: 'Existing level kept. Carries the same IL-Core national-ID slice as Patient.'
  },
  Media: {
    level: 'identifiable',
    reason: 'CHANGED from RESTRICTED. Patient-linked clinical media; content.data and content.url are removed by the global attachment rules (tested).'
  },
  Schedule: {
    level: 'identifiable',
    reason: 'Schedule.actor may reference a Patient, so it is not a pure administrative type.'
  },
  Endpoint: {
    level: 'minimal',
    reason: 'Administrative; header[] is removed globally because it may hold authorization headers.'
  },
  MeasureReport: {
    level: 'minimal',
    reason: 'Existing level kept. Mostly aggregate; an individual report still has subject pseudonymised by the global reference rules.'
  },
  ResearchStudy: {
    level: 'minimal',
    reason: 'Existing level kept. Study-level (not subject-level) data.'
  },
  Device: {
    level: 'minimal',
    reason: 'Existing level kept. Device.patient and identifiers are masked by the global rules.'
  },
  ChargeItemDefinition: {
    level: 'restricted',
    reason: 'Financial module (price lists); commercially sensitive although not patient-linked.'
  },
  InsurancePlan: {
    level: 'restricted',
    reason: 'Financial module (plan and cost data).'
  },
  Contract: {
    level: 'restricted',
    reason: 'Legal agreements (benefit, privacy, consent) between parties; carries signatures and contentAttachment.'
  },
  Group: {
    level: 'identifiable',
    reason: 'Enumerates member patients/practitioners.'
  },
  List: {
    level: 'identifiable',
    reason: 'Curated list of patient-linked items. Was absent from the old matrix and fell through to RESTRICTED; its subject and entry references are pseudonymised.'
  },
  Composition: {
    level: 'identifiable',
    reason: 'Clinical document; section[].text narratives are removed by the structural Narrative pass.'
  },
  DocumentReference: {
    level: 'identifiable',
    reason: 'Existing level kept. Carries attachments: content[].attachment data and url are removed (tested).'
  }
};

/**
 * Types that fhir.create / fhir.update may target. EXACTLY the 20 types that
 * were allowed before this registry existed; nothing was added.
 */
const WRITABLE_TYPES: ReadonlySet<string> = new Set([
  'Patient', 'Observation', 'Condition', 'MedicationRequest', 'Encounter',
  'Procedure', 'DiagnosticReport', 'AllergyIntolerance', 'CarePlan',
  'Organization', 'Practitioner', 'Location', 'Device',
  'ValueSet', 'CodeSystem', 'StructureDefinition', 'CapabilityStatement',
  'Coverage', 'ExplanationOfBenefit', 'Claim'
]);

function build(): Readonly<Record<string, R4ResourceInfo>> {
  const out: Record<string, R4ResourceInfo> = {};
  const add = (names: readonly string[], category: R4Category): void => {
    for (const name of names) {
      if (Object.prototype.hasOwnProperty.call(out, name)) {
        throw new Error(`r4-resources: duplicate resource type ${name}`);
      }
      const override = Object.prototype.hasOwnProperty.call(OVERRIDES, name) ? OVERRIDES[name] : undefined;
      let phiLevel: R4PhiLevel;
      if (override) {
        phiLevel = override.level;
      } else if (category === 'infrastructure') {
        throw new Error(`r4-resources: infrastructure type ${name} needs an explicit override`);
      } else {
        phiLevel = CATEGORY_DEFAULT_LEVEL[category];
      }
      out[name] = Object.freeze({
        category,
        phiLevel,
        ...(override ? { reason: override.reason } : {}),
        writable: WRITABLE_TYPES.has(name)
      });
    }
  };
  add(CLINICAL, 'clinical');
  add(ADMINISTRATIVE, 'administrative');
  add(FINANCIAL, 'financial');
  add(CONFORMANCE, 'conformance');
  add(INFRASTRUCTURE, 'infrastructure');
  return Object.freeze(out);
}

/** Every R4 concrete resource type, with category, PHI level and write flag. */
export const R4_RESOURCES: Readonly<Record<string, R4ResourceInfo>> = build();

/** Sorted list of every R4 resource type name served. */
export const R4_RESOURCE_TYPES: readonly string[] = Object.freeze(Object.keys(R4_RESOURCES).sort());

/** Category default levels, exported for tests and docs. */
export const R4_CATEGORY_DEFAULT_LEVEL = CATEGORY_DEFAULT_LEVEL;

/** True for a name that is a concrete FHIR R4 resource type. Own-property check, so `__proto__` etc. are false. */
export function isR4ResourceType(value: unknown): value is string {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(R4_RESOURCES, value);
}

