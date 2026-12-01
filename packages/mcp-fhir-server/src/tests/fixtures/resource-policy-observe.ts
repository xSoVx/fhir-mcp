import { AuditLogger } from '../../security/audit-logger.js';
import { PHIClassifier } from '../../security/phi-classifier.js';
import { DefaultNestedMaskingRuleResolver } from '../../security/phi-masking-engine.js';
import { SecurityMiddleware, SecurityContext } from '../../security/security-middleware.js';
import { buildPrincipal, StaticIdentityProvider } from '../../security/identity.js';
import { principalMayReadType } from '../../tools/reply-shaping.js';
import { authorizeAndPrepare } from '../../tools/security-gate.js';
import { TOOL_REGISTRY, ToolDefinition, resolvePermission } from '../../tools/tool-registry.js';
import { DEFAULT_MASKING_RULES, PHILevel } from '../../types/phi-types.js';
import { isR4ResourceType } from '../../types/r4-resources.js';
import { isWritable } from '../../types/resource-policy.js';

/**
 * Observation helpers for the resource-policy characterization test.
 *
 * They drive every production surface that makes a per-resource-type level,
 * write or read-grant decision, and record only what that surface DOES (never
 * how it looks the answer up). The recorded fixture
 * (resource-policy-characterization.json) was generated from the code BEFORE the
 * lookups were centralised, so the same observations taken afterwards prove the
 * refactor changed no allow or deny outcome.
 */

export interface TypeObservation {
  /** Grant the registry record demands of the gate on a read/search of this type. */
  readGrant: string;
  /** principalMayReadType for a patient:read-only, restricted:read-only and both-grants principal. */
  mayRead: { patientOnly: boolean; restrictedOnly: boolean; both: boolean };
  /** Level selected by the default nested masking rule resolver. */
  resolverLevel: string;
  /** Classifier outcome for a bare resource of this type. */
  classifierLevel: string;
  classifierRisk: number | string;
  /** phiLevel the gate hands to the security middleware (undefined when none). */
  gateLevel: string;
  /** Gate decision for a patient:read-only principal reading the type. */
  gatePatientOnlyAllowed: string;
  /** Gate decision for a principal holding both read grants. */
  gateBothAllowed: string;
  /** What the audit logger records for the type. */
  auditType: string;
  /** Write allow-list and read allow-list membership. */
  writable: boolean;
  readable: boolean;
}

const LEVELS = Object.values(PHILevel) as PHILevel[];

function levelFromRules(rules: unknown): string {
  const text = JSON.stringify(rules);
  for (const level of LEVELS) {
    if (JSON.stringify(DEFAULT_MASKING_RULES[level]) === text) return level;
  }
  return 'unmatched';
}

function attempt<T>(fn: () => T): T | 'throws' {
  try {
    return fn();
  } catch {
    return 'throws';
  }
}

/** Middleware stand-in that records the context the gate builds and allows. */
class CapturingMiddleware extends SecurityMiddleware {
  public seen: SecurityContext | undefined;
  constructor(audit: AuditLogger) {
    super({}, audit);
  }
  override async processRequest(context: SecurityContext) {
    this.seen = context;
    return { allowed: true } as Awaited<ReturnType<SecurityMiddleware['processRequest']>>;
  }
}

const audit = new AuditLogger(false);
const classifier = new PHIClassifier();
const resolver = new DefaultNestedMaskingRuleResolver();

function principalWith(scopes: string) {
  return buildPrincipal('svc-characterization', scopes, 'configured-service-identity', 'test');
}

const PATIENT_ONLY = principalWith('system/*.read');
const RESTRICTED_ONLY = principalWith('x-restricted/*.read');
const BOTH = principalWith('system/*.read x-restricted/*.read');

export function readGrantFor(type: unknown): string {
  // The grant now comes from the fhir.read registry record, the same one the gate reads.
  return resolvePermission(TOOL_REGISTRY.get('fhir.read') as ToolDefinition, { resourceType: type });
}

async function gateObservation(type: string, principal: ReturnType<typeof principalWith>) {
  const middleware = new CapturingMiddleware(audit);
  const decision = await authorizeAndPrepare(
    {
      toolName: 'fhir.read',
      connectionId: 'conn-characterization',
      rawArgs: { resourceType: type, id: 'abc1' }
    },
    {
      identityProvider: new StaticIdentityProvider(principal),
      securityMiddleware: middleware,
      auditLogger: audit,
      auditEnabled: true
    }
  );
  return { allowed: decision.allowed ? 'allowed' : `denied:${decision.reason}`, level: middleware.seen?.phiLevel };
}

export async function observeType(type: string): Promise<TypeObservation> {
  const classified = attempt(() => classifier.classifyResource({ resourceType: type, id: 'x1' }));
  const patientOnly = await gateObservation(type, PATIENT_ONLY);
  const both = await gateObservation(type, BOTH);
  return {
    readGrant: readGrantFor(type),
    mayRead: {
      patientOnly: principalMayReadType(PATIENT_ONLY, type),
      restrictedOnly: principalMayReadType(RESTRICTED_ONLY, type),
      both: principalMayReadType(BOTH, type)
    },
    resolverLevel: levelFromRules(resolver.getRulesFor({ resourceType: type })),
    classifierLevel: classified === 'throws' ? 'throws' : classified.phiLevel,
    classifierRisk: classified === 'throws' ? 'throws' : classified.riskScore,
    gateLevel: String(both.level),
    gatePatientOnlyAllowed: patientOnly.allowed,
    gateBothAllowed: both.allowed,
    auditType: AuditLogger.safeResourceType(type),
    // The read and write allow-lists the schemas enforce (the former validator delegated to these).
    writable: isWritable(type),
    readable: isR4ResourceType(type)
  };
}

/** Non-string and prototype-shaped names every surface must treat as unknown. */
export const UNKNOWN_NAMES: readonly string[] = [
  'Bogus', 'Resource', 'DomainResource', 'NotAnR4Resource', 'constructor', '__proto__', 'toString',
  'hasOwnProperty', 'valueOf', 'patient', 'PATIENT', ' Patient', 'Patient ', 'Patient/1', ''
];

export const NON_STRING_VALUES: ReadonlyArray<unknown> = [undefined, null, 0, 1, true, {}, [], ['Patient'], Symbol.for('x')];

/** Stable fixture key for a non-string value. */
export function nonStringKey(value: unknown): string {
  return `${typeof value}:${typeof value === 'symbol' ? 'symbol' : JSON.stringify(value)}`;
}

export interface NonStringObservation {
  readGrant: string;
  resolverLevel: string;
  auditType: string;
  writable: boolean;
}

export function observeNonString(value: unknown): NonStringObservation {
  return {
    readGrant: readGrantFor(value),
    resolverLevel: levelFromRules(resolver.getRulesFor({ resourceType: value } as never)),
    auditType: AuditLogger.safeResourceType(value),
    writable: isWritable(value)
  };
}
