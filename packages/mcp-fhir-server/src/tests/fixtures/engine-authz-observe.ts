import { createHash } from 'node:crypto';
import { AuditLogger } from '../../security/audit-logger.js';
import { PHIAuthorizationEngine } from '../../security/phi-authorization-engine.js';
import { PHIProtectionConfig, User } from '../../types/phi-types.js';

/**
 * Observation helper for the authorization-engine characterization test
 * (task 16.1, F4). Principals here carry ONLY what the gate can grant: the
 * three permissions in SCOPE_GRANTS, no roles and no phiAccessLevel, exactly
 * as identity.ts builds them. extra lets a test add fields the engine must IGNORE
 * (roles, the removed phiAccessLevel, ...); it is untyped on purpose. The fixture was recorded before the engine's
 * independent grant routes were removed.
 */
export const MODES: ReadonlyArray<PHIProtectionConfig['mode']> = ['strict', 'permissive', 'audit-only'];

export const SAMPLE_TYPES: readonly string[] = [
  'Patient', 'Observation', 'Coverage', 'ValueSet', 'Organization', 'Bundle', 'Condition', 'Person', 'NotAnR4Resource'
];

/** Every subset of the gate-grantable permissions, plus no principal at all. */
export const GATE_GRANTED_SETS: ReadonlyArray<{ label: string; permissions?: string[] }> = [
  { label: 'no principal', permissions: undefined },
  { label: 'no permissions', permissions: [] },
  { label: 'patient:read', permissions: ['patient:read'] },
  { label: 'patient:write', permissions: ['patient:write'] },
  { label: 'restricted:read', permissions: ['restricted:read'] },
  { label: 'patient:read + restricted:read', permissions: ['patient:read', 'restricted:read'] },
  { label: 'all three', permissions: ['patient:read', 'patient:write', 'restricted:read'] }
];

export interface EngineObservation {
  allowed: boolean;
  reason: string;
  requiresMasking: boolean;
  maskingRules: string;
}

export async function observeEngine(
  mode: PHIProtectionConfig['mode'],
  type: string,
  permissions: string[] | undefined,
  extra: Record<string, unknown> = {}
): Promise<EngineObservation> {
  const engine = new PHIAuthorizationEngine(
    {
      enabled: true,
      mode,
      allowEmergencyAccess: false,
      auditAllAccess: true,
      defaultMaskingRules: [],
      resourceOverrides: {}
    },
    new AuditLogger(false)
  );
  try {
    const user: User | undefined = permissions
      ? ({ id: 'svc-characterization', roles: [], permissions, ...extra } as User)
      : undefined;
    const r = await engine.authorizeResourceAccess(user, { resourceType: type, id: 'x1' }, 'read', 'sess-characterization');
    return {
      allowed: r.allowed,
      reason: String(r.reason),
      requiresMasking: r.requiresMasking === true,
      maskingRules: createHash('sha256').update(JSON.stringify(r.maskingRules ?? null)).digest('hex').slice(0, 16)
    };
  } finally {
    engine.dispose();
  }
}

export function observationKey(mode: string, type: string, label: string): string {
  return `${mode}|${type}|${label}`;
}
