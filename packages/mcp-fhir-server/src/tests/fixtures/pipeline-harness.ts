import { AuditLogger } from '../../security/audit-logger.js';
import { ANONYMOUS_IDENTITY_PROVIDER, IdentityProvider } from '../../security/identity.js';
import { PhiGuard } from '../../security/phi-guard.js';
import { SecurityMiddleware } from '../../security/security-middleware.js';
import { PipelineRunner } from '../../tools/pipeline.js';
import type { ToolDefinition } from '../../tools/tool-registry.js';
import type { ConnectionContext, ToolResult } from '../../tools/tool-types.js';

/**
 * Test harness for the production path (task 16.4). The tool classes that used
 * to own the gate, the guard and the audit logger are gone; every call now goes
 * through `PipelineRunner.run`. These helpers build a real runner from the same
 * collaborators the old suites passed to `new FhirTools(...)`, so each suite
 * keeps exercising the real gate, guard, middleware and audit logger and
 * stubs only what it stubbed before (the upstream provider, or the guard).
 */

export interface RunnerParts {
  fhir?: unknown;
  terminology?: unknown;
  guard?: unknown;
  audit: AuditLogger;
  middleware?: unknown;
  identity?: IdentityProvider;
  registry?: ReadonlyMap<string, ToolDefinition>;
}

export function makeRunner(parts: RunnerParts): PipelineRunner {
  return new PipelineRunner({
    identityProvider: parts.identity ?? ANONYMOUS_IDENTITY_PROVIDER,
    securityMiddleware:
      (parts.middleware as SecurityMiddleware | undefined) ??
      new SecurityMiddleware({ healthcareCompliant: true }, parts.audit),
    auditLogger: parts.audit,
    phiGuard: (parts.guard ?? {}) as PhiGuard,
    providers: { fhir: parts.fhir as never, terminology: parts.terminology as never },
    registry: parts.registry
  });
}

/** One method per tool, each delegating to `runner.run`. */
export function toolCalls(runner: PipelineRunner) {
  const call = (name: string) => (args: unknown, connection: ConnectionContext): Promise<ToolResult> =>
    runner.run(name, args, connection);
  return {
    runner,
    handleCapabilities: call('fhir.capabilities'),
    handleSearch: call('fhir.search'),
    handleRead: call('fhir.read'),
    handleCreate: call('fhir.create'),
    handleUpdate: call('fhir.update'),
    handleExpand: call('terminology.expand'),
    handleLookup: call('terminology.lookup'),
    handleTranslate: call('terminology.translate')
  };
}

/** Same argument order as the removed `new FhirTools(provider, guard, audit, middleware, identity)`. */
export function makeFhirTools(
  provider: unknown,
  guard: unknown,
  audit: AuditLogger,
  middleware?: unknown,
  identity?: IdentityProvider
) {
  return toolCalls(makeRunner({ fhir: provider, guard, audit, middleware, identity }));
}

/** Same argument order as the removed `new TerminologyTools(provider, audit, middleware, identity)`. */
export function makeTerminologyTools(
  provider: unknown,
  audit: AuditLogger,
  middleware?: unknown,
  identity?: IdentityProvider
) {
  return toolCalls(makeRunner({ terminology: provider, audit, middleware, identity }));
}

export type ToolCalls = ReturnType<typeof toolCalls>;
