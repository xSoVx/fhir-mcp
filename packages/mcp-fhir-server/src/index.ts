#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createCore, StaticCore } from './core.js';
import { formatUpstreamForBanner } from './startup-config.js';
import { SERVER_VERSION } from './version.js';
import { SecurityHeadersManager } from './security-headers.js';
import {
  describePrincipal,
  PRINCIPAL_ID_ENV,
  PRINCIPAL_SCOPES_ENV
} from './security/identity.js';

/**
 * stdio entry point. Everything except the transport and the identity binding
 * lives in `createCore`.
 *
 * Identity: stdio has no per-request authentication channel (the host process
 * launches this server and every call arrives over one pipe), so the only
 * honest identity is the one the OPERATOR declares: a configured service
 * identity with explicit scopes. A malformed declaration throws at startup, and
 * nothing declared means no identity (IDENTIFIABLE and RESTRICTED resources are
 * denied).
 */
async function run(core: StaticCore): Promise<void> {
  const { config, servicePrincipal } = core;

  // The stdio pipe is one connection for the life of the process, so its id is
  // minted once; rate limits and audit correlation key on it.
  const server = core.createMcpServer(core.createStdioConnection());
  await server.connect(new StdioServerTransport());

  // Log server startup with security information
  console.error('FHIR-MCP server started with enhanced security');
  console.error(`FHIR Base URL: ${formatUpstreamForBanner(config.fhir.baseUrl)}`);
  console.error(`Terminology Base URL: ${formatUpstreamForBanner(config.terminology.baseUrl)}`);
  console.error(`PHI Protection Mode: ${config.security.phiMode}`);
  console.error(`Audit Logging: ${config.security.enableAudit ? 'ENABLED' : 'DISABLED'}`);

  // Log security features status
  // The header manager belongs to the transport (security-headers.ts); the
  // banner reads its compliance level from there, not from SecurityMiddleware.
  const complianceLevel = new SecurityHeadersManager({ healthcareCompliant: true })
    .generateSecurityReport().complianceLevel;
  console.error('Security Features:');
  console.error(`   • Input Validation: ENABLED`);
  console.error(`   • Rate Limiting: ENABLED`);
  console.error(`   • Security Headers: ENABLED`);
  console.error(`   • Healthcare Compliance: ENABLED`);
  console.error(`   • PHI Authorization: ENABLED`);
  console.error(`   • Compliance Level: ${complianceLevel.toUpperCase()}`);
  console.error(`   • Caller Identity: ${describePrincipal(servicePrincipal)}`);
  if (!servicePrincipal) {
    console.error(
      `     ↳ no ${PRINCIPAL_ID_ENV} configured; PHI-bearing resources will be ` +
      `denied before masking runs. Set ${PRINCIPAL_ID_ENV} and ` +
      `${PRINCIPAL_SCOPES_ENV} to enable masked PHI access.`
    );
  }

  // Log initial security audit
  await core.auditLogger.log({
    operation: 'server.startup',
    success: true,
    metadata: {
      phiMode: config.security.phiMode,
      auditEnabled: config.security.enableAudit,
      principalId: servicePrincipal?.id,
      principalScopes: servicePrincipal?.scopes,
      principalPermissions: servicePrincipal?.permissions,
      securityFeaturesEnabled: {
        inputValidation: true,
        rateLimiting: true,
        securityHeaders: true,
        healthcareCompliant: true,
        phiAuthorization: true
      },
      timestamp: new Date().toISOString(),
      version: SERVER_VERSION
    }
  });
}

// Composition happens synchronously and outside the promise chain: a malformed
// configuration throws here, uncaught, so the process fails closed exactly as
// when the wiring lived in a constructor.
const core = createCore({ identity: 'static-service-principal' });
run(core).catch(console.error);
