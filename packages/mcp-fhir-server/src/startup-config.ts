import { parsePhiGuardMode, PhiGuardMode } from './security/phi-guard.js';
import { AuditLogger } from './security/audit-logger.js';

/** Environment variable that must equal `true` before `PHI_MODE=trusted` starts. */
export const PHI_TRUSTED_MODE_ACK_ENV = 'PHI_TRUSTED_MODE_ACK';

/** Audit operation recorded once at startup when masking is disabled. */
export const PHI_MASKING_DISABLED_OPERATION = 'phi_masking_disabled';

/** Built-in public demo upstreams used when a base URL is unset. */
export const DEFAULT_FHIR_BASE_URL = 'https://hapi.fhir.org/baseR4';
export const DEFAULT_TERMINOLOGY_BASE_URL = 'https://tx.fhir.org/r4';

/** Opt-in to start against the built-in public demo FHIR server. */
export const FHIR_ALLOW_PUBLIC_DEMO_ENV = 'FHIR_ALLOW_PUBLIC_DEMO';
/** Opt-in to a cleartext `http:` upstream on a non-loopback host. */
export const ALLOW_INSECURE_UPSTREAM_ENV = 'ALLOW_INSECURE_UPSTREAM';

/** Result of a successful startup validation. */
export interface StartupConfig {
  phiMode: PhiGuardMode;
  /** Validated upstream FHIR base URL (default applied when unset). */
  fhirBaseUrl: string;
  /** Validated terminology base URL (default applied when unset). */
  terminologyBaseUrl: string;
}

/** `origin + pathname` only: never prints userinfo, query or fragment. */
export function formatUpstreamForBanner(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    return url.origin + url.pathname;
  } catch {
    return '(invalid URL)';
  }
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return (
    h === 'localhost' ||
    h === '[::1]' ||
    h === '::1' ||
    /^127(\.\d{1,3}){3}$/.test(h)
  );
}

function sameUrl(a: URL, b: URL): boolean {
  const norm = (u: URL) => u.origin + u.pathname.replace(/\/+$/, '');
  return norm(a) === norm(b);
}

/** Returns an error message (naming variables only) or undefined when valid. */
function checkUpstream(
  varName: string,
  tokenName: string,
  raw: string | undefined,
  defaultUrl: string,
  token: string | undefined,
  allowInsecure: boolean
): string | undefined {
  const value = raw?.trim();
  if (!value) {
    return token
      ? `${varName} is unset but ${tokenName} is set. A token must not be sent to the built-in default server; set ${varName}.`
      : undefined;
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return `${varName} is not a valid absolute URL.`;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return `${varName} must use http: or https:.`;
  }
  if (url.username || url.password) {
    return `${varName} must not contain embedded credentials. Use ${tokenName} instead.`;
  }
  if (url.protocol === 'http:' && !isLoopbackHost(url.hostname) && !allowInsecure) {
    return `${varName} uses http: for a non-loopback host. Use https:, or set ${ALLOW_INSECURE_UPSTREAM_ENV}=true.`;
  }
  if (token && sameUrl(url, new URL(defaultUrl))) {
    return `${tokenName} is set but ${varName} is the built-in default server. A token must not be sent to it.`;
  }
  return undefined;
}

/** Injection points, so both entry points and tests use one code path. */
export interface StartupDeps {
  env?: NodeJS.ProcessEnv;
  /** Receives audit records. Optional: stderr warning is written regardless. */
  auditLogger?: Pick<AuditLogger, 'log'>;
  writeStderr?: (message: string) => void;
  /** Called when startup must not continue. Defaults to `process.exit`. */
  exit?: (code: number) => never;
}

/**
 * Validate startup configuration shared by the stdio and HTTP entry points.
 *
 * Today this covers `PHI_MODE`:
 *  - `safe` (default): nothing extra.
 *  - `trusted`: PHI masking and authorization are OFF. Startup is refused
 *    unless PHI_TRUSTED_MODE_ACK=true. When acknowledged, a stderr warning and
 *    one `phi_masking_disabled` audit record are written.
 *  - anything else: parsePhiGuardMode throws (unchanged behaviour).
 *
 * Messages name variables, never values.
 */
export function validateStartup(deps: StartupDeps = {}): StartupConfig {
  const env = deps.env ?? process.env;
  const writeStderr = deps.writeStderr ?? ((m: string) => console.error(m));
  const exit = deps.exit ?? ((code: number): never => process.exit(code));

  const phiMode = parsePhiGuardMode(env.PHI_MODE ?? 'safe', 'process.env.PHI_MODE');

  if (phiMode === 'trusted') {
    if (env[PHI_TRUSTED_MODE_ACK_ENV] !== 'true') {
      writeStderr(
        `FATAL: PHI_MODE=trusted disables PHI masking and authorization. ` +
          `Set ${PHI_TRUSTED_MODE_ACK_ENV}=true to acknowledge, or use PHI_MODE=safe.`
      );
      return exit(1);
    }

    writeStderr(
      'WARNING: PHI_MODE=trusted. PHI masking and PHI authorization are DISABLED; ' +
        'upstream FHIR responses are returned unmodified.'
    );
    deps.auditLogger?.log({
      operation: PHI_MASKING_DISABLED_OPERATION,
      success: true,
      metadata: { phiMode: 'trusted', reason: 'operator_acknowledged' }
    });
  }

  // Upstream configuration (Requirement 12.3-12.7).
  const fhirRaw = env.FHIR_BASE_URL?.trim();
  if (!fhirRaw && env[FHIR_ALLOW_PUBLIC_DEMO_ENV] !== 'true') {
    writeStderr(
      `FATAL: FHIR_BASE_URL is not set. Set it, or set ${FHIR_ALLOW_PUBLIC_DEMO_ENV}=true ` +
        'to use the public demo server (do not send real patient data there).'
    );
    return exit(1);
  }

  const allowInsecure = env[ALLOW_INSECURE_UPSTREAM_ENV] === 'true';
  const problems = [
    checkUpstream('FHIR_BASE_URL', 'FHIR_TOKEN', fhirRaw, DEFAULT_FHIR_BASE_URL, env.FHIR_TOKEN, allowInsecure),
    checkUpstream(
      'TERMINOLOGY_BASE_URL',
      'TERMINOLOGY_TOKEN',
      env.TERMINOLOGY_BASE_URL,
      DEFAULT_TERMINOLOGY_BASE_URL,
      env.TERMINOLOGY_TOKEN,
      allowInsecure
    )
  ].filter((p): p is string => p !== undefined);
  if (problems.length > 0) {
    for (const p of problems) writeStderr(`FATAL: ${p}`);
    return exit(1);
  }

  return {
    phiMode,
    fhirBaseUrl: fhirRaw || DEFAULT_FHIR_BASE_URL,
    terminologyBaseUrl: env.TERMINOLOGY_BASE_URL?.trim() || DEFAULT_TERMINOLOGY_BASE_URL
  };
}
