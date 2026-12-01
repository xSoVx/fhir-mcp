/**
 * The audit sink: the ONLY place in the audit code that writes to the console.
 *
 * `console-guard.test.ts` allow-lists this file (not `audit-logger.ts`), so a
 * bare console call anywhere else in the audit code fails the guard.
 */

/** The startup warning for ENABLE_AUDIT=false is written once per process. */
let auditDisabledWarned = false;

/**
 * Audit off is a legitimate configuration but a loud one: the operator should
 * never discover it from an empty log. Once per process.
 */
export function warnAuditDisabledOnce(): void {
  if (auditDisabledWarned) return;
  auditDisabledWarned = true;
  console.error(
    'WARNING: audit logging is DISABLED (ENABLE_AUDIT=false). No audit records will be written.'
  );
}

/** FATAL key-configuration failure: message to stderr, then exit. Names the variable, never its value. */
export function failFatal(message: string): void {
  console.error(`FATAL: ${message}`);
  process.exit(1);
}

/**
 * Where audit records go: stderr, NOT stdout.
 *
 * This server speaks JSON-RPC over stdio (index.ts, StdioServerTransport),
 * so stdout is the protocol channel. Every record written with console.log
 * was interleaved with protocol frames on the same stream -- a correctness
 * bug for any client that parses the stream strictly, as much as a privacy
 * one, since the audit trail then lands wherever the client happens to pipe
 * the protocol rather than in a log the covered entity controls. The rest of
 * the server already writes diagnostics to stderr (index.ts uses
 * console.error for its whole startup banner), so stderr is both correct and
 * consistent.
 *
 * AUDIT_SINK=stdout restores the previous behaviour for a deployment that is
 * scraping audit records off stdout today.
 */
export function emit(line: string): void {
  if (process.env.AUDIT_SINK === 'stdout') {
    console.log(line);
    return;
  }
  console.error(line);
}
