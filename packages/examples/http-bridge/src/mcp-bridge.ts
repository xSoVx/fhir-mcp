import { spawn, ChildProcess } from 'child_process';

const SERVICE_PRINCIPAL_ENV = ['MCP_SERVICE_PRINCIPAL_ID', 'MCP_SERVICE_PRINCIPAL_SCOPES'];
const REQUEST_TIMEOUT_MS = 30000;
const MIN_BACKOFF_MS = 1000;
const MAX_BACKOFF_MS = 30000;

/**
 * Build the environment for the spawned MCP server.
 *
 * - Bridge-only settings (`BRIDGE_*`) are never passed on, so the bridge
 *   credential cannot reach the child.
 * - `MCP_SERVICE_PRINCIPAL_*` is passed on only when the bridge authenticates
 *   its callers. Without authentication the child runs without a service
 *   principal, so unauthenticated callers cannot inherit its authority.
 * - PHI protection stays on: `PHI_MODE=safe`, audit enabled, and no
 *   trusted-mode acknowledgement is forwarded.
 */
export function buildChildEnv(
  parentEnv: NodeJS.ProcessEnv,
  callersAuthenticated: boolean
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(parentEnv)) {
    if (key.startsWith('BRIDGE_')) continue;
    if (!callersAuthenticated && SERVICE_PRINCIPAL_ENV.includes(key)) continue;
    env[key] = value;
  }
  delete env.PHI_TRUSTED_MODE_ACK;
  env.PHI_MODE = 'safe';
  env.ENABLE_AUDIT = 'true';
  return env;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: NodeJS.Timeout;
}

interface McpResponse {
  id?: number;
  result?: unknown;
  error?: { code?: number; message?: string };
}

export interface HttpMcpBridgeOptions {
  serverPath: string;
  /** Environment for the child. Defaults to `buildChildEnv(process.env, true)`. */
  env?: NodeJS.ProcessEnv;
  /** Override the child command (used by tests). Defaults to `node`. */
  command?: string;
  /** Arguments for the child command. Defaults to `[serverPath]`. */
  args?: string[];
  requestTimeoutMs?: number;
  minBackoffMs?: number;
  maxBackoffMs?: number;
}

/**
 * Bridges HTTP calls to a stdio MCP server child process.
 *
 * The child is initialised once per process start (`initialize` followed by
 * `notifications/initialized`). When the child exits, every pending request is
 * rejected and a new child is started after an exponential back-off.
 */
export class HttpMcpBridge {
  private child: ChildProcess | undefined;
  private pending = new Map<number, Pending>();
  private requestId = 1;
  private ready: Promise<void> = Promise.resolve();
  private isReady = false;
  private stopped = false;
  private restartTimer: NodeJS.Timeout | undefined;
  private backoffMs: number;

  private readonly timeoutMs: number;
  private readonly minBackoffMs: number;
  private readonly maxBackoffMs: number;

  constructor(private readonly options: HttpMcpBridgeOptions) {
    this.timeoutMs = options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
    this.minBackoffMs = options.minBackoffMs ?? MIN_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? MAX_BACKOFF_MS;
    this.backoffMs = this.minBackoffMs;
  }

  /** Start the child and complete the MCP handshake. */
  start(): Promise<void> {
    this.stopped = false;
    this.spawnChild();
    return this.ready;
  }

  /** Stop the child and do not restart it. */
  stop(): void {
    this.stopped = true;
    if (this.restartTimer) clearTimeout(this.restartTimer);
    this.restartTimer = undefined;
    this.child?.kill();
    this.failPending(new Error('MCP bridge stopped'));
  }

  /** True once the current child has completed the handshake. */
  get connected(): boolean {
    return this.isReady;
  }

  private spawnChild(): void {
    const command = this.options.command ?? 'node';
    const args = this.options.args ?? [this.options.serverPath];

    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: this.options.env ?? buildChildEnv(process.env, true)
    });
    this.child = child;
    this.isReady = false;

    let buffer = '';
    child.stdout?.on('data', (data: Buffer) => {
      buffer += data.toString();
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) this.handleLine(line);
    });

    // A write to a dead child must not crash the bridge; the exit handler fails requests.
    child.stdin?.on('error', () => undefined);

    child.on('error', (error: Error) => {
      console.error('MCP process error:', error.name);
    });

    child.on('exit', () => {
      if (this.child !== child) return;
      this.isReady = false;
      this.failPending(new Error('MCP server exited'));
      if (!this.stopped) this.scheduleRestart();
    });

    this.ready = this.initialize(child);
    // Callers observe failures through sendRequest. A child that never completes the
    // handshake is killed so the exit handler restarts it with back-off.
    this.ready.catch(() => {
      if (this.child === child && !this.isReady) child.kill();
    });
  }

  private async initialize(child: ChildProcess): Promise<void> {
    await this.rawRequest('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'fhir-mcp-http-bridge', version: '1.0.0' }
    });
    if (this.child !== child) return;
    child.stdin?.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    this.isReady = true;
    this.backoffMs = this.minBackoffMs;
  }

  private scheduleRestart(): void {
    const delay = this.backoffMs;
    this.backoffMs = Math.min(this.backoffMs * 2, this.maxBackoffMs);
    console.error(`MCP server exited; restarting in ${delay}ms`);
    this.restartTimer = setTimeout(() => {
      this.restartTimer = undefined;
      if (!this.stopped) this.spawnChild();
    }, delay);
    this.restartTimer.unref?.();
  }

  private handleLine(line: string): void {
    const text = line.trim();
    if (!text) return;
    let message: McpResponse;
    try {
      message = JSON.parse(text) as McpResponse;
    } catch {
      // Never log the line itself: it may contain PHI.
      console.error('Failed to parse MCP response');
      return;
    }
    if (typeof message.id !== 'number') return; // notification
    const pending = this.pending.get(message.id);
    if (!pending) return;
    this.pending.delete(message.id);
    clearTimeout(pending.timer);
    if (message.error) {
      pending.reject(new Error(message.error.message || 'MCP Error'));
    } else {
      pending.resolve(message.result);
    }
  }

  private failPending(error: Error): void {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
      this.pending.delete(id);
    }
  }

  private rawRequest(method: string, params: unknown): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const stdin = this.child?.stdin;
      if (!stdin || stdin.destroyed || !stdin.writable) {
        reject(new Error('MCP server unavailable'));
        return;
      }
      const id = this.requestId++;
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error('Request timeout'));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  /** Send a request once the handshake has completed. Rejects if the child is unavailable. */
  async sendRequest(method: string, params: unknown = {}): Promise<unknown> {
    await this.ready;
    if (!this.isReady) throw new Error('MCP server unavailable');
    return this.rawRequest(method, params);
  }
}
