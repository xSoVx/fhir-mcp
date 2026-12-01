import { BridgeConfig, ConfigError, loadConfig } from './config.js';
import { createApp } from './app.js';
import { HttpMcpBridge, buildChildEnv } from './mcp-bridge.js';

export { HttpMcpBridge };

function main(): void {
  let config: BridgeConfig;
  try {
    config = loadConfig(process.env);
  } catch (error) {
    if (error instanceof ConfigError) {
      console.error(`FATAL: ${error.message}`);
      process.exit(1);
    }
    throw error;
  }

  // Every route except /health requires authentication, so the service
  // principal (if configured) may be passed to the child.
  const bridge = new HttpMcpBridge({
    serverPath: config.serverPath,
    env: buildChildEnv(process.env, true)
  });
  void bridge.start().catch(() => {
    // The bridge restarts the child with back-off; requests fail until it is ready.
  });

  const app = createApp(config, bridge);
  const server = app.listen(config.port, config.host, () => {
    console.log(`FHIR-MCP HTTP bridge (unsupported example, not safe for PHI) listening on ${config.host}:${config.port}`);
    console.log(`Authentication: required on every route except /health`);
    console.log(`HTTPS required: ${config.requireHttps}`);
    if (config.host !== '127.0.0.1' && config.host !== '::1' && config.host !== 'localhost') {
      console.warn(`WARNING: bound to a non-loopback address (${config.host}).`);
    }
  });

  const shutdown = (): void => {
    bridge.stop();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main();
