import express, { Express, Request, RequestHandler, Response } from 'express';
import cors from 'cors';
import Joi from 'joi';

import { BridgeConfig } from './config.js';
import { createAuthenticator } from './security/auth.js';
import {
  validationSchemas,
  validateRequest,
  validateContentType,
  validateRequestSize
} from './security/validation.js';
import {
  createGeneralRateLimit,
  createProgressiveDelay,
  createReadLimiter,
  createWriteLimiter,
  createCheckBlocked,
  createRecordFailedAttempt,
  handleSuspiciousErrors,
  SuspiciousActivityDetector
} from './security/rate-limiting.js';
import {
  securityHeaders,
  createHttpsGuard,
  validateRequestPatterns,
  securityMonitoring,
  createSecurityErrorHandler
} from './security/headers.js';

/** The part of the MCP bridge the HTTP layer depends on. */
export interface McpRequester {
  sendRequest(method: string, params?: unknown): Promise<unknown>;
}

interface ToolRoute {
  path: string;
  tool: string;
  label: string;
  schema: Joi.ObjectSchema;
  write: boolean;
}

/**
 * The only tool routes. There is deliberately no generic `/tools/:toolName`
 * route: every callable tool is named here with its own schema and limiter.
 */
const TOOL_ROUTES: ToolRoute[] = [
  { path: '/fhir/capabilities', tool: 'fhir.capabilities', label: 'FHIR capabilities', schema: validationSchemas.fhirCapabilities, write: false },
  { path: '/fhir/search', tool: 'fhir.search', label: 'FHIR search', schema: validationSchemas.fhirSearch, write: false },
  { path: '/fhir/read', tool: 'fhir.read', label: 'FHIR read', schema: validationSchemas.fhirRead, write: false },
  { path: '/terminology/lookup', tool: 'terminology.lookup', label: 'Terminology lookup', schema: validationSchemas.terminologyLookup, write: false },
  { path: '/terminology/expand', tool: 'terminology.expand', label: 'Terminology expand', schema: validationSchemas.terminologyExpand, write: false },
  { path: '/fhir/create', tool: 'fhir.create', label: 'FHIR create', schema: validationSchemas.fhirCreate, write: true },
  { path: '/fhir/update', tool: 'fhir.update', label: 'FHIR update', schema: validationSchemas.fhirUpdate, write: true }
];

/** Build the Express application. Pure construction: nothing is listened on or spawned. */
export function createApp(
  config: BridgeConfig,
  bridge: McpRequester,
  options: { progressiveDelay?: boolean } = {}
): Express {
  const app = express();
  app.disable('x-powered-by');

  // Trust proxy only from explicit configuration that names the proxy.
  app.set('trust proxy', config.trustProxy === false ? false : config.trustProxy);

  const detector = new SuspiciousActivityDetector();

  // Security middleware stack - ORDER IS IMPORTANT
  app.use(...securityHeaders);
  app.use(validateRequestPatterns);
  app.use(securityMonitoring);
  app.use(createCheckBlocked(detector));
  app.use(createRecordFailedAttempt(detector));

  // CORS: configured origins only, no wildcard and no fallback. With no
  // configured origins no cross-origin access is granted.
  app.use(cors({
    origin: (origin, callback) => {
      callback(null, origin !== undefined && config.allowedOrigins.includes(origin));
    },
    credentials: false,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-Request-ID'],
    exposedHeaders: ['X-Request-ID']
  }));

  // Liveness probe: the only unauthenticated route.
  app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });

  app.use(createHttpsGuard(config.requireHttps));
  // Address-keyed limits run before authentication so credential guessing is throttled.
  if (options.progressiveDelay !== false) app.use(createProgressiveDelay());
  app.use(createGeneralRateLimit());
  app.use(createAuthenticator(config.authTokens));

  // Everything below this line is authenticated.
  app.use(validateContentType);
  app.use(validateRequestSize(1024 * 1024));
  app.use(express.json({ limit: '1mb', strict: true }));

  const failure = (res: Response, req: Request, label: string, error: unknown): void => {
    const body: Record<string, unknown> = {
      error: `${label} request failed`,
      message: 'Internal server error',
      requestId: req.get('X-Request-ID'),
      timestamp: new Date().toISOString()
    };
    if (!config.isProduction && error instanceof Error) body.message = error.message;
    res.status(500).json(body);
  };

  // List available tools
  app.get('/tools', createReadLimiter('tools'), async (req: Request, res: Response) => {
    try {
      res.json(await bridge.sendRequest('tools/list'));
    } catch (error) {
      failure(res, req, 'Tool list', error);
    }
  });

  for (const route of TOOL_ROUTES) {
    const limiter: RequestHandler = route.write
      ? createWriteLimiter(route.path)
      : createReadLimiter(route.path);
    app.post(
      route.path,
      limiter,
      validateRequest(route.schema),
      async (req: Request, res: Response) => {
        try {
          res.json(await bridge.sendRequest('tools/call', { name: route.tool, arguments: req.body }));
        } catch (error) {
          failure(res, req, route.label, error);
        }
      }
    );
  }

  // 404 handler: does not echo the requested URL.
  app.use((req: Request, res: Response) => {
    res.status(404).json({
      error: 'Not Found',
      message: 'The requested endpoint does not exist',
      requestId: req.get('X-Request-ID'),
      timestamp: new Date().toISOString()
    });
  });

  // Error handling middleware - MUST BE LAST
  app.use(handleSuspiciousErrors);
  app.use(createSecurityErrorHandler(config.isProduction));

  return app;
}
