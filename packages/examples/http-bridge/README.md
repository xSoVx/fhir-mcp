# HTTP bridge example

> **Unsupported example. Not safe for PHI.**
> This bridge is a demonstration of how to put an HTTP front end on the stdio
> FHIR-MCP server. It is not published, not supported, and has not had the
> review that the stdio server has had. Do not use it with real patient data.
> For production use, run the stdio server.

## Run locally

```bash
npm run build -w @fhir-mcp/http-bridge
BRIDGE_AUTH_TOKEN=<at least 24 random characters> \
FHIR_BASE_URL=<your FHIR server> \
NODE_ENV=development \
npm start -w @fhir-mcp/http-bridge
```

The bridge refuses to start without `BRIDGE_AUTH_TOKEN`.

## Behaviour

- Every route except `GET /health` requires `Authorization: Bearer <token>` or `X-API-Key: <token>`.
  `BRIDGE_AUTH_TOKEN` may hold several comma-separated tokens.
- Binds to `127.0.0.1` by default. Override with `BIND_HOST` and `PORT`.
- Any `NODE_ENV` other than exactly `development` is treated as production.
  Production requires HTTPS by default. Set `REQUIRE_HTTPS=false` to turn that off.
- CORS allows only the origins in `ALLOWED_ORIGINS` (comma-separated). There is no wildcard and no default.
- `TRUST_PROXY` is off unless set. It must name the proxy (an IP address, a CIDR range, or
  `loopback`, `linklocal`, `uniquelocal`). `X-Forwarded-Proto` is honoured only then.
- Rate limits are per route, each with its own store, keyed on the authenticated
  identity (or the socket address before authentication).
- Request bodies use the Server's tool argument shapes, for example
  `POST /fhir/search` with `{ "resourceType": "Patient", "params": { "family": "Example" }, "count": 5 }`.
  There is no generic `/tools/:toolName` route.
- `MCP_SERVICE_PRINCIPAL_ID` and `MCP_SERVICE_PRINCIPAL_SCOPES` reach the child only
  because the bridge authenticates every caller. `BRIDGE_*` variables never do.
- The child process is initialised once per start. If it exits, pending requests fail
  and it is restarted with exponential back-off.
- Error responses never include a stack trace or the request URL, and validation errors list field names only.
- `MCP_SERVER_PATH` overrides the path of the stdio server entry point.
