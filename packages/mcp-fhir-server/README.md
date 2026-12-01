# @fhir-mcp/server

MCP server for FHIR and HL7 terminology operations, with PHI-aware masking and audit logging.

MCP Registry name: `io.github.xSoVx/fhir-mcp`

## Requirements

- Node.js 20 or later
- A reachable FHIR R4 server (`FHIR_BASE_URL`)

## Install and run

Run without installing (stdio transport, for MCP clients):

```bash
npx -y @fhir-mcp/server
```

Or install globally:

```bash
npm install -g @fhir-mcp/server
fhir-mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "fhir": {
      "command": "npx",
      "args": ["-y", "@fhir-mcp/server"],
      "env": {
        "FHIR_BASE_URL": "https://fhir.example.org/r4",
        "MCP_SERVICE_PRINCIPAL_ID": "svc-example",
        "MCP_SERVICE_PRINCIPAL_SCOPES": "system/*.read"
      }
    }
  }
}
```

## Environment variables

| Variable | Required | Secret | Description |
| --- | --- | --- | --- |
| `FHIR_BASE_URL` | yes | no | Base URL of the FHIR R4 server. |
| `FHIR_TOKEN` | no | yes | Bearer token for the FHIR server. |
| `TERMINOLOGY_BASE_URL` | no | no | Base URL of the terminology service. |
| `TERMINOLOGY_TOKEN` | no | yes | Bearer token for the terminology service. |
| `PHI_MODE` | no | no | `safe` (default) masks PHI (output is pseudonymised). `trusted` disables PHI masking and authorization; see the security document. |
| `PHI_TRUSTED_MODE_ACK` | with `trusted` | no | Must be `true` when `PHI_MODE=trusted`, otherwise startup exits. |
| `ENABLE_AUDIT` | no | no | Audit logging is on unless set to `false`. |
| `AUDIT_SINK` | no | no | Audit records go to stderr by default. `stdout` is available for legacy setups. |
| `AUDIT_HASH_KEY` | no | yes | Key used to hash identifiers in audit records. |
| `MCP_SERVICE_PRINCIPAL_ID` | for PHI reads | no | Identity of the calling service. |
| `MCP_SERVICE_PRINCIPAL_SCOPES` | for PHI reads | no | Scopes granted to that identity, for example `system/*.read`. |
| `MCP_TRANSPORT` | no | no | `stdio` (default) or `http`. |
| `PORT` | no | no | HTTP port when `MCP_TRANSPORT=http` (default `8080`). |
| `AUTH_TOKEN` | HTTP mode | yes | Bearer token for the HTTP transport (at least 32 characters). Several distinct comma-separated tokens map to distinct Principals. |

## Identity is required for PHI reads

Reads of identifiable or restricted resources fail closed. Without a configured principal (`MCP_SERVICE_PRINCIPAL_ID` and `MCP_SERVICE_PRINCIPAL_SCOPES`), the server denies the request and returns no resource body. Set both variables before reading patient data. Restricted resource types need a separate `x-restricted/*.read` scope. One deployment runs as one service identity behind your own gateway; there is no OAuth or per-user token verification. To separate callers, configure several tokens with one distinct principal id each.

## Security

Read the [security guide](https://github.com/xSoVx/fhir-mcp/blob/main/docs/SECURITY.md) before deploying. It covers the threat model, masking behavior, audit logging and known limitations. It is not a compliance attestation.

## License

MIT. See [LICENSE](./LICENSE).
