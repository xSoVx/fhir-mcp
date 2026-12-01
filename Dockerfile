# Multi-stage Dockerfile for the FHIR-MCP Server (@fhir-mcp/server).
#
# Default entrypoint: the stdio Server. Run it with an open stdin:
#   docker run --rm -i <image>
#
# For the HTTP transport, override the command and supply the required
# environment (see docker-compose.yml):
#   node packages/mcp-fhir-server/dist/http.js
# The HTTP transport refuses to start without AUTH_TOKEN (at least 32
# characters) unless ALLOW_UNAUTHENTICATED_HTTP=true, and binds 127.0.0.1
# unless HOST is set. No secret is baked into this image.
FROM node:20-alpine AS builder

WORKDIR /usr/src/app

# Copy manifests first so the dependency layer is cached. Every workspace
# manifest must be present for `npm ci` to resolve the lockfile.
COPY package*.json ./
COPY packages/mcp-fhir-server/package*.json ./packages/mcp-fhir-server/
COPY packages/examples/http-bridge/package*.json ./packages/examples/http-bridge/

RUN npm ci --workspace=@fhir-mcp/server --include-workspace-root && npm cache clean --force

COPY packages/mcp-fhir-server/ ./packages/mcp-fhir-server/
COPY spec/ ./spec/
COPY tsconfig.json ./

RUN npm run build --workspace=@fhir-mcp/server

# Verify the build outputs exist
RUN ls -la packages/mcp-fhir-server/dist/index.js packages/mcp-fhir-server/dist/http.js

# Production stage
FROM node:20-alpine

RUN apk add --no-cache dumb-init

WORKDIR /usr/src/app

COPY --from=builder /usr/src/app/package*.json ./
COPY --from=builder /usr/src/app/packages/mcp-fhir-server/package*.json ./packages/mcp-fhir-server/
COPY --from=builder /usr/src/app/packages/examples/http-bridge/package*.json ./packages/examples/http-bridge/

# Production dependencies of the Server only
RUN npm ci --omit=dev --workspace=@fhir-mcp/server && npm cache clean --force

COPY --from=builder /usr/src/app/packages/mcp-fhir-server/dist ./packages/mcp-fhir-server/dist

# Run as the unprivileged user that ships with the node image
RUN mkdir -p /usr/src/app/logs && chown -R node:node /usr/src/app/logs

ENV NODE_ENV=production
ENV NODE_OPTIONS="--max-old-space-size=512 --no-warnings"
ENV NPM_CONFIG_FUND=false

# Server defaults. Masking stays on; audit stays on.
ENV PHI_MODE=safe
ENV ENABLE_AUDIT=true
# FHIR_BASE_URL is deliberately not set: supply it at run time, or set
# FHIR_ALLOW_PUBLIC_DEMO=true to use the public demo (no real patient data).
ENV TERMINOLOGY_BASE_URL=https://tx.fhir.org/r4

USER node

LABEL org.opencontainers.image.title="FHIR-MCP Server" \
      org.opencontainers.image.description="FHIR-MCP Server (stdio by default). Output is pseudonymised, not de-identified." \
      org.opencontainers.image.licenses="MIT"

# No HEALTHCHECK here: the default stdio process has no network listener.
# docker-compose.yml defines the /healthz check for the HTTP transport.

ENTRYPOINT ["dumb-init", "--"]

# Default: the stdio Server
CMD ["node", "packages/mcp-fhir-server/dist/index.js"]
