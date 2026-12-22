# Roles and responsibilities

Who owns what in the agent platform, today (M1, this repository's first release) and in
the target design. Each responsibility has exactly one owner; "second line" means another
service also checks, on purpose, until the date given, and never decides on its own.
Checked against each repository's code on 2026-12-22.

## One line per service

| Service | Its job | It never |
| --- | --- | --- |
| **api-gatway-ms** (edge) | TLS, host routing, coarse rate limits; drops client-set trust headers (`x-auth-*`, `x-gateway-auth`) | Reads, checks or swaps a token; parses MCP or A2A |
| **agentgateway** (this repo, data plane) | Speaks MCP and A2A; verifies the JWT (signature, issuer, audience, expiry); serves RFC 9728 metadata; asks gateway-authz about every request; cuts `tools/list` to what gateway-authz returns; routes to the backend | Holds Aviso rules in its config beyond wiring; stores anything |
| **gateway-authz** (this repo) | The admission decision for every call: who the caller is (from the verified token), platform kill switches, tenant and client state, which tools the caller may see and call, the A2A tenant pin; audit and decision metrics | Issues tokens; writes policy; stores data; decides what data a user may see inside a tool |
| **auth-service-ms** | The only token issuer: OAuth 2.1 server, sign-in through the tenant's IdP, client registration (CIMD, DCR, tenant clients), token map and exchange, revocation; tenant onboarding, which writes each server's tenant policy | Serves MCP or A2A traffic; stores MCP tool policy itself |
| **mcp-server** | The `aviso` product MCP server: the tools and their data access; owner of the tenant MCP policy document (`mcp_policy` in each tenant's Mongo) and its internal API | Issues tokens; accepts a write to policy from anyone but onboarding |
| **a2a-server** | Agent runtime: durable A2A tasks, queue, workers, push outbox, partner calls; owner of the agent registry (`a2a_agents`), and from step 1.43 the customer-target registry | Issues tokens; takes public traffic except through the edge (from M2, the gateway). Agent Studio reaches it on the internal load balancer |

## Responsibility matrix

| Responsibility | Owner in M1 | Second line in M1 | Target owner (step) |
| --- | --- | --- | --- |
| Issue access, service and exchanged tokens | auth-service-ms | none | auth-service-ms |
| Register clients (CIMD, DCR, tenant service clients) | auth-service-ms | none | auth-service-ms |
| Verify JWT signature, issuer, audience, expiry on `/mcp` | agentgateway | gateway-authz (re-verifies), mcp-server (until it is reachable only from the gateway) | agentgateway + gateway-authz |
| Verify tokens on `/a2a` | a2a-server | none (A2A pool off) | agentgateway + gateway-authz (M2) |
| Protected-resource metadata (RFC 9728), new URL | agentgateway | none | agentgateway |
| Protected-resource metadata, old URL | mcp-server, via api-gatway-ms | none | agentgateway (old paths forwarded, 1.27) |
| Caller identity rules (token use, tenant claim, channel) | gateway-authz | mcp-server (same rules, ported) | gateway-authz (3.x, mcp-server's copy removed) |
| Platform kill switches (all traffic, tenant, client, user, tool) | gateway-authz (ConfigMap) | none | gateway-authz, set from the admin console (S17) |
| Tenant MCP policy: data (channels, tools, clients, suspensions, limits) | mcp-server (`mcp_policy`) | none | registry in a2a-server (M3) |
| Tenant MCP policy: written | auth-service-ms onboarding, through mcp-server's PUT | none | registry, through the admin console (M3) |
| Tenant MCP policy: enforced (which tools a caller sees and calls) | gateway-authz | mcp-server | gateway-authz |
| Rate limits, quotas, in-flight slots, node scope | mcp-server (Redis, tenant Postgres) | none | gateway-authz for limits; node scope stays with the data owner |
| What data a user may see inside a tool | mcp-server and the data owners (analytics-server) | none | the data owners |
| Token for the backend (caller's token → product token) | mcp-server and a2a-server, via auth-service-ms `/internal/tokens/map`; the gateway passes the caller's token through | none | gateway-authz, by RFC 8693 exchange at auth-service-ms (M3) |
| A2A tenant path pin (`/a2a/[v1/]tenants/<t>/...` equals token tenant) | a2a-server | gateway-authz (when the A2A pool is on) | gateway-authz |
| Agent cards, catalog, agent registry | a2a-server | none | a2a-server registry, cards served through the gateway |
| Durable tasks, push, partner calls | a2a-server | none | a2a-server (agent runtime) |
| Audit of admission decisions | gateway-authz (JSON lines, no tokens or arguments) | mcp-server's own logs | gateway-authz → audit stack |
| Audit of what a tool did with data | mcp-server | none | product servers |
| Outbound call to a customer target: allowed or not (target, kill switches, read tools, methods) | gateway-authz (egress) | none | gateway-authz |
| The user's token for a customer target: held, refreshed, released per call | credential broker | none | credential broker |
| Token that lets gateway-authz ask the broker (egress token → broker token, act nested) | auth-service-ms (exchange) | none | auth-service-ms |
| Egress routes, timeouts, no retries, untrusted marking | agentgateway (egress pool) | none | agentgateway |

## Boundaries this repository keeps

- gateway-authz only **reads** from other services: `GET` on mcp-server's policy API, the
  JWKS, and its own client-credentials token. It has no database, no Redis, no write API.
- No token is minted here. Inbound, until the M3 exchange, the backend receives the
  caller's own token unchanged (`backendAuth: passthrough`). On egress gateway-authz
  swaps it for the user's own token from the broker, for one call, and keeps no
  customer token; it caches only the broker-audience token per egress token id.
- A rule that needs data the gateway does not have (a user's nodes, a record's owner) is
  not approximated here; it stays with the service that owns the data.
- When a responsibility moves here from another service (column "Target owner"), the
  other service's copy is removed in the same milestone, so no rule lives in two places
  longer than the report-then-enforce window.
