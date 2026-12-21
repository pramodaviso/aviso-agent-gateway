# Architecture and decisions

How this repository builds the Agent Gateway from the Aviso Agent Platform target design.

## Pieces

| Piece | What it is | Owner |
| --- | --- | --- |
| agentgateway | The open-source data plane (Apache 2.0, Rust, Linux Foundation). Speaks MCP (Streamable HTTP, SSE) and A2A, verifies JWTs, serves RFC 9728 metadata, calls external authorization, filters tools. Run as published, pinned to v1.8.1, standalone mode with a config file from git. No fork. | Platform |
| gateway-authz | Aviso's logic, as agentgateway's HTTP external authorization. Python. | auth-service-ms owners |
| mcp-server | Unchanged. Becomes the `aviso` product MCP server behind the gateway. Its own checks stay on until M3 as a second line. | mcp-server owners |

## Decisions in this repo

1. **Standalone agentgateway, own Helm chart.** agentgateway also ships a Kubernetes
   controller (Gateway API). The design asks for "one pinned release, configured from
   git"; a config file in a ConfigMap does that with fewer moving parts. From M3 the file
   is generated from the registry (step 3.4).
2. **HTTP external authorization, not gRPC.** Both are agentgateway features. HTTP lets
   gateway-authz return the caller's tool list in the response body, which agentgateway's
   `metadata` CEL reads (`json(response.body).tools`) and `mcpAuthorization` uses to cut
   tools/list. The allow/deny part is plain HTTP status codes, so another proxy could call
   gateway-authz the same way.
3. **gateway-authz verifies the token again.** agentgateway already did; gateway-authz does
   not rest a decision on claims it did not check. Cost: one cached-key RSA verify.
   agentgateway removes the bearer after verifying it (and restores it only for the
   upstream, via `backendAuth: passthrough`), so the config hands it to gateway-authz with
   `jwt.rawToken.unredacted()`.
4. **The JSON-RPC body goes to gateway-authz** (`includeRequestBody`, 256 KiB). It parses
   the method and tool itself rather than relying on CEL-built bodies, so GET streams and
   DELETE (no body) work the same way. Tool arguments are audited only as a SHA-256.
5. **Tenant policy from mcp-server's internal API**, the same document mcp-server enforces,
   cached 30 s per tenant. A failed read denies; nothing is served stale. Meets the
   design's "revoked user refused within 60 s" if mcp-server stores the change promptly.
6. **Kill switches from a ConfigMap file**, applied before tenant policy. Missing or invalid
   file: every request is refused until fixed.
7. **Fail closed everywhere.** agentgateway `failureMode: denyWithStatus: 503`; gateway-authz
   denies on any store error; `mcpAuthorization` uses `require`, so a missing tool list hides
   tools instead of showing them.
8. **Report mode first.** `gatewayAuthz.mode: report` records `would_deny` audit lines and
   refuses nothing, for at most 30 days, then `enforce`.
9. **mTLS between agentgateway and gateway-authz**, plus a NetworkPolicy that admits only
   agentgateway pods. Health and metrics are on a separate pod-only port, because probes
   cannot present a client certificate.
10. **MCP sessions across replicas**: every agentgateway replica gets the same
    `config.session.key`, so the session id (which encrypts the upstream session map) is
    valid on any replica.

## Differences from the design to resolve

- **Tool names.** agentgateway namespaces federated tools as `<target>_<tool>`, not
  `forecast.*`. M1 has one product server and `prefixMode: never`, so names are unchanged.
  At M3 either accept `_` or rename in gateway-authz's catalog.
- **Token map.** mcp-server asks auth-service-ms's token map who the caller is; gateway-authz
  reads the caller from the token only. Report-only will show any decision this changes.
- **Quotas, node scope, in-flight slots** stay in mcp-server in M1.

## Needed from other repos before dev go-live

| Repo | Change | Step |
| --- | --- | --- |
| mcp-server | Accept the new audience (`https://agents-dev.aviso.com/mcp`) as well as the old one; today it takes one `AUTH_RESOURCE_URL` | 1.39 |
| mcp-server | A read-only scope on `GET /internal/tenants/{t}/mcp-policy` for client `gateway-authz` (today only `auth-service-onboarding` with `tenants:onboard`, which can also write) | 1.38 |
| auth-service-ms | Register client `gateway-authz` (client credentials, private_key_jwt, scope `tenants:read`); issue tokens for the new resource URL | 1.38, 1.39 |
| api-gatway-ms | Forward the old `/mcp` paths to the gateway with its auth middleware off for them | 1.27 |
| Platform | DNS and certificate for `agents-dev.aviso.com`; Secrets `agent-gateway-session`, `agent-gateway-authz-client-tls`, `gateway-authz-server-tls`, `gateway-authz-client-key`; ECR repository `gateway-authz`; mirror of the agentgateway image | 1.16 |

## Pilot checklist (step 0.9)

Each item must be confirmed on dev, or gets its gateway-authz fallback.

| Capability | How this repo relies on it | How to confirm |
| --- | --- | --- |
| JWT check against auth-service-ms JWKS, two audiences | `mcpAuthentication.audiences` | Tokens for old and new resource both reach mcp-server |
| RFC 9728 metadata on the new host | `resourceMetadata` | `GET /.well-known/oauth-protected-resource/mcp` names auth-service-ms; Claude connects with no client change |
| Request body to external authorization | `includeRequestBody` | gateway-authz audit lines show the tool for tools/call |
| Response body to `extauthz` metadata | `metadata: tools` | `extauthz.tools` visible to `mcpAuthorization` (the authzen example does this) |
| Per-caller tools/list filtering | `mcpAuthorization` `require` | Two tenants with different allow-lists see different lists |
| Fail closed | `failureMode` | Stop gateway-authz: calls get 503 |
| mTLS to gateway-authz | `extAuthz.policies.backendTLS` | A pod without the client cert cannot connect |
| Sessions across replicas | `config.session.key` | Kill the replica holding a session; the client continues |
| SSE and streaming | MCP GET stream | Long-running tool call streams through; ALB idle timeout 300 s |
| Header changes upstream, response hook (redaction) | Not used in M1 | Needed for 1.17 and 3.4 |
| Overhead | — | p95 added latency within the 120 ms inbound target; gateway-authz p95 ≤ 15 ms (`gateway_authz_decision_seconds`) |
