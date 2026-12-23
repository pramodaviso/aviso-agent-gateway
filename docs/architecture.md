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
   refuses nothing except the kill switches, for at most 30 days, then `enforce`. Kill
   switches (and an unreadable kill-switch file) always refuse: mcp-server and a2a-server
   have none of their own. The mode is a required setting.
9. **mTLS between agentgateway and gateway-authz**, plus a NetworkPolicy that admits only
   agentgateway pods. Health and metrics are on a separate pod-only port, because probes
   cannot present a client certificate.
10. **MCP sessions across replicas**: every agentgateway replica gets the same
    `config.session.key`, so the session id (which encrypts the upstream session map) is
    valid on any replica.

11. **Egress is its own pool** (steps 1.17, 1.19, 1.20), so outbound calls to customers
    never share pods, routes or network policy with inbound traffic. Only the web app's
    back end may call it; it may reach gateway-authz and public 443. One route per
    reviewed target (`egress.targets` in values), rendered from the same list gateway-authz
    loads, so a target has a route only if gateway-authz knows it, and vice versa.
12. **The user's own token, released per call.** On egress gateway-authz verifies the
    user-context token (aud = the gateway's egress, `token_use: user_context`, a direct
    `act`), applies the minimum policy (read tools from the target's reviewed list, only
    the MCP methods a read needs, writes off), then exchanges the token once per egress
    token at auth-service-ms for one addressed to the broker (act nested) and asks the
    broker to release the user's token for that target with this decision's id. The
    allow response carries `Authorization: Bearer <that token>`; agentgateway copies that
    header alone onto the upstream request (`includeResponseHeaders`). `jwtAuth` removes
    the Aviso token after verifying it, so it never leaves. Proven in the e2e: the mock
    customer endpoint sees only the broker's token.
13. **Egress always enforces.** Report mode applies to inbound routes only: an outbound
    call that should have been refused cannot be taken back.
14. **Fixed refusals.** A deny names its reason in `error_description` and
    `x-aviso-refusal`, from a fixed list (an upstream's own wording goes only to the audit
    line's `reason_detail`); a missing or expired connection is `error: connect_required` (403)
    with the target id, which the web app turns into "Connect LogicMonitor" (step 1.20).
15. **Untrusted results.** Every egress response carries `x-aviso-untrusted: true`; the
    chat's taint handling (1.19, 1.26) keys on it.
16. **Logs to Splunk** through a fluent-bit sidecar in each pod (`logShipping`), as the
    other services ship theirs, with TLS verified and a disk buffer while Splunk is
    unreachable. gateway-authz writes one JSON object per line (audit lines with
    `event: gateway_authz.decision`, application lines with `level`, `logger`,
    `message`, `event_type`) to stdout and to a file the sidecar tails. agentgateway sends
    its request logs to the sidecar over OTLP; its own process lines stay on stdout,
    because its image has no shell to tee them. Tokens are masked in every line. A
    dependency that stops answering (key set, tenant policy, kill-switch file, broker)
    is refused with 503, its cause in the audit line's `reason_detail`, and one
    `dependency.unavailable` warning per cause every 30 s for alerts.

## Differences from the design to resolve

- **Tool names.** agentgateway namespaces federated tools as `<target>_<tool>`, not
  `forecast.*`. M1 has one product server and `prefixMode: never`, so names are unchanged.
  At M3 either accept `_` or rename in gateway-authz's catalog.
- **Token map.** mcp-server asks auth-service-ms's token map who the caller is; gateway-authz
  reads the caller from the token only. Report-only will show any decision this changes.
- **Quotas, node scope, in-flight slots** stay in mcp-server in M1.
- **Egress, not yet built** (later in 1.17 and 1.19): fixed egress addresses through the
  egress-proxy namespace (dev uses public 443 from the pool); redaction of customer
  results; per-turn taint state and the 50-call run budget; manifest pinning (1.18).
- **Egress targets from a file** until the registry (1.43) serves them; the
  `EgressTargetSource` port is the seam.

## Needed from other repos before dev go-live

Checked against each repo's code on 2026-12-22. The gateway itself stores nothing: no
table, collection or migration of its own (policy is read from mcp-server, kill switches
from a ConfigMap, audit goes to stdout).

**Data: no new table or collection is needed anywhere for M1.**

| Store | Owner | What the gateway uses | Exists? |
| --- | --- | --- | --- |
| Mongo, each tenant's DB, collection `mcp_policy`, `_id: "mcp"` | mcp-server | Read through `GET /internal/tenants/{t}/mcp-policy` | Yes, written by onboarding (upsert). No document means 404, which the gateway treats as "deny". |
| Postgres registry (`MCP_DATABASE_URL`) | mcp-server / shared-libs | Indirectly (mcp-server resolves the tenant's Mongo) | Yes |
| auth-service-ms session_db `mcp_oauth_client.allowed_resources` | auth-service-ms | Must include the new resource URL for clients that should get it | Column exists; needs a **data update** (step 1.39), not a migration |
| a2a-server Postgres (`a2a_tenants`, ...) and tenant Mongo `a2a_*` | a2a-server | Nothing (A2A pool is off in M1) | Yes; schema via its in-code `MIGRATIONS` list (latest 8) |

**Code and settings.** Status 2026-12-22: the three LM-blocking code changes are on
branches, not merged: auth-service-ms `pramod/gateway-authz-platform-client`, mcp-server
`pramod/gateway-audience-and-policy-reader`, shared-libs-ms `pramod/verifier-audience-list`
(typing only; mcp-server works with the released shared-libs).

| Repo | Change | Kind | Step |
| --- | --- | --- | --- |
| auth-service-ms | A **platform service client** at `/oauth/token`: client_credentials with private_key_jwt (via `jwks_uri`), not tenant-bound, token with `tenant_scope: platform`, `token_use: service`, new scope `tenants:read`. Today client_credentials only serves tenant-bound `{tenant}$external_client` rows (scopes limited to MCP/A2A scopes) and the onboarding token is minted internally, so this is **code**. Recommended: a `PLATFORM_SERVICE_CLIENTS` setting (like `FIRST_PARTY_OIDC_CLIENTS`), so no table is needed. | code + setting | 1.38 |
| auth-service-ms | Issue and accept tokens for `https://agents-dev.aviso.com/mcp`: add it to `MCP_OAUTH_ALLOWED_RESOURCES` (setting), but `server_for_resource`, default scopes, `/internal/tokens/map` and introspection know only `EXTERNAL_MCP_RESOURCE_URL`, so they need **code** to accept a list. Plus the `allowed_resources` data update above. | code + setting + data | 1.39 |
| mcp-server | Accept two audiences. One `auth_resource_url` goes to shared-libs `JwksJwtVerifierConfig(audience: str)`, so this is **code in shared-libs-ms** (audience list) and mcp-server (new setting, `.env.example`). | code (2 repos) | 1.39 |
| mcp-server | `ServiceTokenGuard` takes one client and one scope for GET, PUT and DELETE. Needs a per-method rule: GET also accepts `gateway-authz` + `tenants:read`; PUT/DELETE stay onboarding-only. **Code.** | code | 1.38 |
| a2a-server (M2) | Add `https://agents-dev.aviso.com/a2a` to `AUTH_AUDIENCE` (already a list). **Settings only**, in dev.yaml and dev-worker.yaml. | setting | 1.39 |
| api-gatway-ms | Forward the old `/mcp` paths to the gateway with its auth middleware off for them | code | 1.27 |
| Platform | DNS for `agents-dev.aviso.com` to `dev-shared-alb`; Secrets `agent-gateway-session`, `agent-gateway-authz-client-tls`, `gateway-authz-server-tls`, `gateway-authz-client-key`, `agent-gateway-splunk-hec` (key `SPLUNK_HEC_TOKEN`, the HEC token the other services use); ECR repository `dev/gateway-authz` | infra | 1.16 |

Until the auth-service-ms and mcp-server code lands, the gateway can still go to dev in
report mode with `GATEWAY_AUTHZ_POLICY_SOURCE=file` (a mounted policy file) instead of the
mcp-server API,
and with only the old audience in `mcpAuthentication`.

Found in auth-service-ms while checking (not gateway work): `runtime.py` flags
`MCP_OAUTH_AUTO_CREATE_TABLES` in production but the refusal to start is commented out;
`token_exchange.py` (uncommitted) reads `TOKEN_EXCHANGE_*` settings that are not defined
and its view is not routed yet; it also serves only the first hop (first-party clients),
not gateway-authz's exchange for the broker.

## Needed for egress (LM reverse path)

Egress is off in dev (`pools.egress.enabled: false`) until these exist.

| Repo | Change | Step |
| --- | --- | --- |
| auth-service-ms | The exchange, both hops: built on branch `pramod/token-exchange` (on top of `pramod/gateway-authz-platform-client`). Turn on with `TOKEN_EXCHANGE_ENABLED`, `TOKEN_EXCHANGE_AUDIENCES` (egress and broker) and `TOKEN_EXCHANGE_DELEGATIONS` `{"gateway-authz": {"subject_audiences": [<egress>], "audiences": [<broker>]}}`, plus `FIRST_PARTY_OIDC_*` for the web app | 1.3, 1.4 |
| auth-service-ms | `TOKEN_EXCHANGE_AUDIENCES` lists the gateway's egress (`https://agents-dev.aviso.com/egress`) and the broker | 1.4 |
| aviso-credential-broker | Deployed on dev with gateway-authz's client certificate trusted on its internal listener; LM's connection registered as target `lm-okta` | 1.11 to 1.13 |
| analytics-server (BFF) | Calls `/egress/mcp/<target>` on the egress pool's Service with an egress token; turns `connect_required` into the Connect popup | 1.24, 1.25 |
| LogicMonitor | The MCP URL of its Okta Agent Gateway and the read tools to allow; Aviso Assistant registered in Okta | 1.34 |
| Platform | Secret `gateway-authz-broker-client-tls`; the BFF's pod labels and namespace for the egress NetworkPolicy | 0.7 |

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
| Header from external authorization onto the upstream request | Egress (`includeResponseHeaders: [authorization]`) | Proven in the e2e with an `mcp` backend; confirm against LM's gateway in 1.35 |
| Response hook (redaction) | Not used yet | Needed for 1.17 redaction and 3.4 |
| Overhead | — | p95 added latency within the 120 ms inbound target; gateway-authz p95 ≤ 15 ms (`gateway_authz_decision_seconds`) |
