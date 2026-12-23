# Aviso Agent Gateway

One gateway for every MCP and A2A call, behind the edge (`api-gatway-ms`). It is built
on **[agentgateway](https://github.com/agentgateway/agentgateway)**, the open-source MCP
and A2A proxy (Apache 2.0, written in Rust, a Linux Foundation project), with Aviso's
identity and policy in one extension service, **gateway-authz**, that agentgateway calls
on every request.

This repository implements the Agent Gateway part of M1 in the Aviso Agent Platform
target design (*Do we need an MCP and agent gateway?*, *How to build it*):

| Step | What | Here |
| --- | --- | --- |
| 1.16 | agentgateway, one pinned release (v1.8.1), config in git, separate MCP and A2A pools, routes on the gateway's own host to mcp-server, tokens checked against auth-service-ms JWKS; Helm, KEDA, NetworkPolicy | `deploy/charts/agent-gateway` |
| 1.38 | gateway-authz as agentgateway's external authorization: tenant tool policy, tools/list filtering, kill switches, audit, metrics; report-only first; fail closed; mTLS | `gateway-authz/` |
| 1.39 (gateway side) | Protected-resource metadata on the new host; old and new audiences accepted | `files/mcp.yaml` |
| 2.3 (prepared, off) | A2A pool in front of a2a-server | `files/a2a.yaml`, `pools.a2a.enabled` |

Not here yet (they wait for other steps): egress routes to customer gateways (1.17, needs
the registry 1.43, the credential broker and token exchange 1.4), agents as MCP tools
(1.21), token exchange per backend (2.15, 3.4). See `docs/architecture.md` and `docs/responsibilities.md`.

## Layout

```
deploy/charts/agent-gateway/   Helm chart: agentgateway pools, gateway-authz, NetworkPolicy, KEDA, ingress
  files/mcp.yaml               agentgateway config, MCP pool (the source of truth)
  files/a2a.yaml               agentgateway config, A2A pool (off in M1)
  files/egress.yaml            agentgateway config, egress pool: a Helm template, one route per egress.targets entry
deploy/helm-values/            dev.yaml, prod.yaml
gateway-authz/                 Python 3.12 external authorization service
local/                         docker-compose for a local gateway in front of a local mcp-server
scripts/validate_gateway_config.py   checks gateway configs against the pinned release's schema
scripts/render_gateway_configs.sh    the configs as deployed (egress rendered by Helm), for the checks
docs/architecture.md           request path, decisions, what to confirm in the pilot
```

## Request path (MCP)

```
client ─► edge ─► agentgateway /mcp
                   1. mcpAuthentication: iss, aud (new or old resource), exp, against auth-service-ms JWKS
                   2. extAuthz ─mTLS─► gateway-authz /authz/mcp
                        verifies the token again; caller from claims; kill switches;
                        tenant policy (mcp-server's internal API, cached 30 s);
                        tools/call tool on the allow-list; audit line + metrics
                   3. mcpAuthorization: tools/list cut to gateway-authz's tool list
                   4. ─► mcp-server (the `aviso` product server), caller's token unchanged until M3
```

## Request path (egress, the user's own token to a customer)

```
web app back end ─► agentgateway egress pool /egress/mcp/<target>
                   1. jwtAuth: the user-context token (aud = the gateway's egress)
                   2. extAuthz ─mTLS─► gateway-authz /authz/egress
                        caller from claims; target from the path; kill switches;
                        read tools only; exchange at auth-service-ms (once per egress
                        token) for a broker token; broker releases the user's token
                        for this decision; answer carries Authorization for upstream
                   3. mcpAuthorization: tools/list cut to the target's read tools
                   4. ─► the customer's MCP endpoint with only the user's own token;
                        response marked x-aviso-untrusted
```

## Develop

```
cd gateway-authz
uv sync
uv run pytest            # 100% coverage gate
uv run ruff check src tests && uv run mypy src && uv run lint-imports
```

Validate the gateway config against the pinned agentgateway schema:

```
curl -fsSL https://raw.githubusercontent.com/agentgateway/agentgateway/v1.8.1/schema/config.json -o /tmp/agw-schema.json
uv run --no-project --with jsonschema --with pyyaml python scripts/validate_gateway_config.py \
  --schema /tmp/agw-schema.json deploy/charts/agent-gateway/files/*.yaml
helm lint deploy/charts/agent-gateway -f deploy/helm-values/dev.yaml --set gatewayAuthz.image.tag=local
```

End-to-end test (needs Docker; leaves nothing running): the pinned agentgateway with the
real config and gateway-authz, against a test issuer and a mock MCP server, in enforce
then report mode:

```
e2e/run.sh
scripts/validate_with_agentgateway.sh   # the pinned binary's own --validate-only
```

Run locally against a real mcp-server on :8000: see `local/docker-compose.yaml`.

## Upgrading agentgateway

One pinned release. Change `appVersion` in `Chart.yaml`, `agentgateway.image.tag` in
`values.yaml` and `AGENTGATEWAY_VERSION` in `.github/workflows/checks.yml` together; CI
checks they match and validates the config with that release's schema and binary.
Upgrade on a schedule after the MCP and A2A conformance suites pass (step 4.9). Aviso's
logic lives only in gateway-authz, behind agentgateway's standard external-authorization
interface, so the data plane can be replaced without touching it.
