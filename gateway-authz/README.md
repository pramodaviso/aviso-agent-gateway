# gateway-authz

External authorization for the Aviso Agent Gateway. agentgateway calls it on every MCP
and A2A request (`/authz/mcp`, `/authz/a2a`, mTLS). It verifies the bearer token, reads the
caller from it, applies kill switches and the tenant's MCP policy, decides, and writes one
audit line per decision. In `report` mode it records every decision but refuses only on kill switches.

| Answer | Meaning |
| --- | --- |
| `200 {"filter": true, "tools": [...]}` | Allow; agentgateway cuts tools/list to `tools` |
| `200 {"filter": false, ...}` | Allow without filtering (report mode, A2A) |
| `401` / `403` / `400` / `503` + JSON | Deny; agentgateway returns it to the client |

Ops port (pod only): `/health`, `/ready` (JWKS and kill switches readable), `/metrics`.
Settings: `.env.example`. Design and decisions: `../docs/architecture.md`.
