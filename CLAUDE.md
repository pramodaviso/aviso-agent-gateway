# CLAUDE.md

- gateway-authz follows mcp-server's coding standards (DDD layers enforced by
  import-linter, Pydantic v2 frozen models, mypy --strict, ruff). The composition root is
  `gateway-authz/src/server.py`.
- The caller and tenant-policy rules in `gateway-authz/src/domain/` are ports of
  mcp-server's. Change them together; report-only compares the two.
- Every failure path denies (fail closed). Never log tokens or tool arguments.
- agentgateway is pinned. Config in `deploy/charts/agent-gateway/files/` must validate
  against that release's schema (`scripts/validate_gateway_config.py`).
- Egress (`/authz/egress`, `files/egress.yaml`) always enforces and never returns an
  allow without the user's token for the target. `files/egress.yaml` is a Helm template:
  validate the rendered output (`scripts/render_gateway_configs.sh`), not the raw file.
- Roles and responsibilities across services are in docs/responsibilities.md. gateway-authz
  only reads from other services; it never issues tokens, writes policy or stores data.
