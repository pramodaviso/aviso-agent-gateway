# CLAUDE.md

- gateway-authz follows mcp-server's coding standards (DDD layers enforced by
  import-linter, Pydantic v2 frozen models, mypy --strict, ruff). The composition root is
  `gateway-authz/src/server.py`.
- The caller and tenant-policy rules in `gateway-authz/src/domain/` are ports of
  mcp-server's. Change them together; report-only compares the two.
- Every failure path denies (fail closed). Never log tokens or tool arguments.
- agentgateway is pinned. Config in `deploy/charts/agent-gateway/files/` must validate
  against that release's schema (`scripts/validate_gateway_config.py`).
