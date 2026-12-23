"""Stand-in for a customer's MCP endpoint (LogicMonitor through Okta's gateway).

Each tool reports the bearer it received, so the tests can prove the upstream got the
user's LM token from the broker and never the Aviso token.
"""

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP(
    "mock-lm",
    host="0.0.0.0",  # noqa: S104
    port=8000,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _bearer(ctx: Context) -> str:
    request = ctx.request_context.request
    return (request.headers.get("authorization", "") if request else "").removeprefix("Bearer ")


@mcp.tool()
def list_alerts(ctx: Context) -> dict:
    """List open alerts."""
    return {"alerts": ["A1"], "bearer": _bearer(ctx)}


@mcp.tool()
def get_device(device_id: str, ctx: Context) -> dict:
    """Get one device."""
    return {"device_id": device_id, "bearer": _bearer(ctx)}


@mcp.tool()
def ack_alert(alert_id: str) -> str:
    """Acknowledge an alert (a write)."""
    return f"acked {alert_id}"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
