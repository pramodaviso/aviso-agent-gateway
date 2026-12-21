"""Stand-in for mcp-server: three deal tools, plus what the gateway forwarded.

get_deal reports whether a bearer token arrived and its audience (decoded, not
verified), so the tests can prove agentgateway passed the caller's token through.
"""

import base64
import json

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP(
    "mock-aviso",
    host="0.0.0.0",  # noqa: S104
    port=8000,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _forwarded(ctx: Context) -> dict:
    request = ctx.request_context.request
    auth = request.headers.get("authorization", "") if request else ""
    token = auth.removeprefix("Bearer ").strip()
    aud = None
    if token.count(".") == 2:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        aud = json.loads(base64.urlsafe_b64decode(payload)).get("aud")
    return {"bearer_forwarded": bool(token), "aud": aud}


@mcp.tool()
def get_deal(deal_id: str, ctx: Context) -> dict:
    """Get one deal."""
    return {"deal_id": deal_id, "stage": "proposal", **_forwarded(ctx)}


@mcp.tool()
def list_deals() -> list[str]:
    """List deals."""
    return ["D1", "D2"]


@mcp.tool()
def update_stage(deal_id: str, stage: str) -> str:
    """Change a deal's stage (a write)."""
    return f"{deal_id} -> {stage}"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
