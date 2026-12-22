"""HTTP surface of gateway-authz.

Two apps on two ports:

* the authorization app (mTLS, only agentgateway): ``/authz/mcp``, ``/authz/a2a`` and,
  when egress is on, ``/authz/egress``.
  agentgateway's HTTP external authorization calls them with the original request's
  method, the headers it was told to include, ``x-aviso-original-path`` and
  ``-method``, and the original body. 200 allows; any other status is a deny that
  agentgateway returns to the client as is.
* the ops app (plain HTTP, pod only): ``/health``, ``/ready``, ``/metrics``.

The allow body is read by agentgateway's ``metadata`` CEL (``json(response.body)``):
``filter`` says whether to cut tools/list, ``tools`` is the list to cut it to.

On egress, an allow also carries ``Authorization: Bearer <the user's token for the
target>``; agentgateway copies that header, and only that one, onto the upstream request
(``includeResponseHeaders``). A deny names a fixed reason in ``error`` (and in
``x-aviso-refusal``), e.g. ``connect_required``, which the web app turns into "Connect".
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from application.authorize import AuthorizationRequest, Authorizer, Outcome
from application.egress import EgressAuthorizer, EgressOutcome
from domain.evaluation import Decision

__all__ = ["build_authz_app", "build_ops_app"]

_METHODS = ["GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS"]
_NO_STORE = {"Cache-Control": "no-store"}
_MAX_BODY_BYTES = 262_144


def build_authz_app(authorizer: Authorizer, egress: EgressAuthorizer | None = None) -> Starlette:
    async def mcp(request: Request) -> Response:
        return await _authorize(authorizer, request, "mcp")

    async def a2a(request: Request) -> Response:
        return await _authorize(authorizer, request, "a2a")

    routes = [
        Route("/authz/mcp", mcp, methods=_METHODS),
        Route("/authz/a2a", a2a, methods=_METHODS),
    ]
    if egress is not None:
        egress_authorizer = egress

        async def egress_route(request: Request) -> Response:
            body = await request.body()
            if len(body) > _MAX_BODY_BYTES:
                return _deny_body(413, "body_too_large")
            outcome = await egress_authorizer.authorize(_request(request, "egress", body))
            return _egress_response(outcome)

        routes.append(Route("/authz/egress", egress_route, methods=_METHODS))
    return Starlette(routes=routes)


def build_ops_app(
    registry: CollectorRegistry, ready_checks: dict[str, Callable[[], bool]]
) -> Starlette:
    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok"}, headers=_NO_STORE)

    async def ready(_: Request) -> Response:
        results = {name: check() for name, check in ready_checks.items()}
        status = 200 if all(results.values()) else 503
        return JSONResponse({"ready": status == 200, "checks": results}, status, headers=_NO_STORE)

    async def metrics(_: Request) -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return Starlette(
        routes=[
            Route("/health", health),
            Route("/ready", ready),
            Route("/metrics", metrics),
        ]
    )


async def _authorize(
    authorizer: Authorizer, request: Request, route: Literal["mcp", "a2a"]
) -> Response:
    body = await request.body()
    if len(body) > _MAX_BODY_BYTES:
        return _deny_body(413, "body_too_large")
    outcome = await authorizer.authorize(_request(request, route, body))
    return _response(outcome)


def _request(
    request: Request, route: Literal["mcp", "a2a", "egress"], body: bytes
) -> AuthorizationRequest:
    headers = request.headers
    return AuthorizationRequest(
        route=route,
        http_method=headers.get("x-aviso-original-method") or request.method,
        path=headers.get("x-aviso-original-path") or "",
        authorization=headers.get("authorization"),
        body=body,
        session_present=bool(headers.get("mcp-session-id")),
        trace_id=_trace_id(headers.get("traceparent")),
    )


def _egress_response(outcome: EgressOutcome) -> Response:
    decision = outcome.decision
    headers = dict(_NO_STORE)
    headers["x-aviso-decision-id"] = outcome.decision_id
    if decision.allowed and outcome.upstream_token:
        headers["authorization"] = f"Bearer {outcome.upstream_token}"
        tools = sorted(decision.tools) if decision.tools is not None else []
        return JSONResponse({"filter": True, "tools": tools}, headers=headers)
    if decision.allowed:
        # Never allow an egress call without the user's token for the target.
        decision = Decision.deny("credential_unavailable", status=503)
    headers["x-aviso-refusal"] = decision.reason
    if decision.status == 401:
        headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
    error = (
        "connect_required"
        if decision.reason == "connect_required"
        else _error_code(decision.status)
    )
    return JSONResponse(
        {
            "error": error,
            "error_description": decision.reason,
            "target_id": outcome.target_id,
            "decision_id": outcome.decision_id,
        },
        status_code=decision.status,
        headers=headers,
    )


def _response(outcome: Outcome) -> Response:
    answer = outcome.answer
    if answer.allowed:
        tools = sorted(answer.tools) if answer.tools is not None else None
        return JSONResponse(
            {"filter": outcome.filter_tools, "tools": tools},
            headers=_NO_STORE,
        )
    headers = dict(_NO_STORE)
    if answer.status == 401:
        headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
    return JSONResponse(
        {"error": _error_code(answer.status), "error_description": answer.reason},
        status_code=answer.status,
        headers=headers,
    )


def _deny_body(status: int, reason: str) -> Response:
    return JSONResponse(
        {"error": _error_code(status), "error_description": reason},
        status_code=status,
        headers=_NO_STORE,
    )


def _error_code(status: int) -> str:
    return {
        400: "invalid_request",
        401: "invalid_token",
        403: "access_denied",
        413: "invalid_request",
        503: "temporarily_unavailable",
    }.get(status, "access_denied")


def _trace_id(traceparent: str | None) -> str | None:
    """The trace id from a W3C traceparent (``00-<trace>-<span>-<flags>``)."""
    if not traceparent:
        return None
    parts = traceparent.split("-")
    if len(parts) == 4 and len(parts[1]) == 32:
        return parts[1]
    return None
