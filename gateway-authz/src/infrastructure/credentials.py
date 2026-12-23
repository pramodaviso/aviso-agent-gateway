"""The user's own token for a customer target: exchange at auth-service-ms, then release.

For each egress token, gateway-authz exchanges it once (RFC 8693, authenticating with
its own private_key_jwt) for a user-context token whose aud is the credential broker
and whose act chain is gateway-authz on behalf of the product (step 1.4). That broker
token is kept only while the egress token it came from is alive, keyed by that token's
id, and never used for another egress token.

Then, for every call, the broker releases the user's access token for the target
against the broker token and this decision's id (POST /v1/release, mTLS). The broker
caches and refreshes; gateway-authz keeps no customer token.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

import httpx

from domain.egress import EgressCaller, EgressTarget
from domain.ports import (
    ConnectRequiredError,
    CredentialRefusedError,
    CredentialUnavailableError,
)
from infrastructure.service_token import ASSERTION_TYPE, client_assertion

__all__ = ["BrokerClient", "BrokerCredentialSource", "TokenExchangeClient"]

_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - a URN
_EXPIRY_MARGIN_SECONDS = 10
_MAX_CACHED = 10_000


class TokenExchangeClient:
    """POST {exchange_url}: egress token in, broker-audience token out."""

    def __init__(
        self,
        *,
        exchange_url: str,
        assertion_audience: str,
        client_id: str,
        private_key_pem: str,
        broker_audience: str,
        http: httpx.AsyncClient,
        key_id: str = "",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._url = exchange_url
        self._assertion_audience = assertion_audience
        self._client_id = client_id
        self._key = private_key_pem
        self._key_id = key_id
        self._audience = broker_audience
        self._http = http
        self._clock = clock

    async def exchange(self, egress_token: str) -> tuple[str, int]:
        data = {
            "grant_type": _EXCHANGE_GRANT,
            "subject_token": egress_token,
            "subject_token_type": _ACCESS_TOKEN_TYPE,
            "requested_token_type": _ACCESS_TOKEN_TYPE,
            "audience": self._audience,
            "client_id": self._client_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": client_assertion(
                self._client_id,
                self._key,
                self._assertion_audience,
                int(self._clock()),
                self._key_id,
            ),
        }
        try:
            response = await self._http.post(self._url, data=data)
        except httpx.HTTPError as exc:
            raise CredentialUnavailableError("exchange_unreachable") from exc
        if response.status_code in (400, 401, 403):
            raise CredentialRefusedError(f"exchange_{_error(response)}")
        if response.status_code != 200:
            raise CredentialUnavailableError(f"exchange_status_{response.status_code}")
        body = _json(response)
        token = body.get("access_token")
        lifetime = body.get("expires_in")
        if not isinstance(token, str) or not token or not isinstance(lifetime, int):
            raise CredentialUnavailableError("exchange_bad_response")
        return token, lifetime


class BrokerClient:
    """POST {broker_url}/v1/release with the broker token and the decision id."""

    def __init__(self, *, broker_url: str, http: httpx.AsyncClient) -> None:
        self._url = broker_url.rstrip("/") + "/v1/release"
        self._http = http

    async def release(self, broker_token: str, target_id: str, decision_id: str) -> str:
        try:
            response = await self._http.post(
                self._url,
                json={"target_id": target_id, "decision_id": decision_id},
                headers={"Authorization": f"Bearer {broker_token}"},
            )
        except httpx.HTTPError as exc:
            raise CredentialUnavailableError("broker_unreachable") from exc
        if response.status_code == 409:
            raise ConnectRequiredError(_reason(response) or "not_connected")
        if response.status_code in (401, 403):
            raise CredentialRefusedError(f"broker_{_reason(response) or response.status_code}")
        if response.status_code != 200:
            raise CredentialUnavailableError(f"broker_status_{response.status_code}")
        token = _json(response).get("access_token")
        if not isinstance(token, str) or not token:
            raise CredentialUnavailableError("broker_bad_response")
        return token


class BrokerCredentialSource:
    def __init__(
        self,
        *,
        exchange: TokenExchangeClient,
        broker: BrokerClient,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._exchange = exchange
        self._broker = broker
        self._clock = clock
        # egress token id -> (broker token, usable until)
        self._broker_tokens: OrderedDict[str, tuple[str, float]] = OrderedDict()

    async def access_token(
        self, egress_token: str, caller: EgressCaller, target: EgressTarget, decision_id: str
    ) -> str:
        broker_token = await self._broker_token(egress_token, caller)
        return await self._broker.release(broker_token, target.connection, decision_id)

    async def _broker_token(self, egress_token: str, caller: EgressCaller) -> str:
        # Two concurrent first calls on one egress token may both exchange; harmless.
        key = caller.token_id
        now = self._clock()
        cached = self._broker_tokens.get(key)
        if cached is not None and now < cached[1]:
            return cached[0]
        token, lifetime = await self._exchange.exchange(egress_token)
        until = min(now + lifetime, caller.expires_at) - _EXPIRY_MARGIN_SECONDS
        if until > now:
            self._broker_tokens[key] = (token, until)
            self._broker_tokens.move_to_end(key)
            while len(self._broker_tokens) > _MAX_CACHED:
                self._broker_tokens.popitem(last=False)
        return token


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _error(response: httpx.Response) -> str:
    error = _json(response).get("error")
    if isinstance(error, str) and error.isidentifier() and len(error) <= 48:
        return error
    return "refused"


def _reason(response: httpx.Response) -> str | None:
    body = _json(response)
    for name in ("reason", "error"):
        value = body.get(name)
        if isinstance(value, str) and value.replace("_", "").isalnum() and len(value) <= 48:
            return value
    return None
