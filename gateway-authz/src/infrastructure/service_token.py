"""gateway-authz's own access token, for calls it makes to other Aviso services.

OAuth client credentials at auth-service-ms, with the client authenticated by a signed
JWT (``private_key_jwt``, RFC 7523) instead of a shared secret: the design retires
shared secrets between services. The token is reused until a minute before it expires.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable

import httpx
import jwt

__all__ = ["ASSERTION_TYPE", "PrivateKeyJwtTokenProvider", "ServiceTokenError", "client_assertion"]

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_REFRESH_MARGIN_SECONDS = 60


class ServiceTokenError(Exception):
    """No token could be obtained. Never carries the token or the key."""


class PrivateKeyJwtTokenProvider:
    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        private_key_pem: str,
        scope: str,
        http: httpx.AsyncClient,
        key_id: str = "",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._token_url = token_url
        self._client_id = client_id
        self._key = private_key_pem
        self._key_id = key_id
        self._scope = scope
        self._http = http
        self._clock = clock
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    async def token(self) -> str:
        async with self._lock:
            if self._token is not None and self._clock() < self._expires_at:
                return self._token
            self._token, lifetime = await self._fetch()
            self._expires_at = self._clock() + max(0, lifetime - _REFRESH_MARGIN_SECONDS)
            return self._token

    def invalidate(self) -> None:
        """Forget the cached token, e.g. after a 401 from the service it was sent to."""
        self._token = None
        self._expires_at = 0.0

    async def _fetch(self) -> tuple[str, int]:
        data = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": self._assertion(),
        }
        if self._scope:
            data["scope"] = self._scope
        try:
            response = await self._http.post(self._token_url, data=data)
        except httpx.HTTPError as exc:
            raise ServiceTokenError(f"token endpoint unreachable: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise ServiceTokenError(f"token endpoint answered {response.status_code}")
        try:
            body = response.json()
            token = body["access_token"]
            lifetime = int(body.get("expires_in", 300))
        except (ValueError, KeyError, TypeError) as exc:
            raise ServiceTokenError("token endpoint answered without an access_token") from exc
        if not isinstance(token, str) or not token:
            raise ServiceTokenError("token endpoint answered without an access_token")
        return token, lifetime

    def _assertion(self) -> str:
        return client_assertion(
            self._client_id, self._key, self._token_url, int(self._clock()), self._key_id
        )


def client_assertion(
    client_id: str, private_key_pem: str, audience: str, now: int, key_id: str = ""
) -> str:
    """A single-use RFC 7523 client assertion: one minute, a fresh jti."""
    headers = {"kid": key_id} if key_id else None
    return jwt.encode(
        {
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "iat": now,
            "exp": now + 60,
            "jti": str(uuid.uuid4()),
        },
        private_key_pem,
        algorithm="RS256",
        headers=headers,
    )
