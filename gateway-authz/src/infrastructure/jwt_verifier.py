"""Verify the caller's bearer token against auth-service-ms's JWKS.

agentgateway has already verified it (mcpAuthentication / jwtAuth). gateway-authz
verifies again so that its decision never rests on claims it did not check itself.
Keys are cached by PyJWT's ``PyJWKClient``; an unknown ``kid`` refetches the set.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import jwt

from domain.ports import TokenInvalidError, TokenVerifierUnavailableError

__all__ = ["JwksTokenVerifier", "StaticKeyTokenVerifier"]

_REQUIRED_CLAIMS = ["exp", "iss", "aud", "sub"]


class _BaseVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        audiences: tuple[str, ...],
        algorithms: tuple[str, ...],
        leeway_seconds: int,
    ) -> None:
        if not audiences:
            raise ValueError("at least one accepted audience is required")
        self._issuer = issuer
        self._audiences = list(audiences)
        self._algorithms = list(algorithms)
        self._leeway = leeway_seconds

    def _key_for(self, token: str) -> Any:
        raise NotImplementedError

    def verify(self, token: str) -> Mapping[str, Any]:
        try:
            key = self._key_for(token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=self._algorithms,
                audience=self._audiences,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": _REQUIRED_CLAIMS},
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenInvalidError("token_expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise TokenInvalidError("wrong_audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise TokenInvalidError("wrong_issuer") from exc
        except jwt.PyJWKClientConnectionError as exc:
            raise TokenVerifierUnavailableError(type(exc.__cause__ or exc).__name__) from exc
        except jwt.PyJWKClientError as exc:
            raise TokenInvalidError("unknown_signing_key") from exc
        except jwt.PyJWTError as exc:
            raise TokenInvalidError("invalid_token") from exc
        return claims


class JwksTokenVerifier(_BaseVerifier):
    """Keys from a JWKS URL, cached."""

    def __init__(
        self,
        *,
        jwks_url: str,
        issuer: str,
        audiences: tuple[str, ...],
        algorithms: tuple[str, ...],
        leeway_seconds: int,
        timeout_seconds: float = 2.0,
    ) -> None:
        super().__init__(
            issuer=issuer,
            audiences=audiences,
            algorithms=algorithms,
            leeway_seconds=leeway_seconds,
        )
        # The key set is cached for 600 s and re-fetched on an unknown kid. Individual
        # keys are not cached on top of it (cache_keys): PyJWT's per-kid cache never
        # expires, so a key removed from the set would stay trusted until restart.
        self._client = jwt.PyJWKClient(
            jwks_url, cache_keys=False, lifespan=600, timeout=int(max(1, timeout_seconds))
        )

    def _key_for(self, token: str) -> Any:
        return self._client.get_signing_key_from_jwt(token).key

    def ready(self) -> bool:
        """At least one signing key can be fetched."""
        try:
            return bool(self._client.get_signing_keys())
        except jwt.PyJWKClientError:
            return False


class StaticKeyTokenVerifier(_BaseVerifier):
    """One known public key. Tests and local development only."""

    def __init__(
        self,
        *,
        key: Any,
        issuer: str,
        audiences: tuple[str, ...],
        algorithms: tuple[str, ...] = ("RS256",),
        leeway_seconds: int = 0,
    ) -> None:
        super().__init__(
            issuer=issuer,
            audiences=audiences,
            algorithms=algorithms,
            leeway_seconds=leeway_seconds,
        )
        self._key = key

    def _key_for(self, token: str) -> Any:
        return self._key

    def ready(self) -> bool:
        return True
