"""OAuth 2.0 token-introspection guard (RFC 7662).

Validates an opaque bearer token by calling the authorization server's
introspection endpoint. Useful when the auth server issues
**reference tokens** (random opaque strings) rather than self-contained
JWTs — every check has to round-trip to the auth server, but the auth
server can revoke tokens instantly.

The guard:

1. Parses ``Authorization: Bearer <token>``.
2. POSTs ``token=<token>`` to the introspection endpoint with the
   resource server's client credentials (Basic auth on the introspection
   call itself).
3. Verifies the response's ``active`` field is ``True``.
4. Optionally checks ``aud`` / ``iss`` / scopes against the
   configuration.
5. Caches the response for a configurable TTL so a hot route doesn't
   hammer the introspection endpoint.

A call that yields no verdict (server down, error status, a body that is not
a JSON object) answers 503: the token was never judged.

The guard requires ``httpx`` (``pip install lauren-guards[http]``).

Production rule of thumb: if your tokens are JWTs, use
:func:`jwt_bearer` (no network round-trip per request). Use this
guard when you have **opaque tokens** that need server-side
validation, or when revocation latency matters more than per-request
cost.
"""

from __future__ import annotations

import copy
import time
from collections.abc import Iterable
from hashlib import sha256
from typing import Any

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ServiceUnavailableError, UnauthorizedError

from ._common import (
    AuthUser,
    _as_strings,
    _bearer_challenge,
    _is_public,
    _set_user,
    logger,
)

# token digest -> (monotonic expiry, introspection response)
_Cache = dict[str, tuple[float, dict[str, Any]]]
_CACHE_LIMIT = 2048


def _remember(cache: _Cache, digest: str, entry: tuple[float, dict[str, Any]]) -> None:
    """Store ``entry``, dropping the oldest insertion once the cache is full."""
    cache.pop(digest, None)
    while len(cache) >= _CACHE_LIMIT:
        del cache[next(iter(cache))]
    cache[digest] = entry


def oauth2_introspection(
    *,
    introspection_url: str,
    client_id: str,
    client_secret: str,
    sub_claim: str = "sub",
    role_claim: str | None = None,
    scope_claim: str = "scope",
    cache_seconds: int = 60,
    issuer: str | None = None,
    audience: str | Iterable[str] | None = None,
    realm: str = "lauren",
    timeout_seconds: float = 5.0,
) -> type:
    """Build a configured RFC 7662 introspection guard class.

    Parameters
    ----------
    introspection_url:
        Full URL of the auth server's introspection endpoint
        (e.g. ``https://auth.example.com/oauth2/introspect``).
    client_id, client_secret:
        Resource server credentials. The guard sends these as Basic
        auth on the introspection call (the auth server uses them to
        verify the resource server is allowed to introspect tokens).
    sub_claim:
        Claim name to use as the user's id. Default ``"sub"``.
    role_claim:
        Claim name for roles. Many providers don't include roles in
        introspection responses; if so, set this and use a JWT
        instead.
    scope_claim:
        Claim name for scopes. Default ``"scope"`` (RFC 7662 standard,
        space-separated).
    cache_seconds:
        Cache TTL per (token-hash → response) pair, cut short by the
        response's ``exp``. Default 60: a revoked token keeps working for
        up to this long.
        Setting to 0 disables caching — recommended only when
        revocation latency must be near-zero.
    issuer:
        If non-``None``, the response's ``iss`` field must match.
    audience:
        If non-``None``, the response's ``aud`` field must include
        every audience in this iterable. Pass a string for a single
        required audience.
    realm:
        Surfaced in error responses.
    timeout_seconds:
        Timeout on the introspection HTTP call. Default 5s.
    """
    try:
        import httpx  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "oauth2_introspection requires the 'httpx' package. "
            "Install with: pip install lauren-guards[http]"
        ) from exc

    if not client_id or not client_secret:
        raise ValueError("oauth2_introspection requires client_id and client_secret")
    cfg_url = introspection_url
    cfg_client_id = client_id
    cfg_client_secret = client_secret
    cfg_sub_claim = sub_claim
    cfg_role_claim = role_claim
    cfg_scope_claim = scope_claim
    cfg_cache_seconds = max(0, int(cache_seconds))
    cfg_issuer = issuer
    cfg_audience: tuple[str, ...] | None = (
        (audience,)
        if isinstance(audience, str)
        else tuple(audience)
        if audience is not None
        else None
    )
    cfg_realm = realm
    cfg_timeout = float(timeout_seconds)
    if cfg_audience is not None and not cfg_audience:
        raise ValueError("oauth2_introspection audience= must not be empty")
    _bearer_challenge(cfg_realm)  # reject an unusable realm at startup

    # Per-process caches keyed by token digest, so a memory dump does not hand
    # out live tokens. Rejected tokens live in their own cache: an attacker
    # sending random tokens can then only evict other rejected tokens.
    active_cache: _Cache = {}
    rejected_cache: _Cache = {}

    def _401(
        message: str, *, challenge_error: str | None = "invalid_token", **detail: Any
    ) -> UnauthorizedError:
        return UnauthorizedError(
            message,
            detail={"realm": cfg_realm, **detail},
            challenge=_bearer_challenge(cfg_realm, challenge_error),
        )

    def _unavailable(exc: Exception) -> ServiceUnavailableError:
        """The token was not judged, so telling the client it is bad would be wrong."""
        logger.warning("token introspection failed; answering 503: %r", exc)
        return ServiceUnavailableError("token introspection is unavailable")

    async def _introspect(token: str) -> dict[str, Any]:
        digest = sha256(token.encode("utf-8", "surrogatepass")).hexdigest()
        if cfg_cache_seconds > 0:
            now = time.monotonic()
            for cache in (active_cache, rejected_cache):
                hit = cache.get(digest)
                if hit is not None and now < hit[0]:
                    return hit[1]

        # Network call.
        import httpx

        try:
            async with httpx.AsyncClient(timeout=cfg_timeout) as client:
                resp = await client.post(
                    cfg_url,
                    data={"token": token},
                    auth=(cfg_client_id, cfg_client_secret),
                )
            resp.raise_for_status()
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise _unavailable(exc) from exc
        try:
            payload = resp.json()
        except ValueError as exc:
            raise _unavailable(exc) from exc
        if not isinstance(payload, dict):
            raise _unavailable(TypeError("response is not a JSON object"))

        if cfg_cache_seconds > 0:
            active = payload.get("active") is True
            ttl = float(cfg_cache_seconds)
            exp = payload.get("exp")
            if active and isinstance(exp, (int, float)):
                # Never keep honouring a token past its own expiry.
                ttl = min(ttl, exp - time.time())
            if ttl > 0:
                _remember(
                    active_cache if active else rejected_cache,
                    digest,
                    (time.monotonic() + ttl, payload),
                )
        return payload

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        request = ctx.request
        header = request.headers.get("authorization", "")
        if not header:
            raise _401("missing token", challenge_error=None)
        scheme, _, token = header.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            raise _401("malformed Authorization header", challenge_error=None)

        try:
            payload = await _introspect(token)
        except ServiceUnavailableError:
            raise
        except Exception as exc:
            # For example a token that cannot be encoded: the client's fault.
            logger.warning("token introspection failed; answering 401", exc_info=exc)
            raise _401("introspection failed", error=type(exc).__name__) from exc

        # ``is True``: a sloppy server answering ``"active": "false"`` must not
        # authenticate anyone.
        if payload.get("active") is not True:
            raise _401("token is not active")

        if cfg_issuer is not None and payload.get("iss") != cfg_issuer:
            raise _401("invalid issuer", expected=cfg_issuer)

        if cfg_audience is not None:
            granted = _as_strings(payload.get("aud"))
            if not set(cfg_audience) <= set(granted):
                raise _401("invalid audience", required=list(cfg_audience))

        sub = payload.get(cfg_sub_claim)
        if sub is None or sub == "":
            raise _401(f"introspection response missing '{cfg_sub_claim}'")

        scopes = _as_strings(payload.get(cfg_scope_claim), split=True)
        roles = _as_strings(payload.get(cfg_role_claim)) if cfg_role_claim else ()

        user = AuthUser(
            id=str(sub),
            roles=roles,
            scopes=scopes,
            claims=copy.deepcopy(payload),
            credential_type="oauth2",
        )
        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredOauth2IntrospectionGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "OAuth 2.0 introspection guard configured by "
            "lauren_guards.oauth2_introspection().",
            "_oauth2_introspection_config": {
                "introspection_url": cfg_url,
                "issuer": cfg_issuer,
                "audience": cfg_audience,
                "cache_seconds": cfg_cache_seconds,
                "realm": cfg_realm,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["oauth2_introspection"]
