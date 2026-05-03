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

The guard requires ``httpx`` (``pip install lauren-guards[http]``).

Production rule of thumb: if your tokens are JWTs, use
:func:`jwt_bearer` (no network round-trip per request). Use this
guard when you have **opaque tokens** that need server-side
validation, or when revocation latency matters more than per-request
cost.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Iterable

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import UnauthorizedError

from ._common import AuthUser, _set_user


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
        Cache TTL per (token-hash → response) pair. Default 60.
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

    cfg_url = introspection_url
    cfg_client_id = client_id
    cfg_client_secret = client_secret
    cfg_sub_claim = sub_claim
    cfg_role_claim = role_claim
    cfg_scope_claim = scope_claim
    cfg_cache_seconds = max(0, int(cache_seconds))
    cfg_issuer = issuer
    cfg_audience: tuple[str, ...] | None = (
        (audience,) if isinstance(audience, str)
        else tuple(audience) if audience is not None
        else None
    )
    cfg_realm = realm
    cfg_timeout = float(timeout_seconds)

    # Per-process LRU-ish cache. Keyed by token to avoid hashing the
    # raw token in our memory store. Bounded to 2048 entries; that's
    # plenty for typical workloads and bounds memory under attack.
    cache: dict[str, tuple[float, dict[str, Any]]] = {}
    cache_lock = asyncio.Lock()
    CACHE_LIMIT = 2048

    async def _introspect(token: str) -> dict[str, Any]:
        # Cache lookup first.
        if cfg_cache_seconds > 0:
            now = time.monotonic()
            async with cache_lock:
                hit = cache.get(token)
                if hit is not None:
                    expires_at, payload = hit
                    if now < expires_at:
                        return payload

        # Network call.
        import httpx
        async with httpx.AsyncClient(timeout=cfg_timeout) as client:
            resp = await client.post(
                cfg_url,
                data={"token": token},
                auth=(cfg_client_id, cfg_client_secret),
            )
        resp.raise_for_status()
        payload = resp.json()
        if not isinstance(payload, dict):
            raise UnauthorizedError(
                "introspection response is not an object",
                detail={"realm": cfg_realm},
            )

        # Cache + bound size.
        if cfg_cache_seconds > 0:
            async with cache_lock:
                if len(cache) >= CACHE_LIMIT:
                    # Drop the oldest entry. Cheap-and-correct even if
                    # not perfect LRU; this is a safety valve, not a
                    # primary optimisation.
                    oldest = min(cache.keys(), key=lambda k: cache[k][0])
                    del cache[oldest]
                cache[token] = (time.monotonic() + cfg_cache_seconds, payload)
        return payload

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        request = ctx.request
        header = request.headers.get("authorization", "")
        if not header:
            raise UnauthorizedError(
                "missing token", detail={"realm": cfg_realm}
            )
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise UnauthorizedError(
                "malformed Authorization header",
                detail={"realm": cfg_realm},
            )
        token = token.strip()

        try:
            payload = await _introspect(token)
        except UnauthorizedError:
            raise
        except Exception as exc:
            raise UnauthorizedError(
                "introspection failed",
                detail={"realm": cfg_realm, "error": type(exc).__name__},
            ) from exc

        if not payload.get("active", False):
            raise UnauthorizedError(
                "token is not active",
                detail={"realm": cfg_realm},
            )

        if cfg_issuer is not None and payload.get("iss") != cfg_issuer:
            raise UnauthorizedError(
                "invalid issuer",
                detail={"realm": cfg_realm, "expected": cfg_issuer},
            )

        if cfg_audience is not None:
            aud = payload.get("aud")
            aud_list: tuple[str, ...]
            if isinstance(aud, str):
                aud_list = (aud,)
            elif isinstance(aud, (list, tuple)):
                aud_list = tuple(str(a) for a in aud)
            else:
                aud_list = ()
            for required in cfg_audience:
                if required not in aud_list:
                    raise UnauthorizedError(
                        "invalid audience",
                        detail={
                            "realm": cfg_realm,
                            "required": list(cfg_audience),
                        },
                    )

        sub = payload.get(cfg_sub_claim)
        if sub is None:
            raise UnauthorizedError(
                f"introspection response missing '{cfg_sub_claim}'",
                detail={"realm": cfg_realm},
            )

        scope_value = payload.get(cfg_scope_claim, "")
        if isinstance(scope_value, str):
            scopes = tuple(s for s in scope_value.split() if s)
        elif isinstance(scope_value, (list, tuple)):
            scopes = tuple(str(s) for s in scope_value)
        else:
            scopes = ()

        roles: tuple[str, ...] = ()
        if cfg_role_claim is not None:
            role_value = payload.get(cfg_role_claim)
            if isinstance(role_value, (list, tuple)):
                roles = tuple(str(r) for r in role_value)
            elif isinstance(role_value, str):
                roles = (role_value,)

        user = AuthUser(
            id=str(sub),
            roles=roles,
            scopes=scopes,
            claims=dict(payload),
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
