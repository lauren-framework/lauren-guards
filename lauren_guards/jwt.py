"""JWT bearer-token guard.

Reads a JWT from ``Authorization: Bearer <jwt>``, validates its
signature and standard claims (``exp``, ``nbf``, ``iat``, ``iss``,
``aud``), and writes an :class:`AuthUser` to ``request.state.user``.
The full decoded payload is preserved in ``user.claims``; ``user.id``
is taken from the configured subject claim (``sub`` by default).

The guard supports three signing-key sources:

* **`secret=...`** — symmetric HMAC keys (HS256, HS384, HS512). A
  shared string between the issuer and the API.
* **`public_key=...`** — asymmetric public key as a string (PEM) or
  bytes for RS/ES algorithms. The auth server signs, you verify with
  the public half.
* **`jwks_url=...`** — fetch the issuer's published JWKS document and
  pick the key matching the JWT's ``kid``. Caches the document for a
  configurable TTL so the lookup is fast on the hot path.

Optional dependencies:

* ``pyjwt`` — required (``pip install lauren-guards[jwt]``).
* ``cryptography`` — required for RS/ES algorithms.
* ``httpx`` — required for the JWKS-URL mode (``pip install
  lauren-guards[http]``).

Roles and scopes are extracted via configurable claim names so the
guard works with any issuer:

* ``role_claim`` — name of a claim whose value is a string or list
  of strings. Auth0 uses ``"https://auth.example.com/roles"``,
  Keycloak nests them under ``realm_access.roles`` (use a callable
  for nested paths). Default ``None`` (no role extraction).
* ``scope_claim`` — name of a claim whose value is a space-separated
  string (the OAuth 2.0 standard) or a list. Default ``"scope"``.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Iterable

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import UnauthorizedError

from ._common import AuthUser, _set_user


# All HMAC algorithms work without ``cryptography``; the rest need it.
_HMAC_ALGS = frozenset({"HS256", "HS384", "HS512"})


def jwt_bearer(
    *,
    secret: str | bytes | None = None,
    public_key: str | bytes | None = None,
    jwks_url: str | None = None,
    algorithms: Iterable[str] = ("HS256",),
    issuer: str | None = None,
    audience: str | Iterable[str] | None = None,
    leeway: int = 0,
    sub_claim: str = "sub",
    role_claim: str | Callable[[dict], Iterable[str]] | None = None,
    scope_claim: str | Callable[[dict], Iterable[str]] | None = "scope",
    jwks_cache_seconds: int = 300,
    realm: str = "lauren",
) -> type:
    """Build a configured JWT bearer-token guard class.

    Exactly **one** of ``secret`` / ``public_key`` / ``jwks_url`` must
    be provided. Specify ``algorithms`` to limit which signing
    algorithms the guard accepts — the default of ``("HS256",)`` is
    safe but assumes a symmetric secret. For RS/ES, supply
    ``algorithms=("RS256",)`` (etc.).

    Parameters
    ----------
    secret:
        Symmetric key for HMAC algorithms.
    public_key:
        Public key (PEM string or bytes) for RS/ES algorithms.
    jwks_url:
        URL of a JWKS document; the guard fetches it on first use,
        picks the key matching the JWT's ``kid`` header, and caches
        the document for ``jwks_cache_seconds``.
    algorithms:
        Iterable of allowed algorithm names (``"HS256"``, ``"RS256"``,
        ``"ES384"``, …). The JWT's own ``alg`` header is **not**
        trusted to pick the algorithm — the guard rejects any token
        whose ``alg`` isn't in this list.
    issuer:
        Required ``iss`` claim value, if non-``None``.
    audience:
        Required ``aud`` claim value(s). Pass a string for a single
        audience or an iterable for multiple. The token must list
        ALL audiences in this iterable (i.e. its ``aud`` claim must
        be a superset).
    leeway:
        Seconds of slack for the ``exp`` / ``nbf`` / ``iat`` checks
        (PyJWT ``leeway`` parameter). Useful for clock skew between
        issuer and verifier.
    sub_claim:
        Name of the claim used to populate ``AuthUser.id``. Default
        ``"sub"`` per RFC 7519. Some providers use ``"uid"`` or
        ``"oid"`` instead.
    role_claim:
        Where to read roles. ``None`` (default) skips role
        extraction. Pass a string for a top-level claim name, or a
        callable ``claims -> Iterable[str]`` for nested or computed
        roles.
    scope_claim:
        Where to read scopes. Default ``"scope"`` (the OAuth 2.0
        standard, space-separated string). Pass a callable for
        non-standard layouts.
    jwks_cache_seconds:
        How long to cache the JWKS document. Default 300 (5 minutes).
    realm:
        Realm string surfaced in error responses.
    """
    try:
        import jwt as _pyjwt  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "jwt_bearer requires the 'pyjwt' package. "
            "Install with: pip install lauren-guards[jwt]"
        ) from exc

    sources = sum(1 for x in (secret, public_key, jwks_url) if x is not None)
    if sources == 0:
        raise ValueError(
            "jwt_bearer requires exactly one of secret / public_key / jwks_url"
        )
    if sources > 1:
        raise ValueError(
            "jwt_bearer accepts only one of secret / public_key / jwks_url"
        )

    cfg_secret = secret
    cfg_public_key = public_key
    cfg_jwks_url = jwks_url
    cfg_algorithms = tuple(algorithms)
    cfg_issuer = issuer
    cfg_audience: tuple[str, ...] | None = (
        (audience,)
        if isinstance(audience, str)
        else tuple(audience)
        if audience is not None
        else None
    )
    cfg_leeway = int(leeway)
    cfg_sub_claim = sub_claim
    cfg_role_claim = role_claim
    cfg_scope_claim = scope_claim
    cfg_jwks_ttl = max(1, int(jwks_cache_seconds))
    cfg_realm = realm

    # Validate algorithm vs key source — catches the silently-wrong combo.
    if cfg_secret is not None and not all(a in _HMAC_ALGS for a in cfg_algorithms):
        raise ValueError(
            f"jwt_bearer with secret= only supports HMAC algorithms (HS256/HS384/HS512); "
            f"got {cfg_algorithms!r}"
        )

    # JWKS cache state — closed-over by the can_activate function.
    jwks_state: dict[str, Any] = {
        "doc": None,
        "fetched_at": 0.0,
        "lock": asyncio.Lock(),
    }

    async def _load_jwks_keys() -> dict[str, Any]:
        """Fetch / cache the JWKS document. Returns dict[kid -> key]."""
        now = time.monotonic()
        if (
            jwks_state["doc"] is not None
            and (now - jwks_state["fetched_at"]) < cfg_jwks_ttl
        ):
            return jwks_state["doc"]
        async with jwks_state["lock"]:
            # Double-check after acquiring the lock.
            now = time.monotonic()
            if (
                jwks_state["doc"] is not None
                and (now - jwks_state["fetched_at"]) < cfg_jwks_ttl
            ):
                return jwks_state["doc"]
            try:
                import httpx  # noqa: F401
            except ImportError as exc:
                raise ImportError(
                    "jwt_bearer with jwks_url= requires the 'httpx' package. "
                    "Install with: pip install lauren-guards[http]"
                ) from exc
            assert cfg_jwks_url is not None  # JWKS path only
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(cfg_jwks_url)
                resp.raise_for_status()
                doc = resp.json()
            from jwt import PyJWK

            keys = {}
            for entry in doc.get("keys", []):
                kid = entry.get("kid")
                if kid:
                    keys[kid] = PyJWK(entry).key
            jwks_state["doc"] = keys
            jwks_state["fetched_at"] = now
            return keys

    async def _resolve_key(token_header: dict[str, Any]) -> Any:
        """Pick the verification key for the given JWT header."""
        if cfg_secret is not None:
            return cfg_secret
        if cfg_public_key is not None:
            return cfg_public_key
        # JWKS path.
        kid = token_header.get("kid")
        if kid is None:
            raise UnauthorizedError(
                "JWT header missing 'kid'; required for JWKS verification",
                detail={"realm": cfg_realm},
            )
        keys = await _load_jwks_keys()
        if kid not in keys:
            # Force a single refresh in case of recent rotation.
            jwks_state["doc"] = None
            keys = await _load_jwks_keys()
        if kid not in keys:
            raise UnauthorizedError(
                "no signing key matches the token's kid",
                detail={"realm": cfg_realm, "kid": kid},
            )
        return keys[kid]

    def _extract(claims: dict, source: Any) -> tuple[str, ...]:
        """Pull a tuple of strings from claims using a string key OR callable."""
        if source is None:
            return ()
        try:
            value = source(claims) if callable(source) else claims.get(source)
        except Exception:
            return ()
        if value is None:
            return ()
        if isinstance(value, str):
            # OAuth 2.0 scope: space-separated.
            return tuple(s for s in value.split() if s)
        if isinstance(value, (list, tuple, set)):
            return tuple(str(s) for s in value)
        return ()

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        import jwt as _pyjwt
        from jwt.exceptions import (
            ExpiredSignatureError,
            InvalidAudienceError,
            InvalidIssuerError,
            InvalidSignatureError,
            InvalidTokenError,
        )

        request = ctx.request
        header = request.headers.get("authorization", "")
        if not header:
            raise UnauthorizedError("missing JWT", detail={"realm": cfg_realm})
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise UnauthorizedError(
                "malformed Authorization header",
                detail={"realm": cfg_realm},
            )
        token = token.strip()

        # Get the unverified header so we can pick the key.
        try:
            jwt_header = _pyjwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise UnauthorizedError(
                "malformed JWT",
                detail={"realm": cfg_realm, "error": str(exc)},
            ) from exc

        try:
            key = await _resolve_key(jwt_header)
        except UnauthorizedError:
            raise

        # Verify.
        decode_kwargs: dict[str, Any] = {
            "algorithms": list(cfg_algorithms),
            "leeway": cfg_leeway,
        }
        if cfg_issuer is not None:
            decode_kwargs["issuer"] = cfg_issuer
        if cfg_audience is not None:
            # PyJWT supports either str or list[str] here.
            decode_kwargs["audience"] = (
                cfg_audience[0] if len(cfg_audience) == 1 else list(cfg_audience)
            )

        try:
            claims = _pyjwt.decode(token, key, **decode_kwargs)
        except ExpiredSignatureError as exc:
            raise UnauthorizedError(
                "token expired",
                detail={"realm": cfg_realm, "error": "expired"},
            ) from exc
        except InvalidSignatureError as exc:
            raise UnauthorizedError(
                "invalid token signature",
                detail={"realm": cfg_realm, "error": "invalid_signature"},
            ) from exc
        except InvalidIssuerError as exc:
            raise UnauthorizedError(
                "invalid issuer",
                detail={"realm": cfg_realm, "error": "invalid_issuer"},
            ) from exc
        except InvalidAudienceError as exc:
            raise UnauthorizedError(
                "invalid audience",
                detail={"realm": cfg_realm, "error": "invalid_audience"},
            ) from exc
        except InvalidTokenError as exc:
            raise UnauthorizedError(
                "invalid token",
                detail={"realm": cfg_realm, "error": str(exc)},
            ) from exc

        sub = claims.get(cfg_sub_claim)
        if sub is None:
            raise UnauthorizedError(
                f"token missing required '{cfg_sub_claim}' claim",
                detail={"realm": cfg_realm},
            )

        roles = _extract(claims, cfg_role_claim)
        scopes = _extract(claims, cfg_scope_claim)

        user = AuthUser(
            id=str(sub),
            roles=roles,
            scopes=scopes,
            claims=dict(claims),
            credential_type="jwt",
        )
        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredJwtBearerGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "JWT-bearer guard configured by lauren_guards.jwt_bearer().",
            "_jwt_bearer_config": {
                "algorithms": cfg_algorithms,
                "issuer": cfg_issuer,
                "audience": cfg_audience,
                "realm": cfg_realm,
                "uses_jwks": cfg_jwks_url is not None,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["jwt_bearer"]
