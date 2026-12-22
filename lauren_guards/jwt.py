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

import warnings
from collections.abc import Callable, Iterable
from typing import Any

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import UnauthorizedError

from ._common import (
    AuthUser,
    _as_strings,
    _bearer_challenge,
    _is_public,
    _set_user,
    logger,
)
from ._jwks import JwksCache

# All HMAC algorithms work without ``cryptography``; the rest need it.
_HMAC_ALGS = frozenset({"HS256", "HS384", "HS512"})


def _check_public_key(key: str | bytes, algorithms: tuple[str, ...]) -> None:
    """Fail at startup when ``key`` cannot verify any of ``algorithms``."""
    import jwt as _pyjwt

    if any(a in _HMAC_ALGS for a in algorithms):
        # The classic algorithm-confusion setup: a public value as HMAC secret.
        raise ValueError(
            "jwt_bearer with public_key= does not support HMAC algorithms; pass "
            f'e.g. algorithms=("RS256",). Got {algorithms!r}'
        )
    failure: Exception | None = None
    for name in algorithms:
        try:
            _pyjwt.get_algorithm_by_name(name).prepare_key(key)
            return
        except Exception as exc:  # PyJWT and cryptography share no base class
            failure = exc
    raise ValueError(
        f"jwt_bearer public_key= is not usable with {algorithms!r}: {failure}"
    ) from failure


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
    required_claims: Iterable[str] = (),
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
        the document for ``jwks_cache_seconds``. While the issuer is
        unreachable the last document stays in use for up to an hour past
        its TTL; with no document the guard answers 503. Use ``https``:
        whoever controls this response controls who can log in.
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
        Realm string surfaced in error responses and in the
        ``WWW-Authenticate: Bearer`` challenge.
    required_claims:
        Claim names a token must carry, on top of the ones implied by
        ``issuer`` / ``audience``. ``exp`` is only *checked when present*;
        pass ``("exp",)`` to refuse tokens that never expire.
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
    cfg_algorithms = (algorithms,) if isinstance(algorithms, str) else tuple(algorithms)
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
    cfg_required = (
        (required_claims,)
        if isinstance(required_claims, str)
        else tuple(required_claims)
    )

    # Validate algorithm vs key source — catches the silently-wrong combo.
    if not cfg_algorithms:
        raise ValueError("jwt_bearer requires at least one algorithm")
    if any(a.lower() == "none" for a in cfg_algorithms):
        raise ValueError("jwt_bearer does not accept unsigned tokens (alg 'none')")
    if cfg_audience is not None and not cfg_audience:
        raise ValueError("jwt_bearer audience= must not be empty")
    _bearer_challenge(cfg_realm)  # reject an unusable realm at startup
    if cfg_secret is not None and not cfg_secret:
        # Anyone can sign with an empty key; usually an unset environment variable.
        raise ValueError("jwt_bearer secret= must not be empty")
    if cfg_secret is not None and not all(a in _HMAC_ALGS for a in cfg_algorithms):
        raise ValueError(
            f"jwt_bearer with secret= only supports HMAC algorithms (HS256/HS384/HS512); "
            f"got {cfg_algorithms!r}"
        )

    if cfg_jwks_url is not None:
        try:
            import httpx  # noqa: F401
        except ImportError as exc:
            raise ImportError(
                "jwt_bearer with jwks_url= requires the 'httpx' package. "
                "Install with: pip install lauren-guards[http]"
            ) from exc
    if cfg_public_key is not None:
        _check_public_key(cfg_public_key, cfg_algorithms)
    if cfg_jwks_url is not None and all(a in _HMAC_ALGS for a in cfg_algorithms):
        warnings.warn(
            "jwt_bearer(jwks_url=...) with only HMAC algorithms rejects every RSA/EC "
            'token; pass e.g. algorithms=("RS256",)',
            stacklevel=2,
        )

    jwks = JwksCache(cfg_jwks_url, cfg_jwks_ttl) if cfg_jwks_url is not None else None

    async def _resolve_key(token_header: dict[str, Any]) -> tuple[Any, list[str]]:
        """The verification key and the algorithms it may be used with."""
        if jwks is None:
            key = cfg_secret if cfg_secret is not None else cfg_public_key
            return key, list(cfg_algorithms)
        kid = token_header.get("kid")
        if not isinstance(kid, str):
            raise _401("JWT header missing 'kid'; required for JWKS verification")
        signing_key = await jwks.get(kid)
        if signing_key is None:
            raise _401("no signing key matches the token's kid", kid=kid)
        usable = [a for a in cfg_algorithms if signing_key.allows(a)]
        if not usable:
            raise _401("signing key does not support an accepted algorithm", kid=kid)
        return signing_key.key, usable

    def _401(
        message: str, *, challenge_error: str | None = "invalid_token", **detail: Any
    ) -> UnauthorizedError:
        return UnauthorizedError(
            message,
            detail={"realm": cfg_realm, **detail},
            challenge=_bearer_challenge(cfg_realm, challenge_error),
        )

    def _extract(claims: dict, source: Any, *, split: bool = False) -> tuple[str, ...]:
        """Pull a tuple of strings from claims using a string key OR callable."""
        if source is None:
            return ()
        try:
            value = source(claims) if callable(source) else claims.get(source)
            return _as_strings(value, split=split)
        except Exception as exc:
            # Grants nothing, so the authorization guards still deny.
            logger.warning("jwt_bearer claim extractor raised", exc_info=exc)
            return ()

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        import jwt as _pyjwt
        from jwt.exceptions import (
            ExpiredSignatureError,
            InvalidAudienceError,
            InvalidIssuerError,
            InvalidSignatureError,
            PyJWTError,
        )

        request = ctx.request
        header = request.headers.get("authorization", "")
        if not header:
            raise _401("missing JWT", challenge_error=None)
        scheme, _, token = header.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            raise _401("malformed Authorization header", challenge_error=None)

        # Get the unverified header so we can pick the key.
        try:
            jwt_header = _pyjwt.get_unverified_header(token)
        except (PyJWTError, ValueError) as exc:
            raise _401("malformed JWT", error=str(exc)) from exc
        # RFC 7515 section 4.1.11: a critical extension that is not understood
        # makes the token invalid, and this guard understands none.
        if "crit" in jwt_header:
            raise _401("invalid token", error="unsupported critical header")

        key, algorithms = await _resolve_key(jwt_header)

        try:
            claims = _pyjwt.decode(
                token,
                key,
                algorithms=algorithms,
                leeway=cfg_leeway,
                issuer=cfg_issuer,
                audience=list(cfg_audience) if cfg_audience is not None else None,
                options={"require": list(cfg_required)},
            )
        except ExpiredSignatureError as exc:
            raise _401("token expired", error="expired") from exc
        except InvalidSignatureError as exc:
            raise _401("invalid token signature", error="invalid_signature") from exc
        except InvalidIssuerError as exc:
            raise _401("invalid issuer", error="invalid_issuer") from exc
        except InvalidAudienceError as exc:
            raise _401("invalid audience", error="invalid_audience") from exc
        except (PyJWTError, TypeError, ValueError) as exc:
            # PyJWTError covers key/algorithm mismatches, which PyJWT does not
            # class as InvalidTokenError; they must deny, not answer 500.
            raise _401("invalid token", error=str(exc)) from exc

        # PyJWT accepts *any* of the audiences; this guard documents *all*.
        if cfg_audience is not None:
            granted = claims.get("aud")
            granted = [granted] if isinstance(granted, str) else granted
            if not set(cfg_audience) <= set(granted or ()):
                raise _401("invalid audience", error="invalid_audience")

        sub = claims.get(cfg_sub_claim)
        if sub is None or sub == "":
            raise _401(f"token missing required '{cfg_sub_claim}' claim")

        roles = _extract(claims, cfg_role_claim)
        scopes = _extract(claims, cfg_scope_claim, split=True)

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
