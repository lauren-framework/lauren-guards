"""Generic ``Authorization: Bearer <token>`` guard.

This guard handles the **transport-level** Bearer token contract from
[RFC 6750]: parse the ``Authorization`` header, extract the token,
hand it to a user-supplied verifier, and write the resulting
:class:`AuthUser` to ``request.state.user``.

[RFC 6750]: https://datatracker.ietf.org/doc/html/rfc6750

The verifier owns the actual token validation — looking up an opaque
session, decrypting a paseto, calling an introspection endpoint,
checking against a denylist — whatever your scheme requires. Use this
when you have a custom token format. If you have JWTs, reach for
:func:`jwt_bearer` instead (it handles the standard claims for you);
if you have OAuth 2.0 access tokens, reach for
:func:`oauth2_introspection`.

Failures emit ``UnauthorizedError`` (401) carrying a
``WWW-Authenticate: Bearer realm="…"`` challenge.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import UnauthorizedError

from ._common import (
    AuthUser,
    _bearer_challenge,
    _is_public,
    _resolve_verifier,
    _set_user,
    logger,
)

BearerVerifier = Callable[[str], Awaitable[AuthUser | None] | AuthUser | None]


def bearer_token(
    *,
    verify: BearerVerifier,
    realm: str = "lauren",
    error_description: bool = False,
) -> type:
    """Build a configured Bearer-token authentication guard class.

    Parameters
    ----------
    verify:
        Callable ``(token) -> AuthUser | None``. Return an
        :class:`AuthUser` on a valid token, ``None`` otherwise. May be
        sync or async.
    realm:
        Realm advertised in the ``WWW-Authenticate: Bearer`` challenge.
    error_description:
        When ``True``, include a short reason string in the
        ``UnauthorizedError`` detail dict (``"missing_token"``,
        ``"malformed_header"``, ``"invalid_token"``,
        ``"verifier_error"``). Useful for debugging; off by default
        because production APIs typically don't want to leak the
        difference between "wrong token" and "no token at all".

    """
    cfg_verify = _resolve_verifier(verify)
    cfg_realm = realm
    cfg_describe = bool(error_description)
    _bearer_challenge(cfg_realm)  # reject an unusable realm at startup

    def _401(reason: str, **extra: Any) -> UnauthorizedError:
        detail: dict[str, Any] = {"realm": cfg_realm}
        if cfg_describe:
            detail["error"] = reason
            detail.update(extra)
        error = "invalid_token" if cfg_describe and reason != "missing_token" else None
        return UnauthorizedError(
            "authentication required",
            detail=detail,
            challenge=_bearer_challenge(cfg_realm, error),
        )

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        request = ctx.request

        header = request.headers.get("authorization", "")
        if not header:
            raise _401("missing_token")

        # Header must be ``Bearer <token>`` — case-insensitive scheme,
        # exactly one space, non-empty token.
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise _401("malformed_header")
        token = token.strip()

        try:
            user = await cfg_verify(token)
        except UnauthorizedError:
            raise
        except Exception as exc:
            logger.warning("bearer_token verifier raised; answering 401", exc_info=exc)
            raise _401("verifier_error", verifier_error=type(exc).__name__) from exc

        if user is None:
            raise _401("invalid_token")
        if not isinstance(user, AuthUser):
            raise _401(
                "verifier_error",
                verifier_error=f"expected AuthUser, got {type(user).__name__}",
            )

        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredBearerTokenGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Bearer-token guard configured by lauren_guards.bearer_token().",
            "_bearer_token_config": {
                "realm": cfg_realm,
                "error_description": cfg_describe,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["bearer_token", "BearerVerifier"]
