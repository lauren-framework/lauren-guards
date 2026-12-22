"""API-key authentication guard.

Reads an opaque key from a configurable location (header by default)
and passes it to a user-supplied verifier. The verifier returns an
:class:`AuthUser` on a match, ``None`` otherwise.

API keys differ from bearer tokens in two practical ways:

* They are usually long-lived (no expiry built into the token format).
* Their delivery slot is convention rather than a spec — common
  choices: ``X-API-Key`` header, ``api_key=...`` query string, a
  cookie (less common, less secure).

This guard supports all three locations and can be configured to fall
through them in order (``["header", "query"]``). Storing keys in
**query strings** writes them to access logs at every hop — only
choose that location if you have explicit audit/log scrubbing.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from typing import Any, Literal

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import UnauthorizedError

from ._common import (
    AuthUser,
    _cookies,
    _is_public,
    _query_value,
    _resolve_verifier,
    _set_user,
    logger,
)

KeyVerifier = Callable[[str], Awaitable[AuthUser | None] | AuthUser | None]
KeyLocation = Literal["header", "query", "cookie"]


def api_key(
    *,
    verify: KeyVerifier,
    locations: Iterable[KeyLocation] = ("header",),
    header_name: str = "x-api-key",
    query_name: str = "api_key",
    cookie_name: str = "api_key",
) -> type:
    """Build a configured API-key authentication guard class.

    Parameters
    ----------
    verify:
        Callable ``(key) -> AuthUser | None``.
    locations:
        Iterable of where to look for the key, in order. Permitted
        values: ``"header"``, ``"query"``, ``"cookie"``. The first
        location that has a non-empty value wins; later locations are
        ignored. Default ``("header",)``.
    header_name:
        Header to read when ``"header"`` is in ``locations``. Default
        ``"x-api-key"``.
    query_name:
        Query parameter to read when ``"query"`` is in ``locations``.
        Default ``"api_key"``.
    cookie_name:
        Cookie name to read when ``"cookie"`` is in ``locations``.
        Default ``"api_key"``.

    Examples
    --------

    Header-only (the default)::

        api_key(verify=lookup)

    Header *or* query (some legacy SDKs only do query)::

        api_key(verify=lookup, locations=["header", "query"])

    Custom header name::

        api_key(verify=lookup, header_name="X-Tenant-Key")
    """
    cfg_verify = _resolve_verifier(verify)
    cfg_locations = tuple(locations)
    cfg_header = header_name.lower()
    cfg_query = query_name
    cfg_cookie = cookie_name

    if not cfg_locations:
        raise ValueError("api_key requires at least one location")
    for loc in cfg_locations:
        if loc not in ("header", "query", "cookie"):
            raise ValueError(
                f"api_key.locations entries must be 'header', 'query', or 'cookie'; "
                f"got {loc!r}"
            )

    def _read_key(request: Any) -> str | None:
        for loc in cfg_locations:
            if loc == "header":
                value = request.headers.get(cfg_header)
            elif loc == "query":
                value = _query_value(request, cfg_query)
            else:
                value = _cookies(request).get(cfg_cookie)
            if value and value.strip():
                return value.strip()
        return None

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        request = ctx.request
        key = _read_key(request)
        if not key:
            raise UnauthorizedError(
                "missing API key",
                detail={"locations": list(cfg_locations)},
            )

        try:
            user = await cfg_verify(key)
        except UnauthorizedError:
            raise
        except Exception as exc:
            logger.warning("api_key verifier raised; answering 401", exc_info=exc)
            raise UnauthorizedError(
                "API key verification failed",
                detail={"verifier_error": type(exc).__name__},
            ) from exc

        if user is None:
            raise UnauthorizedError("invalid API key")
        if not isinstance(user, AuthUser):
            raise UnauthorizedError(
                f"api_key verifier must return AuthUser or None; "
                f"got {type(user).__name__}",
            )

        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredApiKeyGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "API-key guard configured by lauren_guards.api_key().",
            "_api_key_config": {
                "locations": cfg_locations,
                "header_name": cfg_header,
                "query_name": cfg_query,
                "cookie_name": cfg_cookie,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["api_key", "KeyVerifier", "KeyLocation"]
