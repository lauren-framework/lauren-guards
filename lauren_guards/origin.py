"""Origin allowlist guard.

Browsers attach cookies to cross-site WebSocket upgrades, and a page cannot
add headers to them, so :func:`~lauren_guards.csrf` cannot help there: any
website could open a socket as the logged-in user (cross-site WebSocket
hijacking). Browsers do send an ``Origin`` header with every upgrade, and a
page cannot change it. This guard compares it with the origins you trust::

    @use_guards(
        origin_allowlist(allow=["https://app.example.com"]),
        session_cookie(...),
    )
    @ws_controller("/ws")
    class Gateway: ...

On HTTP routes it checks the methods that can change state. Browsers omit
``Origin`` on ordinary same-origin ``GET`` requests, so safe methods are exempt.

The guard protects *browser* users. Any other client can send whatever
``Origin`` it likes, so it does not replace authentication.
"""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ForbiddenError

_DEFAULT_PORTS = {"http": 80, "https": 443}
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def origin_allowlist(*, allow: Iterable[str], allow_missing: bool = False) -> type:
    """Build a configured ``Origin`` allowlist guard class.

    Parameters
    ----------
    allow:
        Trusted origins as ``scheme://host[:port]``, for example
        ``"https://app.example.com"``. They are matched exactly: list every
        subdomain you use. Wildcards, paths and ``"null"`` raise ``ValueError``.
    allow_missing:
        Accept requests without an ``Origin`` header. Browsers always send one
        with an upgrade or a state-changing request, so its absence means a
        non-browser client. Default ``False``.
    """
    if isinstance(allow, str):
        allow = (allow,)
    cfg_allow = frozenset(_configured_origin(origin) for origin in allow)
    if not cfg_allow:
        raise ValueError("origin_allowlist requires at least one origin in allow=")
    cfg_allow_missing = bool(allow_missing)

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        request = ctx.request
        # A WebSocket upgrade is a GET as well, but never a safe one. Only its
        # context carries the connection.
        is_upgrade = hasattr(ctx, "connection")
        if not is_upgrade and request.method.upper() in _SAFE_METHODS:
            return True
        # More than one Origin line is never legitimate, so it cannot match.
        origin = ",".join(request.headers.getall("origin"))
        if not origin:
            if cfg_allow_missing:
                return True
            raise ForbiddenError("Origin header missing")
        if _normalise(origin) not in cfg_allow:
            raise ForbiddenError("origin not allowed")
        return True

    cls = type(
        "ConfiguredOriginAllowlistGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Origin guard configured by lauren_guards.origin_allowlist().",
            "_origin_allowlist_config": {
                "allow": tuple(sorted(cfg_allow)),
                "allow_missing": cfg_allow_missing,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


def _normalise(origin: str) -> str | None:
    """``scheme://host[:port]`` in canonical form; ``None`` when it is not one."""
    try:
        parts = urlsplit(origin)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    # Rebuilding the input proves that nothing but an origin was given: no
    # path, query, user info, or characters that urlsplit drops silently.
    if (
        parts.scheme not in _DEFAULT_PORTS
        or not host
        or f"{parts.scheme}://{parts.netloc}".lower() != origin.lower()
        or not origin.isascii()
        or any(ch in "@*,\\" or ch.isspace() for ch in parts.netloc)
    ):
        return None
    if ":" in host:
        host = f"[{host}]"
    if port is None or port == _DEFAULT_PORTS[parts.scheme]:
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def _configured_origin(origin: str) -> str:
    normalised = _normalise(origin.removesuffix("/"))
    if normalised is None:
        raise ValueError(
            f"invalid origin {origin!r}; expected scheme://host[:port], "
            "for example 'https://app.example.com'"
        )
    return normalised


__all__ = ["origin_allowlist"]
