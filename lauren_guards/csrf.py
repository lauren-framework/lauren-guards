"""CSRF protection guard (double-submit-cookie pattern).

Cookie-authenticated endpoints are vulnerable to **cross-site request
forgery**: a malicious site can cause the user's browser to send a
state-changing request with their auth cookie attached. The standard
defence is the **double-submit-cookie** pattern:

1. The server sets a CSRF cookie containing a high-entropy value when
   the user logs in (or on first visit).
2. JavaScript on the user's pages reads the cookie and copies its
   value into a header (``X-CSRF-Token``) on every state-changing
   request.
3. The server compares the cookie and header values. If they match,
   the request is genuine — a third-party site couldn't have read the
   cookie (Same-Origin Policy) so couldn't have known the value to
   copy into the header.

This guard implements step 3. Step 1 lives in your login flow; step 2
is the JavaScript on your pages. The guard uses
:func:`hmac.compare_digest` for the comparison so the check is
constant-time.

The guard is **method-aware** by default: ``GET``, ``HEAD``,
``OPTIONS``, ``TRACE`` are exempt because they're meant to be safe
(no state changes). State-changing methods (``POST``, ``PUT``,
``PATCH``, ``DELETE``) are checked.

Limits worth knowing:

* A sibling subdomain can *write* cookies for the parent domain, and with
  them a matching cookie/header pair. Name the cookie with the ``__Host-``
  prefix (``cookie_name="__Host-csrf"``, ``Secure``, ``Path=/``, no
  ``Domain``) so browsers refuse such cookies.
* A WebSocket upgrade is a ``GET`` and browsers cannot add headers to it, so
  this guard does not protect gateways. Use
  :func:`~lauren_guards.origin_allowlist` there.
* ``@public`` does not lift this guard: a public route can still change state.

Use this as a controller-level guard on any endpoint that authenticates
via cookies and accepts user-driven state changes::

    @use_guards(session_cookie(...), csrf())
    @controller("/dashboard")
    class DashboardController:
        @post("/preferences")
        async def save(self, body: Json[Prefs]) -> dict: ...
"""

from __future__ import annotations

import hmac
from collections.abc import Iterable

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ForbiddenError

from ._common import _cookies


def csrf(
    *,
    cookie_name: str = "lauren_csrf",
    header_name: str = "x-csrf-token",
    safe_methods: Iterable[str] = ("GET", "HEAD", "OPTIONS", "TRACE"),
) -> type:
    """Build a configured CSRF guard class.

    Parameters
    ----------
    cookie_name:
        Cookie that holds the CSRF token. Default ``"lauren_csrf"``.
        Your login flow (or a small middleware) sets this cookie.
    header_name:
        Header the client must include with the same value on
        state-changing requests. Default ``"x-csrf-token"``.
    safe_methods:
        HTTP methods that are exempt from the check. The default
        covers RFC 7231's safe methods.
    """
    cfg_cookie = cookie_name
    cfg_header = header_name.lower()
    cfg_safe = frozenset(m.upper() for m in safe_methods)

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        request = ctx.request
        if request.method.upper() in cfg_safe:
            return True

        cookie_value = _cookies(request).get(cfg_cookie)
        header_value = request.headers.get(cfg_header)
        if not cookie_value or not header_value:
            raise ForbiddenError(
                "CSRF token missing",
                detail={
                    "cookie": cfg_cookie,
                    "header": cfg_header,
                    "had_cookie": bool(cookie_value),
                    "had_header": bool(header_value),
                },
            )
        if not hmac.compare_digest(
            cookie_value.encode("utf-8", "surrogatepass"),
            header_value.encode("utf-8", "surrogatepass"),
        ):
            raise ForbiddenError(
                "CSRF token mismatch",
                detail={"cookie": cfg_cookie, "header": cfg_header},
            )
        return True

    cls = type(
        "ConfiguredCsrfGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "CSRF guard configured by lauren_guards.csrf().",
            "_csrf_config": {
                "cookie_name": cfg_cookie,
                "header_name": cfg_header,
                "safe_methods": tuple(sorted(cfg_safe)),
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["csrf"]
