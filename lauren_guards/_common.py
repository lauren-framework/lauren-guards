"""Shared building blocks for every guard in this package.

Two concerns live here:

* :class:`AuthUser` — the canonical "this request is authenticated as
  someone" record. Every authentication guard in this package writes
  one of these to ``request.state.user`` so authorization guards
  downstream can read it without re-validating the credential.
* :func:`_resolve_verifier` and friends — a single, well-tested helper
  that accepts either a sync or an async callable and returns a normal
  ``async def`` wrapper. Lets every guard in this package take its
  pluggable verifier in either flavour without each one re-implementing
  the type-narrowing.

These primitives are NOT part of the public surface — they're imported
across the package but not re-exported at the top level. Users that
need to write their own guard can copy the small amount of code; we'd
rather keep the package's public API tight than commit to a
half-baked utility module.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from lauren.decorators import SET_METADATA, USE_GUARDS

logger = logging.getLogger("lauren_guards")

# Standardised metadata key set by ``@public`` and honoured by the
# authentication and authorization guards.
IS_PUBLIC_KEY: str = "lauren-guards.authentication.is_public"


# ---------------------------------------------------------------------------
# AuthUser — the principal record on ``request.state.user``
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class AuthUser:
    """The authenticated principal for one request.

    Every authentication guard in this package writes an ``AuthUser``
    to ``request.state.user``. Authorization guards
    (``require_roles``, ``require_scopes``, …) read from there. The
    contract is intentionally tiny so swapping the upstream auth
    mechanism (JWT → session, basic → bearer, …) doesn't ripple
    through the policy layer.

    Attributes
    ----------
    id:
        Stable identifier of the principal. For JWTs this is usually
        the ``sub`` claim; for basic auth, the username; for API
        keys, the key's owner. Never an email or other transient
        handle — the policy layer should be able to compare ``id``s
        across credential types.
    roles:
        Iterable of role strings. The convention is lowercase, no
        spaces (``"admin"``, ``"billing.read"``). Empty by default.
    scopes:
        Iterable of OAuth-style scope strings. Distinct from roles
        because OAuth grants are typically more granular and
        per-application.
    claims:
        Free-form mapping with the rest of the credential's payload.
        For JWTs this is the full decoded body; for basic auth, the
        result of the verifier callback. Read on a best-effort
        basis; downstream code should treat extra keys as advisory.
    credential_type:
        Where this user came from. Useful for logging and policies
        that need to differentiate (``"basic"``, ``"bearer"``,
        ``"jwt"``, ``"api_key"``, ``"session"``, ``"oauth2"``).
    """

    id: str
    roles: tuple[str, ...] = field(default_factory=tuple)
    scopes: tuple[str, ...] = field(default_factory=tuple)
    claims: dict[str, Any] = field(default_factory=dict)
    credential_type: str = "unknown"

    def __post_init__(self) -> None:
        # ``"admin" in "nonadmin"`` is a *substring* test, so a role or scope
        # attribute that is a bare string would let one role satisfy another.
        self.roles = _as_strings(self.roles)
        self.scopes = _as_strings(self.scopes, split=True)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, *roles: str) -> bool:
        return any(r in self.roles for r in roles)

    def has_all_roles(self, *roles: str) -> bool:
        return all(r in self.roles for r in roles)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def has_all_scopes(self, *scopes: str) -> bool:
        return all(s in self.scopes for s in scopes)


# ---------------------------------------------------------------------------
# Verifier resolution — accept sync or async callbacks transparently
# ---------------------------------------------------------------------------


def _resolve_verifier(
    fn: Callable[..., Any],
    *,
    offload: bool = False,
) -> Callable[..., Awaitable[Any]]:
    """Return an async wrapper around ``fn``.

    With ``offload=True`` a plain ``def`` runs in a worker thread, so a
    deliberately slow password hash does not stall the event loop.

    ``fn`` may be either ``async def`` or a plain ``def``; the returned
    callable is always awaitable. We do the inspection once at
    config time (during the factory call) so the per-request hot path
    doesn't pay the ``iscoroutinefunction`` cost.
    """
    if inspect.iscoroutinefunction(fn):
        return fn  # type: ignore[return-value]

    @functools.wraps(fn, updated=())
    async def _async(*args: Any, **kwargs: Any) -> Any:
        if offload:
            result = await asyncio.to_thread(fn, *args, **kwargs)
        else:
            result = fn(*args, **kwargs)
        # A lambda, a partial or an object with ``async __call__`` is not a
        # coroutine function, yet still hands back an awaitable.
        if inspect.isawaitable(result):
            return await result
        return result

    return _async


def _as_strings(value: Any, *, split: bool = False) -> tuple[str, ...]:
    """Normalise a role / scope value to a tuple of strings.

    A bare string is one role, or (``split=True``) a space-separated scope
    list as in OAuth 2.0. Mappings and non-iterables grant nothing.
    """
    if isinstance(value, str):
        return tuple(value.split()) if split else ((value,) if value else ())
    if isinstance(value, Mapping) or not isinstance(value, Iterable):
        return ()
    return tuple(str(item) for item in value)


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------


def _is_public(guard: object, ctx: Any) -> bool:
    """Whether ``@public`` lifts ``guard`` from the route behind ``ctx``.

    ``@public`` lifts guards *inherited* from a wider level: on a handler it
    lifts module-, global- and controller-level guards, on a controller only
    module- and global-level ones. A guard attached at the same level as the
    marker (or closer to the handler) was asked for explicitly and still runs,
    so contradictory markers deny instead of silently opening the route.
    """
    if not ctx.get_metadata(IS_PUBLIC_KEY, False):
        return False
    guard_cls = type(guard)
    handler = ctx.handler_func
    if guard_cls in (getattr(handler, USE_GUARDS, None) or ()):
        return False
    if (getattr(handler, SET_METADATA, None) or {}).get(IS_PUBLIC_KEY):
        return True
    owner = getattr(ctx.handler_class, "__dict__", {})
    return guard_cls not in owner.get(USE_GUARDS, ())


# ---------------------------------------------------------------------------
# Request access that works for HTTP requests and WebSocket upgrades
# ---------------------------------------------------------------------------


def _cookies(request: Any) -> Mapping[str, str]:
    """The request's cookies; WebSocket upgrade requests only carry headers."""
    cookies = getattr(request, "cookies", None)
    if cookies is not None:
        return cookies
    out: dict[str, str] = {}
    for pair in request.headers.get("cookie", "").split(";"):
        name, sep, value = pair.partition("=")
        if sep:
            out[name.strip()] = value.strip()
    return out


def _query_value(request: Any, name: str) -> str | None:
    """First value of query parameter ``name`` on either transport."""
    params = getattr(request, "query_params", None)
    if params is None:
        pairs = parse_qsl(request.query_string, keep_blank_values=True)
        return next((v for k, v in pairs if k == name), None)
    value = params.get(name)
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _quote_param(value: str) -> str:
    """``value`` as an RFC 9110 quoted-string for a ``WWW-Authenticate`` header."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"realm must not contain control characters; got {value!r}")
    safe = value.encode("latin-1", "replace").decode("latin-1")
    escaped = safe.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _bearer_challenge(realm: str, error: str | None = None) -> str:
    """RFC 6750 challenge; ``error`` is omitted when no token was presented."""
    challenge = f"Bearer realm={_quote_param(realm)}"
    return f'{challenge}, error="{error}"' if error else challenge


# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------


_USER_STATE_KEY = "user"


def _set_user(request: Any, user: AuthUser) -> None:
    """Write the authenticated user to ``request.state``.

    Centralised so every guard agrees on the key name. The state's
    setter accepts both ``setattr`` and the explicit ``set("key", v)``
    form depending on the framework's State implementation; we use
    ``set`` because lauren's ``State`` exposes it consistently and it
    plays nicely with reserved attribute names.
    """
    try:
        request.state.set(_USER_STATE_KEY, user)
    except (AttributeError, TypeError):
        # Fall back to attribute assignment for custom State impls.
        setattr(request.state, _USER_STATE_KEY, user)


def _get_user(request: Any) -> AuthUser | None:
    """Read the authenticated user from ``request.state``, if any."""
    state = getattr(request, "state", None)
    if state is None:
        return None
    getter = getattr(state, "get", None)
    if callable(getter):
        return getter(_USER_STATE_KEY)
    return getattr(state, _USER_STATE_KEY, None)


# Public aliases — application code that needs to read/write the auth
# principal from request state should use these names, not the private ones.
get_user = _get_user
set_user = _set_user

__all__ = [
    "AuthUser",
    "_resolve_verifier",
    "_set_user",
    "_get_user",
    "get_user",
    "set_user",
]
