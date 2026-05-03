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

import inspect
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, TypeVar


T = TypeVar("T")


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
) -> Callable[..., Awaitable[Any]]:
    """Return an async wrapper around ``fn``.

    ``fn`` may be either ``async def`` or a plain ``def``; the returned
    callable is always awaitable. We do the inspection once at
    config time (during the factory call) so the per-request hot path
    doesn't pay the ``iscoroutinefunction`` cost.
    """
    if inspect.iscoroutinefunction(fn):
        return fn  # type: ignore[return-value]

    async def _async(*args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)

    # Mirror the original's metadata so debuggers / log lines stay useful.
    _async.__wrapped__ = fn  # type: ignore[attr-defined]
    _async.__name__ = getattr(fn, "__name__", "anonymous_verifier")
    _async.__qualname__ = getattr(fn, "__qualname__", _async.__name__)
    return _async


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
