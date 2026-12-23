"""lauren-guards — authentication and authorization guards for Lauren.

A focused collection of the cross-cutting auth concerns every
production service eventually needs:

* **Authentication** (who are you?) —
  :func:`basic_auth`, :func:`bearer_token`, :func:`api_key`,
  :func:`jwt_bearer`, :func:`oauth2_introspection`,
  :func:`session_cookie`.
* **Authorization** (what can you do?) —
  :func:`require_authenticated`, :func:`require_roles`,
  :func:`require_scopes`.
* **Cross-cutting** —
  :func:`csrf` (double-submit-cookie), :func:`ip_allowlist`,
  :func:`origin_allowlist`.
* **Utilities** — :class:`AuthUser` (the principal record),
  :class:`BcryptHasher` / :class:`Argon2Hasher` for password hashing,
  :class:`InMemorySessionStore` (+ :class:`SessionStore` Protocol),
  :func:`generate_token`.

Every guard is a **factory function** returning a freshly-built class
that satisfies Lauren's :class:`~lauren.GuardProtocol` (defines
``can_activate(ctx)``). Pass the result to ``@use_guards(...)``::

    from lauren import controller, get, use_guards
    from lauren_guards import jwt_bearer, require_scopes

    @use_guards(jwt_bearer(jwks_url="https://auth.example.com/.well-known/jwks.json"))
    @controller("/billing")
    class BillingController:
        @get("/")
        @use_guards(require_scopes("billing.read"))
        async def list(self): ...
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _version
from typing import TypeVar

from lauren import openapi_security, use_guards
from lauren import set_metadata as _set_metadata

from ._common import IS_PUBLIC_KEY, AuthUser, get_user, set_user
from .api_key import api_key
from .authz import require_authenticated, require_roles, require_scopes
from .basic import basic_auth, basic_auth_challenge_handler
from .bearer import bearer_token
from .csrf import csrf
from .ip import ip_allowlist
from .jwt import jwt_bearer
from .oauth2 import oauth2_introspection
from .origin import origin_allowlist
from .passwords import (
    Argon2Hasher,
    BcryptHasher,
    PasswordHasher,
    generate_token,
)
from .sessions import (
    InMemorySessionStore,
    Session,
    SessionStore,
    session_cookie,
    sign_cookie,
    verify_cookie,
)

_T = TypeVar("_T")


@openapi_security({})
class NullGuard:
    """A guard that does nothing and always allows access. Useful as a default or placeholder."""

    async def can_activate(self, _ctx: object) -> bool:
        return True


def public(f: _T) -> _T:
    """Mark a handler or controller as public (no authentication required).

    Lifts this package's authentication and authorization guards inherited
    from a wider level: controller, module or global guards for a handler;
    module or global guards for a controller. Guards attached at the same
    level as ``@public`` still run, and so do :func:`csrf`,
    :func:`ip_allowlist` and :func:`origin_allowlist`, which do not depend on
    who the caller is. Custom guards opt in by checking ``ctx.get_metadata(IS_PUBLIC_KEY, False)``.
    """
    f = _set_metadata(IS_PUBLIC_KEY, True)(f)
    return use_guards(NullGuard)(f)


try:
    __version__ = _version("lauren-guards")
except PackageNotFoundError:  # pragma: no cover - running from a bare checkout
    __version__ = "0.0.0+unknown"

__all__ = [
    # Core principal record
    "AuthUser",
    # State helpers
    "get_user",
    "set_user",
    # Public-route metadata
    "IS_PUBLIC_KEY",
    "public",
    # Authentication guards
    "basic_auth",
    "basic_auth_challenge_handler",
    "bearer_token",
    "api_key",
    "jwt_bearer",
    "oauth2_introspection",
    "session_cookie",
    "sign_cookie",
    "verify_cookie",
    # Authorization guards
    "require_authenticated",
    "require_roles",
    "require_scopes",
    # Cross-cutting
    "csrf",
    "ip_allowlist",
    "origin_allowlist",
    # Sessions
    "Session",
    "SessionStore",
    "InMemorySessionStore",
    # Password hashing
    "PasswordHasher",
    "BcryptHasher",
    "Argon2Hasher",
    "generate_token",
    # Version
    "__version__",
]
