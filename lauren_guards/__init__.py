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
  :func:`csrf` (double-submit-cookie), :func:`ip_allowlist`.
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

from collections.abc import Callable

from .api_key import api_key
from .authz import require_authenticated, require_roles, require_scopes
from .basic import basic_auth, basic_auth_challenge_handler
from .bearer import bearer_token
from .csrf import csrf
from .ip import ip_allowlist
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
from ._common import AuthUser, get_user, set_user

# Optional-import guards: jwt_bearer and oauth2_introspection require
# extras. We re-export them through a small loader so plain
# ``import lauren_guards`` doesn't fail when the extras are absent —
# the ImportError is deferred to the call site of the factory.

try:
    from .jwt import jwt_bearer
except ImportError:  # pragma: no cover - exercised when extra is absent

    def jwt_bearer(*args, **kwargs):  # type: ignore[misc]
        raise ImportError(
            "jwt_bearer requires the 'pyjwt' (and optionally 'cryptography') "
            "package. Install with: pip install lauren-guards[jwt]"
        )


try:
    from .oauth2 import oauth2_introspection
except ImportError:  # pragma: no cover

    def oauth2_introspection(*args, **kwargs):  # type: ignore[misc]
        raise ImportError(
            "oauth2_introspection requires the 'httpx' package. "
            "Install with: pip install lauren-guards[http]"
        )


from lauren import set_metadata as _set_metadata
from lauren import use_guards, openapi_security

# Standardised metadata key that every guard can check to skip
# authentication/authorisation on public routes. Use the ``@public``
# decorator to mark a handler or controller as public; guards check
# ``ctx.get_metadata(IS_PUBLIC_KEY, False)`` to honour it.
IS_PUBLIC_KEY: str = "lauren-guards.authentication.is_public"


@openapi_security({})
class NullGuard:
    """A guard that does nothing and always allows access. Useful as a default or placeholder."""

    async def can_activate(self, _ctx):
        return True


def public(f: Callable):
    """Decorator to mark a handler or controller as public (no auth required).

    This sets the ``IS_PUBLIC_KEY`` metadata key to ``True`` on the target
    function or class. Guards can check for this key to skip authentication/authorization on public routes.
    """
    f = _set_metadata(IS_PUBLIC_KEY, True)(f)
    return use_guards(NullGuard)(f)


try:
    from importlib.metadata import version as _version

    __version__ = _version("lauren-guards")
except Exception:
    __version__ = "0.1.0"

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
