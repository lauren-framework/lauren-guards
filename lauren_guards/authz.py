"""Authorization guards.

These guards inspect the :class:`AuthUser` already stamped on
``request.state.user`` by an upstream authentication guard
(``basic_auth``, ``jwt_bearer``, ``session_cookie``, …) and decide
whether the request is permitted. They do **not** perform any
credential validation themselves.

The expected usage is layered: place an authentication guard at the
controller level and an authorization guard at the route or class
level::

    @use_guards(
        jwt_bearer(jwks_url="…"),       # 1. WHO are you?
        require_authenticated(),        # 2. (redundant here — jwt_bearer already raises 401)
    )
    @controller("/billing")
    class BillingController:
        @get("/")
        @use_guards(require_scopes("billing.read"))   # 3. WHAT can you do?
        async def list(self): ...

        @post("/charge")
        @use_guards(require_roles("admin", "billing.manager"))
        async def charge(self): ...

A request that hits :func:`require_roles` / :func:`require_scopes`
without a :class:`AuthUser` on state raises ``UnauthorizedError``
(401, not 403) — the framework's own auth setup is the missing piece,
not the user's permissions.
"""

from __future__ import annotations

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ForbiddenError, UnauthorizedError

from ._common import _get_user, _is_public

# ---------------------------------------------------------------------------
# require_authenticated
# ---------------------------------------------------------------------------


def require_authenticated() -> type:
    """Build a guard that allows the request iff ``request.state.user`` is set.

    Useful as a marker on routes that should require *some* form of
    authentication but accept any of several auth mechanisms in the
    same controller. Doesn't say anything about which roles or scopes
    the user must have — pair with :func:`require_roles` /
    :func:`require_scopes` for that.
    """

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        if _get_user(ctx.request) is None:
            raise UnauthorizedError(
                "authentication required",
                detail={"hint": "no AuthUser on request.state"},
            )
        return True

    cls = type(
        "ConfiguredRequireAuthenticatedGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Require-authenticated guard configured by "
            "lauren_guards.require_authenticated().",
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


# ---------------------------------------------------------------------------
# require_roles
# ---------------------------------------------------------------------------


def require_roles(
    *roles: str,
    require_all: bool = False,
) -> type:
    """Build a guard that allows the request iff the user has the role(s).

    Parameters
    ----------
    *roles:
        One or more role names (e.g. ``"admin"``, ``"billing.read"``).
        Matching is case-sensitive — pick a convention (lowercase,
        dot-separated) and stick to it.
    require_all:
        When ``False`` (default), the user needs **at least one** of
        the listed roles. When ``True``, **all** of them. Most apps
        want the default OR semantics; the AND semantics are useful
        for elevated operations like "delete tenant" that need both
        "billing.admin" *and* "audit.confirm".

    Examples
    --------

    Single role::

        @use_guards(require_roles("admin"))
        async def purge(self): ...

    Any of several roles (OR)::

        @use_guards(require_roles("admin", "billing.manager"))
        async def charge(self): ...

    All required (AND)::

        @use_guards(require_roles("admin", "audit.confirm", require_all=True))
        async def delete_tenant(self): ...
    """
    if not roles:
        raise ValueError("require_roles requires at least one role")
    cfg_roles = tuple(roles)
    cfg_require_all = bool(require_all)

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        user = _get_user(ctx.request)
        if user is None:
            raise UnauthorizedError(
                "authentication required",
                detail={"hint": "no AuthUser on request.state"},
            )
        ok = (
            user.has_all_roles(*cfg_roles)
            if cfg_require_all
            else user.has_any_role(*cfg_roles)
        )
        if not ok:
            raise ForbiddenError(
                "insufficient roles",
                detail={
                    "required": list(cfg_roles),
                    "require_all": cfg_require_all,
                    "actual": list(user.roles),
                },
            )
        return True

    cls = type(
        "ConfiguredRequireRolesGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Require-roles guard configured by lauren_guards.require_roles().",
            "_require_roles_config": {
                "roles": cfg_roles,
                "require_all": cfg_require_all,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


# ---------------------------------------------------------------------------
# require_scopes
# ---------------------------------------------------------------------------


def require_scopes(
    *scopes: str,
    require_all: bool = True,
) -> type:
    """Build a guard that allows the request iff the user has the scope(s).

    Parameters
    ----------
    *scopes:
        OAuth-style scope strings (e.g. ``"billing.read"``,
        ``"users.write"``).
    require_all:
        When ``True`` (default), the user must have **every** scope.
        OAuth grants are typically additive — the convention is
        AND-semantics, distinct from roles. Pass ``False`` for
        "at least one of" matching.

    Notes
    -----

    The scope *source* is :attr:`AuthUser.scopes` regardless of the
    auth mechanism. That field is populated by:

    * :func:`jwt_bearer` — from the JWT's ``scope`` claim
      (space-separated string per RFC 8693).
    * :func:`oauth2_introspection` — from the introspection response's
      ``scope`` field.
    * :func:`session_cookie` — from ``session.data["scopes"]`` when
      the default user-builder is used.

    Custom verifiers should populate ``AuthUser.scopes`` themselves.
    """
    if not scopes:
        raise ValueError("require_scopes requires at least one scope")
    cfg_scopes = tuple(scopes)
    cfg_require_all = bool(require_all)

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        user = _get_user(ctx.request)
        if user is None:
            raise UnauthorizedError(
                "authentication required",
                detail={"hint": "no AuthUser on request.state"},
            )
        if cfg_require_all:
            missing = [s for s in cfg_scopes if s not in user.scopes]
            if missing:
                raise ForbiddenError(
                    "insufficient scopes",
                    detail={
                        "required": list(cfg_scopes),
                        "missing": missing,
                    },
                )
        else:
            if not any(s in user.scopes for s in cfg_scopes):
                raise ForbiddenError(
                    "insufficient scopes",
                    detail={"required_any": list(cfg_scopes)},
                )
        return True

    cls = type(
        "ConfiguredRequireScopesGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Require-scopes guard configured by lauren_guards.require_scopes().",
            "_require_scopes_config": {
                "scopes": cfg_scopes,
                "require_all": cfg_require_all,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = ["require_authenticated", "require_roles", "require_scopes"]
