"""Unit tests for authorization guards."""

from __future__ import annotations

import pytest

from lauren.exceptions import ForbiddenError, UnauthorizedError

from lauren_guards import (
    AuthUser,
    require_authenticated,
    require_roles,
    require_scopes,
)
from lauren_guards._common import _set_user

from ..conftest import build_request, make_ctx


def _ctx_with_user(user: AuthUser | None = None):
    request = build_request()
    if user is not None:
        _set_user(request, user)
    return make_ctx(request)


# ---------------------------------------------------------------------------
# require_authenticated
# ---------------------------------------------------------------------------


class TestRequireAuthenticated:
    async def test_passes_with_user(self):
        guard = require_authenticated()()
        ctx = _ctx_with_user(AuthUser(id="u"))
        assert await guard.can_activate(ctx) is True

    async def test_raises_401_without_user(self):
        guard = require_authenticated()()
        ctx = _ctx_with_user()
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)


# ---------------------------------------------------------------------------
# require_roles
# ---------------------------------------------------------------------------


class TestRequireRoles:
    def test_at_least_one_role_required(self):
        with pytest.raises(ValueError):
            require_roles()

    async def test_passes_with_matching_role(self):
        guard = require_roles("admin")()
        ctx = _ctx_with_user(AuthUser(id="u", roles=("admin",)))
        assert await guard.can_activate(ctx) is True

    async def test_or_semantics_default(self):
        guard = require_roles("admin", "billing")()
        ctx = _ctx_with_user(AuthUser(id="u", roles=("billing",)))
        assert await guard.can_activate(ctx) is True

    async def test_and_semantics_with_require_all(self):
        guard = require_roles("admin", "billing", require_all=True)()
        # Has only one — should fail.
        ctx = _ctx_with_user(AuthUser(id="u", roles=("admin",)))
        with pytest.raises(ForbiddenError, match="insufficient roles"):
            await guard.can_activate(ctx)
        # Has both — should pass.
        ctx2 = _ctx_with_user(AuthUser(id="u", roles=("admin", "billing")))
        assert await guard.can_activate(ctx2) is True

    async def test_no_user_returns_401_not_403(self):
        # Crucial: missing-auth is 401 (the framework misconfigured),
        # not 403 (the user lacked permission).
        guard = require_roles("admin")()
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(_ctx_with_user())

    async def test_user_without_role_returns_403(self):
        guard = require_roles("admin")()
        ctx = _ctx_with_user(AuthUser(id="u", roles=("user",)))
        with pytest.raises(ForbiddenError) as e:
            await guard.can_activate(ctx)
        assert e.value.detail.get("required") == ["admin"]
        assert e.value.detail.get("actual") == ["user"]


# ---------------------------------------------------------------------------
# require_scopes
# ---------------------------------------------------------------------------


class TestRequireScopes:
    def test_at_least_one_scope_required(self):
        with pytest.raises(ValueError):
            require_scopes()

    async def test_default_and_semantics(self):
        # require_all=True is the default for scopes (different from roles).
        guard = require_scopes("billing.read", "billing.write")()
        # Has only one — should fail.
        ctx = _ctx_with_user(AuthUser(id="u", scopes=("billing.read",)))
        with pytest.raises(ForbiddenError) as e:
            await guard.can_activate(ctx)
        assert "missing" in e.value.detail

    async def test_passes_with_all_required(self):
        guard = require_scopes("billing.read", "billing.write")()
        ctx = _ctx_with_user(
            AuthUser(id="u", scopes=("billing.read", "billing.write", "users.read"))
        )
        assert await guard.can_activate(ctx) is True

    async def test_or_semantics_when_explicit(self):
        guard = require_scopes("admin", "owner", require_all=False)()
        ctx = _ctx_with_user(AuthUser(id="u", scopes=("admin",)))
        assert await guard.can_activate(ctx) is True

    async def test_no_user_returns_401(self):
        guard = require_scopes("x")()
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(_ctx_with_user())
