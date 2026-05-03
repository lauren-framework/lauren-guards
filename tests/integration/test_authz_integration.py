"""Integration tests for the authorization guards.

These verify the typical 'authn-then-authz' chain: an authentication
guard runs first, populates ``request.state.user``, and the
authorization guard then inspects roles or scopes.
"""

from __future__ import annotations

import pytest

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren.testing import TestClient

from lauren_guards import (
    AuthUser,
    bearer_token,
    require_authenticated,
    require_roles,
    require_scopes,
)


@pytest.fixture
async def app():
    USERS = {
        "alice-token": AuthUser(
            id="alice", roles=("admin", "user"), scopes=("read", "write")
        ),
        "bob-token": AuthUser(id="bob", roles=("user",), scopes=("read",)),
    }

    async def verify(token: str) -> AuthUser | None:
        return USERS.get(token)

    Authn = bearer_token(verify=verify)

    @use_guards(Authn)
    @controller("/api")
    class ApiController:
        @get("/me")
        @use_guards(require_authenticated())
        async def me(self) -> dict:
            return {"ok": True}

        @get("/admin")
        @use_guards(require_roles("admin"))
        async def admin(self) -> dict:
            return {"ok": "admin"}

        @get("/write")
        @use_guards(require_scopes("write"))
        async def write(self) -> dict:
            return {"ok": "write"}

        @get("/all-roles")
        @use_guards(require_roles("admin", "ops", require_all=True))
        async def all_roles(self) -> dict:
            return {"ok": True}

    @module(controllers=[ApiController])
    class AppModule:
        pass

    return LaurenFactory.create(AppModule)


def _bearer(tok: str) -> dict[str, str]:
    return {"authorization": f"Bearer {tok}"}


class TestRequireAuthenticated:
    async def test_with_user_passes(self, app):
        r = TestClient(app).get("/api/me", headers=_bearer("alice-token"))
        assert r.status_code == 200


class TestRequireRoles:
    async def test_admin_passes(self, app):
        r = TestClient(app).get("/api/admin", headers=_bearer("alice-token"))
        assert r.status_code == 200

    async def test_non_admin_forbidden(self, app):
        r = TestClient(app).get("/api/admin", headers=_bearer("bob-token"))
        assert r.status_code == 403

    async def test_all_mode_requires_every_role(self, app):
        # alice has admin but not ops -> 403 with mode="all".
        r = TestClient(app).get("/api/all-roles", headers=_bearer("alice-token"))
        assert r.status_code == 403


class TestRequireScopes:
    async def test_user_with_scope_passes(self, app):
        r = TestClient(app).get("/api/write", headers=_bearer("alice-token"))
        assert r.status_code == 200

    async def test_user_without_scope_forbidden(self, app):
        r = TestClient(app).get("/api/write", headers=_bearer("bob-token"))
        assert r.status_code == 403
