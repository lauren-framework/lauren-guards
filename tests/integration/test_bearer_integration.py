"""Integration tests for :func:`lauren_guards.bearer_token` against a real Lauren app."""

from __future__ import annotations

import pytest

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren.testing import TestClient

from lauren_guards import AuthUser, bearer_token


@pytest.fixture
async def app():
    async def verify(token: str) -> AuthUser | None:
        if token == "good-token":
            return AuthUser(id="u1", scopes=("read",), credential_type="bearer")
        return None

    Guard = bearer_token(verify=verify, realm="API")

    @use_guards(Guard)
    @controller("/api")
    class ApiController:
        @get("/whoami")
        async def whoami(self) -> dict:
            return {"ok": True}

    @module(controllers=[ApiController])
    class AppModule:
        pass

    return LaurenFactory.create(AppModule)


class TestBearerIntegration:
    async def test_no_header_returns_401(self, app):
        resp = TestClient(app).get("/api/whoami")
        assert resp.status_code == 401

    async def test_wrong_scheme_returns_401(self, app):
        resp = TestClient(app).get(
            "/api/whoami", headers={"authorization": "Token good-token"}
        )
        assert resp.status_code == 401

    async def test_unknown_token_returns_401(self, app):
        resp = TestClient(app).get(
            "/api/whoami", headers={"authorization": "Bearer wrong"}
        )
        assert resp.status_code == 401

    async def test_valid_token_passes(self, app):
        resp = TestClient(app).get(
            "/api/whoami", headers={"authorization": "Bearer good-token"}
        )
        assert resp.status_code == 200
        assert resp.json() == {"ok": True}
