"""Integration tests for :func:`lauren_guards.api_key`."""

from __future__ import annotations

import pytest

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren.testing import TestClient

from lauren_guards import AuthUser, api_key


@pytest.fixture
async def app():
    async def verify(key: str) -> AuthUser | None:
        if key == "secret-key":
            return AuthUser(id="service-a", credential_type="api_key")
        return None

    Guard = api_key(verify=verify, header_name="X-API-Key")

    @use_guards(Guard)
    @controller("/svc")
    class SvcController:
        @get("/ping")
        async def ping(self) -> dict:
            return {"pong": True}

    @module(controllers=[SvcController])
    class AppModule:
        pass

    return LaurenFactory.create(AppModule)


class TestApiKeyIntegration:
    async def test_no_key_returns_401(self, app):
        resp = TestClient(app).get("/svc/ping")
        assert resp.status_code == 401

    async def test_wrong_key_returns_401(self, app):
        resp = TestClient(app).get(
            "/svc/ping", headers={"X-API-Key": "wrong"}
        )
        assert resp.status_code == 401

    async def test_correct_key_passes(self, app):
        resp = TestClient(app).get(
            "/svc/ping", headers={"X-API-Key": "secret-key"}
        )
        assert resp.status_code == 200
        assert resp.json() == {"pong": True}
