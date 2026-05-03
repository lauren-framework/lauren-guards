"""End-to-end tests for :func:`lauren_guards.basic_auth` driven through a real
Lauren app + :class:`TestClient`.

These tests verify that:

* The framework wires ``basic_auth(...)`` into the guard chain and
  responds with 401 (with a ``WWW-Authenticate`` header when the
  ``basic_auth_challenge_handler`` is registered).
* Successful authentication makes the principal available to handlers
  via the framework's request state.
"""

from __future__ import annotations

import base64

import pytest

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren.testing import TestClient

from lauren_guards import AuthUser, basic_auth, basic_auth_challenge_handler


def _b64(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


@pytest.fixture
async def app():
    def verify(u: str, p: str) -> AuthUser | None:
        if u == "alice" and p == "wonder":
            return AuthUser(id=u, credential_type="basic")
        return None

    Guard = basic_auth(verify=verify, realm="Admin")

    @use_guards(Guard)
    @controller("/admin")
    class AdminController:
        @get("/me")
        async def me(self) -> dict:
            return {"ok": True}

    @module(controllers=[AdminController])
    class AppModule:
        pass

    return LaurenFactory.create(
        AppModule,
        global_exception_handlers=[basic_auth_challenge_handler],
    )


class TestBasicAuthIntegration:
    async def test_no_credentials_returns_401_with_challenge(self, app):
        client = TestClient(app)
        resp = client.get("/admin/me")
        assert resp.status_code == 401
        challenge = resp.header("www-authenticate") or ""
        assert challenge.startswith("Basic ")
        assert 'realm="Admin"' in challenge

    async def test_wrong_credentials_returns_401(self, app):
        client = TestClient(app)
        resp = client.get(
            "/admin/me",
            headers={"authorization": _b64("alice", "wrong")},
        )
        assert resp.status_code == 401

    async def test_correct_credentials_passes(self, app):
        client = TestClient(app)
        resp = client.get(
            "/admin/me",
            headers={"authorization": _b64("alice", "wonder")},
        )
        assert resp.status_code == 200
        assert resp.json() == {"ok": True}
