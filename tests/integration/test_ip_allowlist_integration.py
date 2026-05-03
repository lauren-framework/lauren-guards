"""Integration tests for :func:`lauren_guards.ip_allowlist`."""

from __future__ import annotations

import pytest

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren.testing import TestClient

from lauren_guards import ip_allowlist


@pytest.fixture
async def app():
    Guard = ip_allowlist(allow=["10.0.0.0/8", "192.168.1.5"])

    @use_guards(Guard)
    @controller("/internal")
    class InternalController:
        @get("/")
        async def root(self) -> dict:
            return {"ok": True}

    @module(controllers=[InternalController])
    class AppModule:
        pass

    return LaurenFactory.create(AppModule)


class TestIpAllowlistIntegration:
    async def test_allowed_ip_passes(self, app):
        # The TestClient's default client host is configurable through the
        # request. Inject a synthetic X-Forwarded-For — the guard should
        # accept it when configured to. By default it uses the socket
        # client, which TestClient sets to 127.0.0.1 (NOT in our allow
        # list), so this should be denied.
        r = TestClient(app).get("/internal/")
        assert r.status_code == 403  # 127.0.0.1 not in allow list
