"""Unit tests for IP allowlist guard."""

from __future__ import annotations

import pytest

from lauren.exceptions import ForbiddenError

from lauren_guards import ip_allowlist

from ..conftest import build_request, make_ctx


class TestIpAllowlistConfig:
    def test_requires_at_least_one_cidr(self):
        with pytest.raises(ValueError, match="at least one"):
            ip_allowlist(allow=[])

    def test_invalid_cidr(self):
        with pytest.raises(ValueError):
            ip_allowlist(allow=["not.a.cidr"])


class TestIpAllowlistDirectPeer:
    async def test_allowed_ipv4_passes(self):
        guard = ip_allowlist(allow=["10.0.0.0/8"])()
        ctx = make_ctx(build_request(client_host="10.5.5.5"))
        assert await guard.can_activate(ctx) is True

    async def test_disallowed_ipv4_blocked(self):
        guard = ip_allowlist(allow=["10.0.0.0/8"])()
        ctx = make_ctx(build_request(client_host="192.168.1.1"))
        with pytest.raises(ForbiddenError, match="not in allowlist"):
            await guard.can_activate(ctx)

    async def test_single_host_promoted_to_32(self):
        guard = ip_allowlist(allow=["203.0.113.42"])()
        ctx = make_ctx(build_request(client_host="203.0.113.42"))
        assert await guard.can_activate(ctx) is True

        ctx2 = make_ctx(build_request(client_host="203.0.113.43"))
        with pytest.raises(ForbiddenError):
            await guard.can_activate(ctx2)

    async def test_ipv6_supported(self):
        guard = ip_allowlist(allow=["2001:db8::/32"])()
        ctx = make_ctx(build_request(client_host="2001:db8:1::1"))
        assert await guard.can_activate(ctx) is True


class TestIpAllowlistForwardedFor:
    async def test_xff_ignored_without_trusted_proxies(self, capsys):
        # Header should NOT affect the decision when trusted_proxies=()
        guard = ip_allowlist(allow=["10.0.0.0/8"])()
        ctx = make_ctx(
            build_request(
                client_host="192.168.1.1",  # disallowed
                headers={"x-forwarded-for": "10.5.5.5"},  # allowed
            )
        )
        with pytest.raises(ForbiddenError):
            await guard.can_activate(ctx)
        # And there should have been a stderr warning.
        err = capsys.readouterr().err
        assert "X-Forwarded-For" in err

    async def test_xff_used_with_trusted_proxies(self):
        guard = ip_allowlist(
            allow=["10.0.0.0/8"],
            trusted_proxies=["192.168.0.0/16"],
        )()
        ctx = make_ctx(
            build_request(
                client_host="192.168.1.1",  # the trusted proxy itself
                headers={"x-forwarded-for": "203.0.113.5, 10.5.5.5"},
                # Walk from the right: 10.5.5.5 isn't a trusted proxy → it's the client.
            )
        )
        assert await guard.can_activate(ctx) is True

    async def test_xff_walks_through_multiple_trusted_proxies(self):
        guard = ip_allowlist(
            allow=["203.0.113.0/24"],
            trusted_proxies=["192.168.0.0/16", "10.0.0.0/8"],
        )()
        ctx = make_ctx(
            build_request(
                client_host="192.168.1.1",
                headers={
                    "x-forwarded-for": "203.0.113.42, 10.0.0.5, 192.168.1.1"
                },
            )
        )
        assert await guard.can_activate(ctx) is True

    async def test_xff_blocks_disallowed_real_client(self):
        guard = ip_allowlist(
            allow=["10.0.0.0/8"],
            trusted_proxies=["192.168.0.0/16"],
        )()
        ctx = make_ctx(
            build_request(
                client_host="192.168.1.1",
                headers={"x-forwarded-for": "203.0.113.99"},
            )
        )
        with pytest.raises(ForbiddenError):
            await guard.can_activate(ctx)
