"""Unit tests for API-key guard."""

from __future__ import annotations

import pytest

from lauren.exceptions import UnauthorizedError

from lauren_guards import AuthUser, api_key

from ..conftest import build_request, make_ctx


class TestApiKeyConfig:
    def test_at_least_one_location_required(self):
        with pytest.raises(ValueError, match="at least one location"):
            api_key(verify=lambda k: None, locations=[])

    def test_invalid_location_rejected(self):
        with pytest.raises(ValueError, match="header"):
            api_key(verify=lambda k: None, locations=["body"])  # type: ignore[list-item]


class TestApiKeyHeader:
    async def test_default_x_api_key_header(self):
        def verify(k):
            return AuthUser(id="user1") if k == "secret-key" else None

        guard = api_key(verify=verify)()
        ctx = make_ctx(build_request(headers={"x-api-key": "secret-key"}))
        assert await guard.can_activate(ctx) is True
        assert ctx.request.state.get("user").id == "user1"

    async def test_custom_header_name(self):
        guard = api_key(
            verify=lambda k: AuthUser(id="u") if k == "k" else None,
            header_name="x-tenant-key",
        )()
        ctx = make_ctx(build_request(headers={"x-tenant-key": "k"}))
        assert await guard.can_activate(ctx) is True

    async def test_missing_key_raises(self):
        guard = api_key(verify=lambda k: None)()
        with pytest.raises(UnauthorizedError, match="missing"):
            await guard.can_activate(make_ctx(build_request()))


class TestApiKeyQuery:
    async def test_query_param_used(self):
        guard = api_key(
            verify=lambda k: AuthUser(id="u") if k == "v" else None,
            locations=["query"],
        )()
        ctx = make_ctx(
            build_request(raw_query_string=b"api_key=v&other=x")
        )
        assert await guard.can_activate(ctx) is True


class TestApiKeyCookie:
    async def test_cookie_used(self):
        guard = api_key(
            verify=lambda k: AuthUser(id="u") if k == "v" else None,
            locations=["cookie"],
        )()
        ctx = make_ctx(build_request(cookies={"api_key": "v"}))
        assert await guard.can_activate(ctx) is True


class TestApiKeyMultipleLocations:
    async def test_first_match_wins(self):
        recorded: list[str] = []

        def verify(k):
            recorded.append(k)
            return AuthUser(id="u") if k else None

        guard = api_key(verify=verify, locations=["header", "query"])()
        ctx = make_ctx(
            build_request(
                headers={"x-api-key": "from_header"},
                raw_query_string=b"api_key=from_query",
            )
        )
        await guard.can_activate(ctx)
        assert recorded == ["from_header"]  # the header beat the query

    async def test_falls_through_to_next_location(self):
        guard = api_key(
            verify=lambda k: AuthUser(id="u") if k == "from_query" else None,
            locations=["header", "query"],
        )()
        # No header — should fall through to the query.
        ctx = make_ctx(build_request(raw_query_string=b"api_key=from_query"))
        assert await guard.can_activate(ctx) is True
