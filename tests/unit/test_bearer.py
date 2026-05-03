"""Unit tests for generic Bearer-token guard."""

from __future__ import annotations

import pytest

from lauren.exceptions import UnauthorizedError

from lauren_guards import AuthUser, bearer_token

from ..conftest import build_request, make_ctx


class TestBearerHappyPath:
    async def test_valid_token_passes(self):
        def verify(t):
            return AuthUser(id="u-1") if t == "good-token" else None

        guard = bearer_token(verify=verify)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer good-token"}))
        assert await guard.can_activate(ctx) is True
        assert ctx.request.state.get("user").id == "u-1"

    async def test_async_verifier(self):
        async def verify(t):
            return AuthUser(id="u")

        guard = bearer_token(verify=verify)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer ok"}))
        assert await guard.can_activate(ctx) is True

    async def test_lowercase_scheme_accepted(self):
        # RFC 6750: scheme is case-insensitive.
        def verify(t):
            return AuthUser(id="u")

        guard = bearer_token(verify=verify)()
        ctx = make_ctx(build_request(headers={"authorization": "bearer abc"}))
        assert await guard.can_activate(ctx) is True


class TestBearerFailures:
    async def test_missing_header(self):
        guard = bearer_token(verify=lambda t: None)()
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(make_ctx(build_request()))

    async def test_wrong_scheme(self):
        guard = bearer_token(verify=lambda t: None)()
        ctx = make_ctx(build_request(headers={"authorization": "Basic abc"}))
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)

    async def test_empty_token(self):
        guard = bearer_token(verify=lambda t: None)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer "}))
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)

    async def test_invalid_token(self):
        guard = bearer_token(verify=lambda t: None)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer xyz"}))
        with pytest.raises(UnauthorizedError, match="authentication required"):
            await guard.can_activate(ctx)

    async def test_error_description_off_by_default(self):
        # Default obscures whether the failure was wrong-token or no-token,
        # so attackers can't probe.
        guard = bearer_token(verify=lambda t: None)()
        ctx_a = make_ctx(build_request())  # no header at all
        ctx_b = make_ctx(build_request(headers={"authorization": "Bearer xyz"}))
        with pytest.raises(UnauthorizedError) as ea:
            await guard.can_activate(ctx_a)
        with pytest.raises(UnauthorizedError) as eb:
            await guard.can_activate(ctx_b)
        # Detail should NOT distinguish the two cases.
        assert "error" not in (ea.value.detail or {})
        assert "error" not in (eb.value.detail or {})

    async def test_error_description_on_distinguishes(self):
        guard = bearer_token(verify=lambda t: None, error_description=True)()
        ctx_a = make_ctx(build_request())
        ctx_b = make_ctx(build_request(headers={"authorization": "Bearer xyz"}))
        with pytest.raises(UnauthorizedError) as ea:
            await guard.can_activate(ctx_a)
        with pytest.raises(UnauthorizedError) as eb:
            await guard.can_activate(ctx_b)
        assert ea.value.detail.get("error") == "missing_token"
        assert eb.value.detail.get("error") == "invalid_token"

    async def test_verifier_exception(self):
        def verify(t):
            raise RuntimeError("boom")

        guard = bearer_token(verify=verify, error_description=True)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer x"}))
        with pytest.raises(UnauthorizedError) as e:
            await guard.can_activate(ctx)
        assert e.value.detail.get("error") == "verifier_error"
