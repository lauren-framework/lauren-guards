"""Unit tests for CSRF guard."""

from __future__ import annotations

import pytest

from lauren.exceptions import ForbiddenError

from lauren_guards import csrf

from ..conftest import build_request, make_ctx


class TestCsrfSafeMethods:
    @pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE"])
    async def test_safe_methods_pass_without_token(self, method):
        guard = csrf()()
        ctx = make_ctx(build_request(method=method))
        assert await guard.can_activate(ctx) is True


class TestCsrfStateChanging:
    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    async def test_missing_token_blocks(self, method):
        guard = csrf()()
        ctx = make_ctx(build_request(method=method))
        with pytest.raises(ForbiddenError, match="missing"):
            await guard.can_activate(ctx)

    async def test_matching_token_passes(self):
        guard = csrf()()
        ctx = make_ctx(
            build_request(
                method="POST",
                cookies={"lauren_csrf": "abc123"},
                headers={"x-csrf-token": "abc123"},
            )
        )
        assert await guard.can_activate(ctx) is True

    async def test_mismatched_token_blocks(self):
        guard = csrf()()
        ctx = make_ctx(
            build_request(
                method="POST",
                cookies={"lauren_csrf": "abc123"},
                headers={"x-csrf-token": "different"},
            )
        )
        with pytest.raises(ForbiddenError, match="mismatch"):
            await guard.can_activate(ctx)

    async def test_only_cookie_blocks(self):
        guard = csrf()()
        ctx = make_ctx(
            build_request(method="POST", cookies={"lauren_csrf": "x"})
        )
        with pytest.raises(ForbiddenError, match="missing"):
            await guard.can_activate(ctx)

    async def test_only_header_blocks(self):
        guard = csrf()()
        ctx = make_ctx(
            build_request(method="POST", headers={"x-csrf-token": "x"})
        )
        with pytest.raises(ForbiddenError):
            await guard.can_activate(ctx)


class TestCsrfCustomNames:
    async def test_custom_cookie_and_header_names(self):
        guard = csrf(cookie_name="csrf", header_name="x-csrftoken")()
        ctx = make_ctx(
            build_request(
                method="POST",
                cookies={"csrf": "v"},
                headers={"x-csrftoken": "v"},
            )
        )
        assert await guard.can_activate(ctx) is True

    async def test_custom_safe_methods(self):
        # Mark POST as safe so the guard doesn't check it.
        guard = csrf(safe_methods=("GET", "POST"))()
        ctx = make_ctx(build_request(method="POST"))
        assert await guard.can_activate(ctx) is True
