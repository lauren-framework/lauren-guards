"""Unit tests for HTTP Basic authentication guard."""

from __future__ import annotations

import base64

import pytest

from lauren.exceptions import UnauthorizedError

from lauren_guards import AuthUser, basic_auth, basic_auth_challenge_handler

from ..conftest import build_request, make_ctx


def _auth_header(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode(
        "ascii"
    )


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


class TestBasicAuthHappyPath:
    async def test_valid_credentials_pass(self):
        def verify(u, p):
            if u == "alice" and p == "wonderland":
                return AuthUser(id=u, credential_type="basic")
            return None

        guard = basic_auth(verify=verify)()
        ctx = make_ctx(
            build_request(
                headers={"authorization": _auth_header("alice", "wonderland")}
            )
        )
        assert await guard.can_activate(ctx) is True
        assert ctx.request.state.get("user").id == "alice"

    async def test_async_verifier_supported(self):
        async def verify(u, p):
            return AuthUser(id=u, credential_type="basic") if p == "ok" else None

        guard = basic_auth(verify=verify)()
        ctx = make_ctx(
            build_request(headers={"authorization": _auth_header("alice", "ok")})
        )
        assert await guard.can_activate(ctx) is True

    async def test_password_with_colon(self):
        # Passwords are allowed to contain colons; only the FIRST colon
        # separates username from password.
        def verify(u, p):
            return AuthUser(id=u) if p == "abc:def" else None

        guard = basic_auth(verify=verify)()
        ctx = make_ctx(
            build_request(headers={"authorization": _auth_header("alice", "abc:def")})
        )
        assert await guard.can_activate(ctx) is True


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


class TestBasicAuthFailures:
    async def test_missing_header_raises_401(self):
        guard = basic_auth(verify=lambda u, p: None)()
        ctx = make_ctx(build_request())
        with pytest.raises(UnauthorizedError, match="missing"):
            await guard.can_activate(ctx)

    async def test_wrong_scheme_raises_401(self):
        guard = basic_auth(verify=lambda u, p: None)()
        ctx = make_ctx(build_request(headers={"authorization": "Bearer xyz"}))
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)

    async def test_malformed_base64_raises_401(self):
        guard = basic_auth(verify=lambda u, p: None)()
        ctx = make_ctx(
            build_request(headers={"authorization": "Basic !!!not-base64!!!"})
        )
        with pytest.raises(UnauthorizedError, match="malformed"):
            await guard.can_activate(ctx)

    async def test_no_colon_raises_401(self):
        # Decode-able base64 but with no ``:`` separator.
        encoded = base64.b64encode(b"alicewonderland").decode()
        guard = basic_auth(verify=lambda u, p: None)()
        ctx = make_ctx(build_request(headers={"authorization": f"Basic {encoded}"}))
        with pytest.raises(UnauthorizedError, match="malformed"):
            await guard.can_activate(ctx)

    async def test_invalid_credentials_raises_401(self):
        guard = basic_auth(verify=lambda u, p: None)()
        ctx = make_ctx(
            build_request(headers={"authorization": _auth_header("alice", "wrong")})
        )
        with pytest.raises(UnauthorizedError, match="invalid"):
            await guard.can_activate(ctx)

    async def test_verifier_exception_becomes_401(self):
        def verify(u, p):
            raise RuntimeError("db down")

        guard = basic_auth(verify=verify)()
        ctx = make_ctx(
            build_request(headers={"authorization": _auth_header("alice", "x")})
        )
        with pytest.raises(UnauthorizedError, match="verification failed"):
            await guard.can_activate(ctx)

    async def test_verifier_returns_wrong_type(self):
        def verify(u, p):
            return {"id": u}  # not an AuthUser

        guard = basic_auth(verify=verify)()
        ctx = make_ctx(
            build_request(headers={"authorization": _auth_header("alice", "x")})
        )
        with pytest.raises(UnauthorizedError, match="AuthUser"):
            await guard.can_activate(ctx)


# ---------------------------------------------------------------------------
# Challenge handler
# ---------------------------------------------------------------------------


class TestChallengeHandler:
    async def test_attaches_www_authenticate_header(self):
        request = build_request()
        request.state.set("_lauren_guards_basic_realm", "Acme Admin")
        handler = basic_auth_challenge_handler()
        exc = UnauthorizedError("no creds")
        response = await handler.catch(exc, request)
        assert response.status == 401
        assert (
            response.headers["www-authenticate"]
            == 'Basic realm="Acme Admin", charset="UTF-8"'
        )

    async def test_falls_back_to_default_realm(self):
        request = build_request()  # no realm stashed
        handler = basic_auth_challenge_handler()
        response = await handler.catch(UnauthorizedError("x"), request)
        assert 'realm="lauren"' in response.headers["www-authenticate"]
