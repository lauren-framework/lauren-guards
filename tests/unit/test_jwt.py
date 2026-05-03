"""Unit tests for jwt_bearer guard.

Skipped automatically if ``pyjwt`` is not installed. The dev extras
pull it in.
"""

from __future__ import annotations

import time

import pytest

jwt = pytest.importorskip("jwt")

from lauren.exceptions import UnauthorizedError

from lauren_guards import jwt_bearer

from ..conftest import build_request, make_ctx


SECRET = "a-32-byte-or-longer-test-secret-value-12345"


def _encode(claims: dict, *, secret: str = SECRET, alg: str = "HS256") -> str:
    return jwt.encode(claims, secret, algorithm=alg)


# ---------------------------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------------------------


class TestJwtConfiguration:
    def test_requires_one_key_source(self):
        with pytest.raises(ValueError, match="exactly one"):
            jwt_bearer(algorithms=["HS256"])

    def test_only_one_key_source(self):
        with pytest.raises(ValueError, match="only one"):
            jwt_bearer(secret="x", public_key="y")

    def test_secret_with_rs256_rejected(self):
        with pytest.raises(ValueError, match="HMAC"):
            jwt_bearer(secret="x", algorithms=["RS256"])


# ---------------------------------------------------------------------------
# HS256 happy path
# ---------------------------------------------------------------------------


class TestJwtHappyPath:
    async def test_valid_hs256_token(self):
        token = _encode({"sub": "u-42", "iat": int(time.time())})
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(build_request(headers={"authorization": f"Bearer {token}"}))
        assert await guard.can_activate(ctx) is True
        user = ctx.request.state.get("user")
        assert user.id == "u-42"
        assert user.credential_type == "jwt"
        assert user.claims["sub"] == "u-42"

    async def test_extracts_scope_string(self):
        token = _encode({
            "sub": "u",
            "scope": "billing.read users.read",
        })
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(build_request(headers={"authorization": f"Bearer {token}"}))
        await guard.can_activate(ctx)
        user = ctx.request.state.get("user")
        assert "billing.read" in user.scopes
        assert "users.read" in user.scopes

    async def test_extracts_role_claim_string(self):
        token = _encode({"sub": "u", "role": "admin"})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"], role_claim="role"
        )()
        ctx = make_ctx(build_request(headers={"authorization": f"Bearer {token}"}))
        await guard.can_activate(ctx)
        assert "admin" in ctx.request.state.get("user").roles

    async def test_extracts_role_claim_list(self):
        token = _encode({"sub": "u", "roles": ["admin", "editor"]})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"], role_claim="roles"
        )()
        ctx = make_ctx(build_request(headers={"authorization": f"Bearer {token}"}))
        await guard.can_activate(ctx)
        roles = ctx.request.state.get("user").roles
        assert "admin" in roles and "editor" in roles

    async def test_role_claim_callable(self):
        # Auth0-style nested claim.
        token = _encode({
            "sub": "u",
            "https://acme.com/roles": ["admin"],
        })
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"],
            role_claim=lambda c: c.get("https://acme.com/roles", []),
        )()
        ctx = make_ctx(build_request(headers={"authorization": f"Bearer {token}"}))
        await guard.can_activate(ctx)
        assert "admin" in ctx.request.state.get("user").roles


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


class TestJwtFailures:
    async def test_missing_token(self):
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        with pytest.raises(UnauthorizedError, match="missing"):
            await guard.can_activate(make_ctx(build_request()))

    async def test_malformed_authorization_header(self):
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(build_request(headers={"authorization": "NotBearer x"}))
        with pytest.raises(UnauthorizedError, match="malformed"):
            await guard.can_activate(ctx)

    async def test_garbage_token(self):
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(
            build_request(headers={"authorization": "Bearer not-a-jwt"})
        )
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)

    async def test_wrong_secret(self):
        token = _encode({"sub": "u"})
        guard = jwt_bearer(secret="other-secret", algorithms=["HS256"])()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError, match="signature"):
            await guard.can_activate(ctx)

    async def test_expired_token(self):
        token = _encode({"sub": "u", "exp": int(time.time()) - 10})
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError, match="expired"):
            await guard.can_activate(ctx)

    async def test_invalid_issuer(self):
        token = _encode({"sub": "u", "iss": "https://evil.com"})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"],
            issuer="https://auth.example.com",
        )()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError, match="issuer"):
            await guard.can_activate(ctx)

    async def test_invalid_audience(self):
        token = _encode({"sub": "u", "aud": "wrong-aud"})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"],
            audience="my-api",
        )()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError, match="audience"):
            await guard.can_activate(ctx)

    async def test_audience_match_passes(self):
        token = _encode({"sub": "u", "aud": "my-api"})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"], audience="my-api",
        )()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        assert await guard.can_activate(ctx) is True

    async def test_missing_sub_claim(self):
        token = _encode({"foo": "bar"})  # no sub
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError, match="sub"):
            await guard.can_activate(ctx)

    async def test_custom_sub_claim(self):
        token = _encode({"uid": "user-123"})
        guard = jwt_bearer(
            secret=SECRET, algorithms=["HS256"], sub_claim="uid",
        )()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        await guard.can_activate(ctx)
        assert ctx.request.state.get("user").id == "user-123"

    async def test_leeway_accepts_slightly_expired_token(self):
        # Issued just barely in the past. With leeway=10 it should pass.
        token = _encode({"sub": "u", "exp": int(time.time()) - 5})
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"], leeway=10)()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        assert await guard.can_activate(ctx) is True

    async def test_algorithm_not_in_allowed_list(self):
        # Token signed with HS256 but the guard only accepts HS512.
        token = _encode({"sub": "u"}, alg="HS256")
        guard = jwt_bearer(secret=SECRET, algorithms=["HS512"])()
        ctx = make_ctx(
            build_request(headers={"authorization": f"Bearer {token}"})
        )
        with pytest.raises(UnauthorizedError):
            await guard.can_activate(ctx)
