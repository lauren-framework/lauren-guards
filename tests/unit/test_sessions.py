"""Unit tests for the session-cookie guard and session store."""

from __future__ import annotations

import asyncio

import pytest

from lauren.exceptions import UnauthorizedError

from lauren_guards import (
    AuthUser,
    InMemorySessionStore,
    Session,
    session_cookie,
    sign_cookie,
    verify_cookie,
)

from ..conftest import build_request, make_ctx


SECRET = "topsecret"


# ---------------------------------------------------------------------------
# Cookie signing
# ---------------------------------------------------------------------------


class TestCookieSigning:
    def test_round_trip(self):
        cookie = sign_cookie("sid-abc", secret=SECRET)
        assert verify_cookie(cookie, secret=SECRET) == "sid-abc"

    def test_wrong_secret_returns_none(self):
        cookie = sign_cookie("sid-abc", secret=SECRET)
        assert verify_cookie(cookie, secret="other") is None

    def test_tampered_id_returns_none(self):
        cookie = sign_cookie("sid-abc", secret=SECRET)
        # Replace the id while keeping the signature.
        sid, sep, sig = cookie.partition(".")
        tampered = f"sid-xyz.{sig}"
        assert verify_cookie(tampered, secret=SECRET) is None

    def test_malformed_value(self):
        assert verify_cookie("no_separator", secret=SECRET) is None
        assert verify_cookie("", secret=SECRET) is None

    def test_session_id_with_separator_rejected(self):
        with pytest.raises(ValueError):
            sign_cookie("has.dot", secret=SECRET)


# ---------------------------------------------------------------------------
# In-memory store
# ---------------------------------------------------------------------------


class TestInMemorySessionStore:
    async def test_create_and_get(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u-1", data={"roles": ["admin"]})
        assert sess.user_id == "u-1"
        assert sess.data == {"roles": ["admin"]}
        fetched = await store.get(sess.id)
        assert fetched is not None and fetched.user_id == "u-1"

    async def test_session_id_unique_per_create(self):
        store = InMemorySessionStore()
        ids = {(await store.create(user_id="u")).id for _ in range(5)}
        assert len(ids) == 5

    async def test_delete(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u")
        await store.delete(sess.id)
        assert await store.get(sess.id) is None

    async def test_delete_nonexistent_is_safe(self):
        store = InMemorySessionStore()
        await store.delete("nope")  # no error

    async def test_ttl_expiry(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u", ttl_seconds=0)
        # Already expired (ttl=0 means now).
        await asyncio.sleep(0.001)
        assert await store.get(sess.id) is None

    async def test_no_ttl_no_expiry(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u")  # no ttl
        await asyncio.sleep(0.01)
        assert await store.get(sess.id) is not None


# ---------------------------------------------------------------------------
# session_cookie guard
# ---------------------------------------------------------------------------


class TestSessionCookieGuard:
    async def test_valid_session_passes(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="alice", data={"roles": ["admin"]})
        cookie_value = sign_cookie(sess.id, secret=SECRET)

        guard = session_cookie(store=store, secret=SECRET)()
        ctx = make_ctx(
            build_request(cookies={"lauren_session": cookie_value})
        )
        assert await guard.can_activate(ctx) is True
        user = ctx.request.state.get("user")
        assert user.id == "alice"
        assert "admin" in user.roles
        assert user.credential_type == "session"

    async def test_missing_cookie_raises_401(self):
        guard = session_cookie(store=InMemorySessionStore(), secret=SECRET)()
        with pytest.raises(UnauthorizedError, match="missing"):
            await guard.can_activate(make_ctx(build_request()))

    async def test_bad_signature_raises_401(self):
        guard = session_cookie(store=InMemorySessionStore(), secret=SECRET)()
        ctx = make_ctx(
            build_request(cookies={"lauren_session": "fakeid.fakesig"})
        )
        with pytest.raises(UnauthorizedError, match="signature"):
            await guard.can_activate(ctx)

    async def test_unknown_session_raises_401(self):
        store = InMemorySessionStore()
        # Sign a session id that isn't actually in the store.
        cookie_value = sign_cookie("nonexistent", secret=SECRET)
        guard = session_cookie(store=store, secret=SECRET)()
        ctx = make_ctx(build_request(cookies={"lauren_session": cookie_value}))
        with pytest.raises(UnauthorizedError, match="expired or revoked"):
            await guard.can_activate(ctx)

    async def test_custom_user_builder(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="alice", data={"tier": "premium"})
        cookie_value = sign_cookie(sess.id, secret=SECRET)

        def builder(s: Session) -> AuthUser:
            return AuthUser(
                id=s.user_id,
                roles=("premium",) if s.data.get("tier") == "premium" else (),
                credential_type="session",
            )

        guard = session_cookie(store=store, secret=SECRET, user_builder=builder)()
        ctx = make_ctx(
            build_request(cookies={"lauren_session": cookie_value})
        )
        await guard.can_activate(ctx)
        assert "premium" in ctx.request.state.get("user").roles

    async def test_custom_cookie_name(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u")
        cookie_value = sign_cookie(sess.id, secret=SECRET)
        guard = session_cookie(
            store=store, secret=SECRET, cookie_name="my_session"
        )()
        ctx = make_ctx(build_request(cookies={"my_session": cookie_value}))
        assert await guard.can_activate(ctx) is True
