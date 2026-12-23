"""Unit tests for :func:`lauren_guards.oauth2_introspection`.

We use httpx's :class:`MockTransport` to intercept the introspection
call without touching the network. Each test installs a fresh transport
that records the requests it receives, so we can also assert the wire
format the guard sends to the auth server.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any

import httpx
import pytest
from lauren.exceptions import ServiceUnavailableError, UnauthorizedError

from lauren_guards import oauth2_introspection
from tests.conftest import build_request, make_ctx

# ---------------------------------------------------------------------------
# Mock transport plumbing
# ---------------------------------------------------------------------------


@contextmanager
def patched_httpx(monkeypatch, handler):
    """Replace ``httpx.AsyncClient`` with one wired to an in-memory transport.

    ``handler`` is a callable receiving an :class:`httpx.Request` and
    returning an :class:`httpx.Response`. The yielded list collects every
    request the guard issues during the ``with`` block.
    """
    seen: list[httpx.Request] = []

    def _wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(_wrapped)
    real_cls = httpx.AsyncClient

    class _ClientWithTransport(real_cls):  # type: ignore[misc]
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("transport", transport)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _ClientWithTransport)
    try:
        yield seen
    finally:
        pass


def _ok(payload: dict[str, Any]) -> httpx.Response:
    return httpx.Response(200, json=payload)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


class TestOauth2HappyPath:
    async def test_active_token_passes(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer abc.def"})
        ctx = make_ctx(req)

        with patched_httpx(
            monkeypatch,
            lambda r: _ok({"active": True, "sub": "user-1", "scope": "read write"}),
        ) as seen:
            assert await guard.can_activate(ctx) is True

        assert len(seen) == 1
        sent = seen[0]
        assert sent.method == "POST"
        assert str(sent.url) == "https://auth.example.com/introspect"
        # Body is form-encoded with the token under "token=".
        assert b"token=abc.def" in sent.content
        # Resource server credentials sent via Basic auth.
        assert sent.headers["authorization"].startswith("Basic ")

        user = req.state.user
        assert user.id == "user-1"
        assert user.scopes == ("read", "write")
        assert user.credential_type == "oauth2"

    async def test_scope_as_list_is_supported(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with patched_httpx(
            monkeypatch,
            lambda r: _ok({"active": True, "sub": "u", "scope": ["a", "b"]}),
        ):
            assert await guard.can_activate(make_ctx(req)) is True
        assert req.state.user.scopes == ("a", "b")

    async def test_role_claim_extracted(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            role_claim="roles",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with patched_httpx(
            monkeypatch,
            lambda r: _ok({"active": True, "sub": "u", "roles": ["admin", "ops"]}),
        ):
            await guard.can_activate(make_ctx(req))
        assert req.state.user.roles == ("admin", "ops")


# ---------------------------------------------------------------------------
# Failure modes
# ---------------------------------------------------------------------------


class TestOauth2Failures:
    async def test_missing_authorization_header(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        ctx = make_ctx(build_request())  # no header

        # We don't even need the mock — the guard should fail before any
        # network call. Patching anyway lets us assert no request was sent.
        with patched_httpx(monkeypatch, lambda r: _ok({"active": True})) as seen:
            with pytest.raises(UnauthorizedError):
                await guard.can_activate(ctx)
        assert seen == []

    async def test_malformed_header_scheme(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Token abc"})

        with patched_httpx(monkeypatch, lambda r: _ok({"active": True})) as seen:
            with pytest.raises(UnauthorizedError):
                await guard.can_activate(make_ctx(req))
        assert seen == []

    async def test_inactive_token_rejected(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with patched_httpx(monkeypatch, lambda r: _ok({"active": False})):
            with pytest.raises(UnauthorizedError):
                await guard.can_activate(make_ctx(req))

    async def test_introspection_5xx_answers_503(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with (
            patched_httpx(
                monkeypatch, lambda r: httpx.Response(500, json={"error": "boom"})
            ),
            pytest.raises(ServiceUnavailableError),
        ):
            await guard.can_activate(make_ctx(req))

    async def test_non_object_response_rejected(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with (
            patched_httpx(
                monkeypatch, lambda r: httpx.Response(200, json=["not", "an", "object"])
            ),
            pytest.raises(ServiceUnavailableError),
        ):
            await guard.can_activate(make_ctx(req))

    async def test_missing_sub_claim(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with patched_httpx(
            monkeypatch,
            lambda r: _ok({"active": True}),  # no sub
        ):
            with pytest.raises(UnauthorizedError):
                await guard.can_activate(make_ctx(req))

    async def test_issuer_mismatch_rejected(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            issuer="https://expected.example.com",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with (
            patched_httpx(
                monkeypatch,
                lambda r: _ok(
                    {"active": True, "sub": "u", "iss": "https://wrong.example.com"}
                ),
            ),
            pytest.raises(UnauthorizedError),
        ):
            await guard.can_activate(make_ctx(req))

    async def test_audience_mismatch_rejected(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            audience="api://billing",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with (
            patched_httpx(
                monkeypatch,
                lambda r: _ok({"active": True, "sub": "u", "aud": "api://other"}),
            ),
            pytest.raises(UnauthorizedError),
        ):
            await guard.can_activate(make_ctx(req))

    async def test_audience_match_in_list(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            audience="api://billing",
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer t"})

        with patched_httpx(
            monkeypatch,
            lambda r: _ok(
                {"active": True, "sub": "u", "aud": ["api://billing", "api://other"]}
            ),
        ):
            assert await guard.can_activate(make_ctx(req)) is True


# ---------------------------------------------------------------------------
# Caching
# ---------------------------------------------------------------------------


class TestOauth2Caching:
    async def test_cache_hit_skips_network(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            cache_seconds=60,
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer same-token"})

        with patched_httpx(
            monkeypatch, lambda r: _ok({"active": True, "sub": "u"})
        ) as seen:
            await guard.can_activate(make_ctx(req))
            await guard.can_activate(make_ctx(req))
            await guard.can_activate(make_ctx(req))

        # Three checks, one network call.
        assert len(seen) == 1

    async def test_cache_disabled_calls_every_time(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            cache_seconds=0,
        )
        guard = Guard()
        req = build_request(headers={"authorization": "Bearer same-token"})

        with patched_httpx(
            monkeypatch, lambda r: _ok({"active": True, "sub": "u"})
        ) as seen:
            await guard.can_activate(make_ctx(req))
            await guard.can_activate(make_ctx(req))

        assert len(seen) == 2

    async def test_different_tokens_dont_share_cache(self, monkeypatch):
        Guard = oauth2_introspection(
            introspection_url="https://auth.example.com/introspect",
            client_id="rs",
            client_secret="rs-secret",
            cache_seconds=60,
        )
        guard = Guard()

        with patched_httpx(
            monkeypatch, lambda r: _ok({"active": True, "sub": "u"})
        ) as seen:
            await guard.can_activate(
                make_ctx(build_request(headers={"authorization": "Bearer a"}))
            )
            await guard.can_activate(
                make_ctx(build_request(headers={"authorization": "Bearer b"}))
            )

        assert len(seen) == 2
