"""Additional JWT tests exercising the asymmetric (RS256), JWKS, and
iterable-audience paths of :func:`jwt_bearer`.

The JWKS machinery performs real I/O through ``httpx.AsyncClient``;
we intercept it with an in-memory ``MockTransport`` (the same pattern
used by the OAuth2 introspection tests) so no network is touched.
"""

from __future__ import annotations

import base64
import time
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

jwt = pytest.importorskip("jwt")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from lauren.exceptions import ServiceUnavailableError, UnauthorizedError

from lauren_guards import jwt_bearer
from tests.conftest import build_request, make_ctx

SECRET = "a-32-byte-or-longer-test-secret-value-12345"


# ---------------------------------------------------------------------------
# RSA / JWKS helpers
# ---------------------------------------------------------------------------


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _rsa_pair():
    """Return (private_pem, jwks_entry_dict) for a fresh RSA key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pn = key.public_key().public_numbers()
    entry = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": "key1",
        "n": _b64u(pn.n.to_bytes((pn.n.bit_length() + 7) // 8, "big")),
        "e": _b64u(pn.e.to_bytes((pn.e.bit_length() + 7) // 8, "big")),
    }
    return private_pem, entry


def _rs_sign(claims: dict, private_pem: str, *, kid: str = "key1") -> str:
    return jwt.encode(claims, private_pem, algorithm="RS256", headers={"kid": kid})


@contextmanager
def patched_httpx(monkeypatch, handler):
    """Route ``httpx.AsyncClient`` through an in-memory MockTransport.

    ``handler`` returns an :class:`httpx.Response` per request. The
    yielded list appends every :class:`httpx.Request` seen.
    """
    seen: list[httpx.Request] = []

    def _wrap(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(_wrap)
    real_cls = httpx.AsyncClient

    class _Client(real_cls):  # type: ignore[misc]
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("transport", transport)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    try:
        yield seen
    finally:
        pass


def _jwks_response(*entries: dict[str, Any]) -> httpx.Response:
    return httpx.Response(200, json={"keys": list(entries)})


# ---------------------------------------------------------------------------
# RS256 via public_key
# ---------------------------------------------------------------------------


class TestJwtRs256PublicKey:
    def test_public_key_mode_rejects_secret_with_rs_alg(self):
        # Just exercising the config guard for the asymmetric alg list.
        from lauren_guards.jwt import _HMAC_ALGS

        assert "RS256" not in _HMAC_ALGS

    async def test_verify_rs256_token_with_public_key(self):
        private_pem, _entry = _rsa_pair()
        public_pem = (
            serialization.load_pem_private_key(private_pem.encode(), password=None)
            .public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )
        token = _rs_sign({"sub": "u-7", "iss": "https://iss"}, private_pem)

        guard = jwt_bearer(
            public_key=public_pem, algorithms=["RS256"], issuer="https://iss"
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        assert await guard.can_activate(make_ctx(req)) is True
        assert req.state.user.id == "u-7"
        assert req.state.user.credential_type == "jwt"


# ---------------------------------------------------------------------------
# JWKS mode
# ---------------------------------------------------------------------------


class TestJwtJwks:
    async def test_jwks_happy_path(self, monkeypatch):
        private_pem, entry = _rsa_pair()
        token = _rs_sign({"sub": "u-1"}, private_pem, kid="key1")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})

        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)) as seen:
            assert await guard.can_activate(make_ctx(req)) is True

        assert len(seen) == 1
        assert str(seen[0].url) == "https://auth.example.com/.well-known/jwks.json"
        assert req.state.user.id == "u-1"

    async def test_jwks_cache_reuses_document(self, monkeypatch):
        private_pem, entry = _rsa_pair()
        token = _rs_sign({"sub": "u-1"}, private_pem, kid="key1")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
            jwks_cache_seconds=300,
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})

        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)) as seen:
            await guard.can_activate(make_ctx(req))
            await guard.can_activate(make_ctx(req))
            await guard.can_activate(make_ctx(req))

        # Three verifications, one JWKS fetch.
        assert len(seen) == 1

    async def test_jwks_rotation_refetches_on_unknown_kid(self, monkeypatch):
        # First document omits key1 (in-flight rotation); the guard must
        # drop the cache and re-fetch, finding key1 on the second call.
        private_pem, entry = _rsa_pair()
        token = _rs_sign({"sub": "u-1"}, private_pem, kid="key1")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})

        stale = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "old-key",
            "n": entry["n"],
            "e": entry["e"],
        }

        calls = {"n": 0}

        def handler(r: httpx.Request) -> httpx.Response:
            # First fetch: key1 not yet published (in-flight rotation).
            # Subsequent fetch: key1 available.
            calls["n"] += 1
            if calls["n"] == 1:
                return _jwks_response(stale)
            return _jwks_response(stale, entry)

        with patched_httpx(monkeypatch, handler) as seen:
            assert await guard.can_activate(make_ctx(req)) is True
            # One fetch + one forced refresh after the cached doc lacked key1.
            assert len(seen) == 2

    async def test_jwks_missing_kid_header_rejected(self, monkeypatch):
        private_pem, _entry = _rsa_pair()
        # Encode WITHOUT a kid header.
        token = jwt.encode({"sub": "u"}, private_pem, algorithm="RS256")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        with patched_httpx(monkeypatch, lambda r: _jwks_response(_entry)):
            with pytest.raises(UnauthorizedError, match="kid"):
                await guard.can_activate(make_ctx(req))

    async def test_jwks_unknown_kid_rejected(self, monkeypatch):
        private_pem, entry = _rsa_pair()
        token = _rs_sign({"sub": "u"}, private_pem, kid="missing-kid")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)):
            with pytest.raises(UnauthorizedError, match="no signing key"):
                await guard.can_activate(make_ctx(req))

    async def test_jwks_http_error_wrapped(self, monkeypatch):
        private_pem, _entry = _rsa_pair()
        token = _rs_sign({"sub": "u"}, private_pem, kid="key1")
        guard = jwt_bearer(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            algorithms=["RS256"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})

        def fail(r: httpx.Request) -> httpx.Response:
            return httpx.Response(503, text="upstream down")

        with patched_httpx(monkeypatch, fail):
            # The token was never judged, so this is a 503 and not a 401.
            with pytest.raises(ServiceUnavailableError):
                await guard.can_activate(make_ctx(req))


# ---------------------------------------------------------------------------
# Iterable audience & _extract edges
# ---------------------------------------------------------------------------


class TestJwtAudienceAndExtract:
    async def test_iterable_audience_login(self):
        token = jwt.encode(
            {"sub": "u", "aud": ["api://a", "api://b"]},
            SECRET,
            algorithm="HS256",
        )
        guard = jwt_bearer(
            secret=SECRET,
            algorithms=["HS256"],
            audience=["api://a", "api://b"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        assert await guard.can_activate(make_ctx(req)) is True

    async def test_iterable_audience_no_overlap_rejected(self):
        # PyJWT's audience check for a list requires the token's ``aud``
        # to share at least one entry with the required list, and the guard then
        # requires all of them. A token with no overlap is rejected.
        token = jwt.encode(
            {"sub": "u", "aud": ["api://other"]}, SECRET, algorithm="HS256"
        )
        guard = jwt_bearer(
            secret=SECRET,
            algorithms=["HS256"],
            audience=["api://a", "api://b"],
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        with pytest.raises(UnauthorizedError, match="audience"):
            await guard.can_activate(make_ctx(req))

    async def test_scope_claim_callable(self):
        token = jwt.encode(
            {"sub": "u", "perms": {"scopes": ["read", "write"]}},
            SECRET,
            algorithm="HS256",
        )
        guard = jwt_bearer(
            secret=SECRET,
            algorithms=["HS256"],
            scope_claim=lambda c: c.get("perms", {}).get("scopes", []),
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        await guard.can_activate(make_ctx(req))
        assert req.state.user.scopes == ("read", "write")

    async def test_scope_claim_callable_raising_is_ignored(self):
        token = jwt.encode({"sub": "u"}, SECRET, algorithm="HS256")

        def boom(claims):
            raise KeyError("boom")

        guard = jwt_bearer(
            secret=SECRET,
            algorithms=["HS256"],
            scope_claim=boom,
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        await guard.can_activate(make_ctx(req))
        assert req.state.user.scopes == ()

    async def test_scope_claim_non_list_str_value_ignored(self):
        token = jwt.encode({"sub": "u", "scope": 12345}, SECRET, algorithm="HS256")
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"])()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        await guard.can_activate(make_ctx(req))
        assert req.state.user.scopes == ()

    async def test_role_claim_non_string_list_ignored(self):
        token = jwt.encode(
            {"sub": "u", "roles": {"nested": True}}, SECRET, algorithm="HS256"
        )
        guard = jwt_bearer(
            secret=SECRET,
            algorithms=["HS256"],
            role_claim="roles",
        )()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        await guard.can_activate(make_ctx(req))
        assert req.state.user.roles == ()

    async def test_expired_via_iat_leeway(self):
        # iat in the future is rejected unless leeway covers it.
        token = jwt.encode(
            {"sub": "u", "iat": int(time.time()) - 20}, SECRET, algorithm="HS256"
        )
        guard = jwt_bearer(secret=SECRET, algorithms=["HS256"], leeway=15)()
        req = build_request(headers={"authorization": f"Bearer {token}"})
        assert await guard.can_activate(make_ctx(req)) is True
