"""Regression tests for defects found in the production-readiness audit.

Each test names the way the guard used to fail open, crash with a 500, or
contradict its documentation.
"""

from __future__ import annotations

import asyncio
import base64
import threading
import time

import httpx
import jwt
import pytest
from lauren.exceptions import (
    ForbiddenError,
    ServiceUnavailableError,
    UnauthorizedError,
)
from lauren.types import ClientInfo, Headers, Request, ServerInfo

from lauren_guards import (
    Argon2Hasher,
    AuthUser,
    BcryptHasher,
    InMemorySessionStore,
    Session,
    _jwks,
    api_key,
    basic_auth,
    basic_auth_challenge_handler,
    bearer_token,
    csrf,
    ip_allowlist,
    jwt_bearer,
    oauth2,
    oauth2_introspection,
    session_cookie,
    sessions,
    sign_cookie,
    verify_cookie,
)

from ..conftest import build_request, make_ctx
from .test_jwt_extra import _jwks_response, _rs_sign, _rsa_pair, patched_httpx

SECRET = "a-32-byte-or-longer-test-secret-value-12345"
JWKS_URL = "https://auth.example.com/jwks.json"


def _bearer(token: str) -> Request:
    return build_request(headers={"authorization": f"Bearer {token}"})


async def _run(guard_cls: type, request: Request) -> bool:
    return await guard_cls().can_activate(make_ctx(request))


# ---------------------------------------------------------------------------
# AuthUser
# ---------------------------------------------------------------------------


class TestAuthUserNormalisation:
    def test_string_role_is_not_matched_by_substring(self):
        user = AuthUser(id="u", roles="nonadmin")
        assert user.roles == ("nonadmin",)
        assert not user.has_role("admin")

    def test_string_scopes_are_split(self):
        user = AuthUser(id="u", scopes="read write")
        assert user.scopes == ("read", "write")
        assert not user.has_scope("rea")

    def test_other_iterables_become_tuples(self):
        assert AuthUser(id="u", roles=["a", "b"]).roles == ("a", "b")
        assert AuthUser(id="u", roles=None, scopes={"k": 1}).roles == ()


# ---------------------------------------------------------------------------
# ip_allowlist
# ---------------------------------------------------------------------------


def _forwarded(peer: str, *lines: str) -> Request:
    return Request(
        method="GET",
        path="/",
        raw_query_string=b"",
        headers=Headers([("x-forwarded-for", line) for line in lines]),
        client=ClientInfo(host=peer, port=1),
        server=ServerInfo(host="t", port=80),
    )


class TestIpAllowlistSpoofing:
    guard = ip_allowlist(allow=["10.0.0.0/8"], trusted_proxies=["192.168.0.0/16"])

    async def test_header_from_untrusted_peer_is_ignored(self):
        with pytest.raises(ForbiddenError):
            await _run(self.guard, _forwarded("203.0.113.9", "10.0.0.1"))

    async def test_client_supplied_extra_header_line_is_not_preferred(self):
        with pytest.raises(ForbiddenError):
            await _run(self.guard, _forwarded("192.168.0.1", "10.0.0.1", "203.0.113.9"))

    async def test_unparseable_hop_does_not_fall_back_to_the_proxy(self):
        guard = ip_allowlist(allow=["10.0.0.0/8"], trusted_proxies=["10.0.0.0/8"])
        with pytest.raises(ForbiddenError, match="not determinable"):
            await _run(guard, _forwarded("10.0.0.1", "unknown"))

    @pytest.mark.parametrize(
        "entry", ["10.0.0.7:5123", "::ffff:10.0.0.7", "[::ffff:10.0.0.7]:80"]
    )
    async def test_proxy_address_notations(self, entry):
        assert await _run(self.guard, _forwarded("192.168.0.1", entry))

    async def test_mapped_ipv4_peer(self):
        assert await _run(self.guard, build_request(client_host="::ffff:10.1.2.3"))

    async def test_denial_does_not_reveal_the_allowlist(self):
        with pytest.raises(ForbiddenError) as info:
            await _run(self.guard, build_request(client_host="203.0.113.9"))
        assert "10.0.0.0" not in str(info.value.to_payload())


# ---------------------------------------------------------------------------
# Inputs any client can send that used to answer 500
# ---------------------------------------------------------------------------


class TestNonAsciiInput:
    async def test_csrf(self):
        request = build_request(
            "POST",
            headers={"x-csrf-token": "caf\xe9"},
            cookies={"lauren_csrf": "caf\xe8"},
        )
        with pytest.raises(ForbiddenError, match="mismatch"):
            await _run(csrf(), request)

    def test_verify_cookie(self):
        assert verify_cookie("id.\xe9", secret=SECRET) is None
        assert verify_cookie("\xe9.sig", secret=SECRET) is None
        assert (
            verify_cookie(sign_cookie("\xe9", secret=SECRET), secret=SECRET) == "\xe9"
        )

    async def test_basic(self):
        request = build_request(headers={"authorization": "Basic \xe9\xe9\xe9\xe9"})
        with pytest.raises(UnauthorizedError, match="malformed"):
            await _run(basic_auth(verify=lambda u, p: None), request)


# ---------------------------------------------------------------------------
# Verifiers
# ---------------------------------------------------------------------------


class TestVerifiers:
    async def test_sync_basic_verifier_runs_off_the_event_loop(self):
        seen: list[int] = []

        def verify(username: str, password: str) -> AuthUser:
            seen.append(threading.get_ident())
            return AuthUser(id=username)

        token = base64.b64encode(b"a:b").decode()
        await _run(
            basic_auth(verify=verify),
            build_request(headers={"authorization": f"Basic {token}"}),
        )
        assert seen and seen[0] != threading.get_ident()

    async def test_sync_callable_returning_an_awaitable(self):
        async def lookup(token: str) -> AuthUser:
            return AuthUser(id=token)

        request = _bearer("t")
        assert await _run(bearer_token(verify=lambda t: lookup(t)), request)
        assert request.state.user.id == "t"

    async def test_verifier_failure_is_logged(self, caplog):
        def verify(token: str) -> AuthUser:
            raise RuntimeError("db down")

        with pytest.raises(UnauthorizedError):
            await _run(bearer_token(verify=verify), _bearer("secret-token"))
        assert "db down" in caplog.text
        assert "secret-token" not in caplog.text

    async def test_blank_api_key_header_falls_through_to_query(self):
        guard = api_key(verify=lambda k: AuthUser(id=k), locations=("header", "query"))
        request = build_request(
            headers={"x-api-key": "  "}, raw_query_string=b"api_key=k1"
        )
        assert await _run(guard, request)
        assert request.state.user.id == "k1"


def _raises(error: Exception):
    def verify(*args: object) -> AuthUser:
        raise error

    return verify


async def _verifier_guard(kind: str, verify) -> tuple[type, Request]:
    """A guard using ``verify`` and a request whose credential reaches it."""
    if kind == "bearer":
        return bearer_token(verify=verify), _bearer("t")
    if kind == "api_key":
        return api_key(verify=verify), build_request(headers={"x-api-key": "k"})
    if kind == "basic":
        token = base64.b64encode(b"a:b").decode()
        request = build_request(headers={"authorization": f"Basic {token}"})
        return basic_auth(verify=verify), request
    store = InMemorySessionStore()
    cookie = sign_cookie((await store.create(user_id="u")).id, secret=SECRET)
    return (
        session_cookie(store=store, secret=SECRET, user_builder=verify),
        build_request(cookies={"lauren_session": cookie}),
    )


@pytest.mark.parametrize("kind", ["bearer", "api_key", "basic", "session"])
class TestVerifierOutcomesFailClosed:
    @pytest.mark.parametrize("result", [None, True, {"id": "u"}, "u"])
    async def test_only_an_auth_user_is_accepted(self, kind, result):
        guard, request = await _verifier_guard(kind, lambda *args: result)
        with pytest.raises(UnauthorizedError):
            await _run(guard, request)
        assert request.state.get("user") is None

    async def test_exception_is_a_401_without_its_message(self, kind):
        verify = _raises(RuntimeError("dsn=secret"))
        guard, request = await _verifier_guard(kind, verify)
        with pytest.raises(UnauthorizedError) as info:
            await _run(guard, request)
        assert "dsn" not in str(info.value.to_payload())

    async def test_explicit_unauthorized_error_passes_through(self, kind):
        error = UnauthorizedError("account locked")
        guard, request = await _verifier_guard(kind, _raises(error))
        with pytest.raises(UnauthorizedError) as info:
            await _run(guard, request)
        assert info.value is error


# ---------------------------------------------------------------------------
# WWW-Authenticate
# ---------------------------------------------------------------------------


class TestChallenges:
    async def test_bearer_challenge(self):
        guard = bearer_token(verify=lambda t: None, realm='My "API"')
        with pytest.raises(UnauthorizedError) as info:
            await _run(guard, build_request())
        assert info.value.headers == (
            ("www-authenticate", 'Bearer realm="My \\"API\\""'),
        )

    async def test_jwt_challenge_names_the_error_only_for_a_presented_token(self):
        guard = jwt_bearer(secret=SECRET)
        with pytest.raises(UnauthorizedError) as missing:
            await _run(guard, build_request())
        with pytest.raises(UnauthorizedError) as bad:
            await _run(guard, _bearer("nope"))
        assert "error=" not in missing.value.headers[0][1]
        assert 'error="invalid_token"' in bad.value.headers[0][1]

    @pytest.mark.parametrize("realm", ["a\r\nx: y", "a\x00"])
    def test_control_characters_in_realm_are_rejected(self, realm):
        with pytest.raises(ValueError, match="control"):
            bearer_token(verify=lambda t: None, realm=realm)
        with pytest.raises(ValueError, match="control"):
            basic_auth(verify=lambda u, p: None, realm=realm)

    async def test_basic_handler_escapes_and_keeps_other_challenges(self):
        request = build_request()
        request.state.set("_lauren_guards_basic_realm", 'a"b')
        exc = UnauthorizedError("x", challenge='Bearer realm="api"')
        response = await basic_auth_challenge_handler().catch(exc, request)
        assert response.headers.getall("www-authenticate") == [
            'Basic realm="a\\"b", charset="UTF-8"',
            'Bearer realm="api"',
        ]


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------


class TestJwtConfiguration:
    def test_empty_secret(self):
        with pytest.raises(ValueError, match="empty"):
            jwt_bearer(secret="")

    def test_public_key_with_hmac_algorithm(self):
        with pytest.raises(ValueError, match="HMAC"):
            jwt_bearer(public_key="pem")
        with pytest.raises(ValueError, match="HMAC"):
            jwt_bearer(public_key="pem", algorithms=["RS256", "HS256"])

    def test_unusable_public_key(self):
        with pytest.raises(ValueError, match="not usable"):
            jwt_bearer(public_key="not a pem", algorithms=["RS256"])

    @pytest.mark.parametrize("algorithms", [["none"], ["RS256", "None"], []])
    def test_unsigned_or_missing_algorithms(self, algorithms):
        with pytest.raises(ValueError, match=r"algorithm|unsigned"):
            jwt_bearer(jwks_url=JWKS_URL, algorithms=algorithms)

    def test_empty_audience(self):
        with pytest.raises(ValueError, match="audience"):
            jwt_bearer(secret=SECRET, audience=[])

    def test_jwks_with_hmac_only_warns(self):
        with pytest.warns(UserWarning, match="RS256"):
            jwt_bearer(jwks_url=JWKS_URL)


class TestJwtClaims:
    async def test_every_listed_audience_is_required(self):
        guard = jwt_bearer(secret=SECRET, audience=["a", "b"])
        with pytest.raises(UnauthorizedError, match="audience"):
            await _run(guard, _bearer(jwt.encode({"sub": "u", "aud": "a"}, SECRET)))

    async def test_required_claims(self):
        guard = jwt_bearer(secret=SECRET, required_claims="exp")
        with pytest.raises(UnauthorizedError, match="invalid token"):
            await _run(guard, _bearer(jwt.encode({"sub": "u"}, SECRET)))
        claims = {"sub": "u", "exp": int(time.time()) + 60}
        assert await _run(guard, _bearer(jwt.encode(claims, SECRET)))

    async def test_string_role_with_spaces_is_one_role(self):
        request = _bearer(jwt.encode({"sub": "u", "role": "not admin"}, SECRET))
        await _run(jwt_bearer(secret=SECRET, role_claim="role"), request)
        assert request.state.user.roles == ("not admin",)

    async def test_callable_may_return_any_iterable(self):
        request = _bearer(jwt.encode({"sub": "u"}, SECRET))
        guard = jwt_bearer(secret=SECRET, role_claim=lambda c: (r for r in ["ops"]))
        await _run(guard, request)
        assert request.state.user.roles == ("ops",)

    async def test_critical_header_is_rejected(self):
        token = jwt.encode({"sub": "u"}, SECRET, headers={"crit": ["x"], "x": 1})
        # Recent PyJWT refuses it while reading the header, older ones do not.
        with pytest.raises(UnauthorizedError):
            await _run(jwt_bearer(secret=SECRET), _bearer(token))

    async def test_alg_none_is_rejected(self):
        token = jwt.encode({"sub": "u"}, None, algorithm="none")
        with pytest.raises(UnauthorizedError):
            await _run(jwt_bearer(secret=SECRET), _bearer(token))


class TestJwks:
    async def test_key_restricted_to_an_algorithm_not_accepted(self, monkeypatch):
        pem, entry = _rsa_pair()
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS512"])
        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)):
            with pytest.raises(UnauthorizedError, match="accepted algorithm"):
                await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem)))

    async def test_document_without_usable_keys_is_reported(self, monkeypatch, caplog):
        pem, _ = _rsa_pair()
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        with patched_httpx(monkeypatch, lambda r: _jwks_response()):
            with pytest.raises(UnauthorizedError):
                await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem)))
        assert "no usable signing key" in caplog.text

    async def test_unusable_and_encryption_keys_are_skipped(self, monkeypatch):
        pem, entry = _rsa_pair()
        entries = [
            {**entry, "kid": "enc", "use": "enc", "alg": "RSA-OAEP"},
            {"kid": "future", "kty": "XYZ"},
            {**entry, "kid": "sign-only", "key_ops": ["sign"]},
            "garbage",
            entry,
        ]
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        with patched_httpx(monkeypatch, lambda r: _jwks_response(*entries)):
            assert await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem)))
            for kid in ("enc", "future", "sign-only"):
                with pytest.raises(UnauthorizedError, match="no signing key"):
                    await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem, kid=kid)))

    async def test_public_key_cannot_verify_an_hmac_token(self, monkeypatch):
        _, entry = _rsa_pair()
        del entry["alg"]
        forged = jwt.encode({"sub": "root"}, SECRET, headers={"kid": "key1"})
        for algorithms in (["RS256", "HS256"], ["HS256", "HS512"]):
            with pytest.warns() if algorithms[0] == "HS256" else _nothing():
                guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=algorithms)
            with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)):
                with pytest.raises(UnauthorizedError):
                    await _run(guard, _bearer(forged))

    async def test_unknown_kids_cannot_flood_the_issuer(self, monkeypatch):
        pem, entry = _rsa_pair()
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)) as seen:
            for n in range(10):
                with pytest.raises(UnauthorizedError):
                    await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem, kid=f"k{n}")))
        assert len(seen) == 2  # initial load plus one forced refresh

    async def test_failed_refresh_keeps_serving_known_keys(self, monkeypatch):
        pem, entry = _rsa_pair()
        answers = [_jwks_response(entry)]
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        good = _rs_sign({"sub": "u"}, pem)

        def handler(request: httpx.Request) -> httpx.Response:
            return answers.pop() if answers else httpx.Response(500)

        with patched_httpx(monkeypatch, handler):
            assert await _run(guard, _bearer(good))
            with pytest.raises(UnauthorizedError):
                await _run(guard, _bearer(_rs_sign({"sub": "u"}, pem, kid="other")))
            assert await _run(guard, _bearer(good))

    async def test_expired_document_survives_an_outage_for_a_while(self, monkeypatch):
        _pem, entry = _rsa_pair()
        clock = [1000.0]
        monkeypatch.setattr(_jwks.time, "monotonic", lambda: clock[0])
        cache = _jwks.JwksCache(JWKS_URL, ttl=10)
        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)):
            assert await cache.get("key1")
        with patched_httpx(monkeypatch, lambda r: httpx.Response(500)):
            clock[0] += 60
            assert await cache.get("key1")
            clock[0] += _jwks.STALE_GRACE
            with pytest.raises(ServiceUnavailableError):
                await cache.get("key1")

    @pytest.mark.parametrize("body", [b"<html>", b"[]", b'{"keys": 1}'])
    async def test_unavailable_issuer_is_503_and_contacted_once(
        self, monkeypatch, body
    ):
        pem, _ = _rsa_pair()
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        token = _rs_sign({"sub": "u"}, pem)
        response = lambda r: httpx.Response(200, content=body)  # noqa: E731
        with patched_httpx(monkeypatch, response) as seen:
            for _ in range(3):
                with pytest.raises(ServiceUnavailableError):
                    await _run(guard, _bearer(token))
        assert len(seen) == 1

    async def test_concurrent_requests_share_one_fetch(self, monkeypatch):
        pem, entry = _rsa_pair()
        guard = jwt_bearer(jwks_url=JWKS_URL, algorithms=["RS256"])
        token = _rs_sign({"sub": "u"}, pem)
        with patched_httpx(monkeypatch, lambda r: _jwks_response(entry)) as seen:
            await asyncio.gather(*(_run(guard, _bearer(token)) for _ in range(5)))
        assert len(seen) == 1


class _nothing:
    def __enter__(self) -> None: ...
    def __exit__(self, *exc: object) -> None: ...


# ---------------------------------------------------------------------------
# OAuth2 introspection
# ---------------------------------------------------------------------------


def _introspection(**kwargs) -> type:
    return oauth2_introspection(
        introspection_url="https://auth.example.com/introspect",
        client_id="rs",
        client_secret="s",
        **kwargs,
    )


class TestIntrospection:
    @pytest.mark.parametrize("active", ["false", "true", 1])
    async def test_active_must_be_true(self, monkeypatch, active):
        answer = httpx.Response(200, json={"active": active, "sub": "u"})
        with patched_httpx(monkeypatch, lambda r: answer):
            with pytest.raises(UnauthorizedError, match="not active"):
                await _run(_introspection(), _bearer("t"))

    async def test_cache_does_not_outlive_the_token(self, monkeypatch):
        payload = {"active": True, "sub": "u", "exp": time.time() - 1}
        guard = _introspection(cache_seconds=60)
        with patched_httpx(
            monkeypatch, lambda r: httpx.Response(200, json=payload)
        ) as seen:
            await _run(guard, _bearer("t"))
            await _run(guard, _bearer("t"))
        assert len(seen) == 2

    async def test_rejected_tokens_do_not_evict_active_ones(self, monkeypatch):
        monkeypatch.setattr(oauth2, "_CACHE_LIMIT", 3)
        guard = _introspection()

        def handler(request: httpx.Request) -> httpx.Response:
            good = request.content == b"token=good"
            return httpx.Response(200, json={"active": good, "sub": "u"})

        with patched_httpx(monkeypatch, handler) as seen:
            await _run(guard, _bearer("good"))
            for n in range(6):
                with pytest.raises(UnauthorizedError):
                    await _run(guard, _bearer(f"bad{n}"))
            await _run(guard, _bearer("good"))
        assert len(seen) == 7

    def test_cache_is_bounded(self, monkeypatch):
        monkeypatch.setattr(oauth2, "_CACHE_LIMIT", 2)
        cache: dict = {}
        for name in ("a", "b", "c"):
            oauth2._remember(cache, name, (0.0, {}))
        assert list(cache) == ["b", "c"]

    async def test_claims_are_not_shared_between_requests(self, monkeypatch):
        payload = {"active": True, "sub": "u", "groups": ["a"]}
        guard = _introspection()
        first, second = _bearer("t"), _bearer("t")
        with patched_httpx(monkeypatch, lambda r: httpx.Response(200, json=payload)):
            await _run(guard, first)
            first.state.user.claims["groups"].append("admin")
            await _run(guard, second)
        assert second.state.user.claims["groups"] == ["a"]

    def test_configuration(self):
        with pytest.raises(ValueError, match="audience"):
            _introspection(audience=[])
        with pytest.raises(ValueError, match="client_secret"):
            oauth2_introspection(
                introspection_url="https://a", client_id="c", client_secret=""
            )


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


class TestSessions:
    def test_empty_secret_is_rejected(self):
        with pytest.raises(ValueError, match="empty"):
            session_cookie(store=InMemorySessionStore(), secret="")
        with pytest.raises(ValueError, match="empty"):
            sign_cookie("id", secret=b"")
        with pytest.raises(ValueError, match="empty"):
            verify_cookie("id.sig", secret="")

    async def test_guard_enforces_expiry_reported_by_the_store(self):
        class Store(InMemorySessionStore):
            async def get(self, session_id: str) -> Session | None:
                return Session(id=session_id, user_id="u", expires_at=time.time() - 1)

        cookie = sign_cookie("sid", secret=SECRET)
        with pytest.raises(UnauthorizedError, match="expired"):
            await _run(
                session_cookie(store=Store(), secret=SECRET),
                build_request(cookies={"lauren_session": cookie}),
            )

    async def test_abandoned_sessions_are_swept(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(sessions.time, "time", lambda: clock[0])
        store = InMemorySessionStore()
        for _ in range(20):
            await store.create(user_id="u", ttl_seconds=10)
        clock[0] += sessions._SWEEP_INTERVAL + 1
        await store.create(user_id="u", ttl_seconds=10)
        assert len(store._sessions) == 1

    async def test_string_role_in_session_data(self):
        store = InMemorySessionStore()
        sess = await store.create(user_id="u", data={"roles": "admin"})
        request = build_request(
            cookies={"lauren_session": sign_cookie(sess.id, secret=SECRET)}
        )
        await _run(session_cookie(store=store, secret=SECRET), request)
        assert request.state.user.roles == ("admin",)


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------


class TestBcryptLimit:
    def test_hash_refuses_more_than_72_bytes(self):
        with pytest.raises(ValueError, match="72"):
            BcryptHasher(rounds=4).hash("x" * 73)

    def test_verify_accepts_hashes_of_truncated_passwords(self):
        hasher = BcryptHasher(rounds=4)
        assert hasher.verify("x" * 100, hasher.hash("x" * 72))


# ---------------------------------------------------------------------------
# Outages are not bad credentials
# ---------------------------------------------------------------------------


def _refuse(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("refused", request=request)


class TestOutages:
    @pytest.mark.parametrize(
        "answer",
        [
            _refuse,
            lambda r: httpx.Response(401),
            lambda r: httpx.Response(200, text="<html>"),
        ],
        ids=["unreachable", "our-credentials-refused", "not-json"],
    )
    async def test_introspection_without_a_verdict_is_503(self, monkeypatch, answer):
        guard = _introspection()
        with patched_httpx(monkeypatch, answer), pytest.raises(ServiceUnavailableError):
            await _run(guard, _bearer("t"))

    async def test_outage_is_not_cached_as_a_rejection(self, monkeypatch):
        guard = _introspection()
        with (
            patched_httpx(monkeypatch, _refuse),
            pytest.raises(ServiceUnavailableError),
        ):
            await _run(guard, _bearer("t"))
        body = {"active": True, "sub": "u"}
        with patched_httpx(monkeypatch, lambda r: httpx.Response(200, json=body)):
            assert await _run(guard, _bearer("t"))

    async def test_token_that_cannot_be_sent_is_401(self, monkeypatch):
        with (
            patched_httpx(monkeypatch, lambda r: httpx.Response(500)),
            pytest.raises(UnauthorizedError),
        ):
            await _run(_introspection(), _bearer("\ud800"))

    async def test_failing_session_store_is_503(self):
        class Store(InMemorySessionStore):
            async def get(self, session_id: str) -> Session | None:
                raise ConnectionError("redis is down")

        request = build_request(
            cookies={"lauren_session": sign_cookie("id", secret=SECRET)}
        )
        with pytest.raises(ServiceUnavailableError):
            await _run(session_cookie(store=Store(), secret=SECRET), request)

    async def test_http_error_of_the_session_store_passes_through(self):
        class Store(InMemorySessionStore):
            async def get(self, session_id: str) -> Session | None:
                raise ForbiddenError("suspended")

        request = build_request(
            cookies={"lauren_session": sign_cookie("id", secret=SECRET)}
        )
        with pytest.raises(ForbiddenError):
            await _run(session_cookie(store=Store(), secret=SECRET), request)


# ---------------------------------------------------------------------------
# Rotation of secrets and password settings
# ---------------------------------------------------------------------------


class TestRotation:
    def test_first_secret_signs_and_all_verify(self):
        old = sign_cookie("id", secret="old")
        assert verify_cookie(old, secret=["new", b"old"]) == "id"
        assert verify_cookie(old, secret=["new"]) is None
        assert sign_cookie("id", secret=["new", "old"]) == sign_cookie(
            "id", secret="new"
        )

    async def test_guard_accepts_a_cookie_signed_with_the_retired_secret(self):
        store = InMemorySessionStore()
        cookie = sign_cookie((await store.create(user_id="u")).id, secret="old")
        request = build_request(cookies={"lauren_session": cookie})
        assert await _run(session_cookie(store=store, secret=["new", "old"]), request)
        with pytest.raises(UnauthorizedError):
            await _run(session_cookie(store=store, secret=["new"]), request)

    @pytest.mark.parametrize("secret", [[], ["good", ""], ["", "good"]])
    def test_an_empty_secret_in_the_list_is_refused(self, secret):
        with pytest.raises(ValueError, match="must not be empty"):
            session_cookie(store=InMemorySessionStore(), secret=secret)

    def test_bcrypt_needs_rehash(self):
        stored = BcryptHasher(rounds=4).hash("pw")
        assert not BcryptHasher(rounds=4).needs_rehash(stored)
        assert BcryptHasher(rounds=5).needs_rehash(stored)
        assert BcryptHasher(rounds=4).needs_rehash("$argon2id$v=19$m=8,t=1,p=1$a$b")
        assert BcryptHasher(rounds=4).needs_rehash("garbage")

    def test_argon2_needs_rehash(self):
        weak = Argon2Hasher(time_cost=1, memory_cost=8)
        stored = weak.hash("pw")
        assert not weak.needs_rehash(stored)
        assert Argon2Hasher().needs_rehash(stored)
        assert weak.needs_rehash("$2b$04$garbage")

    def test_argon2_verify_returns_false_for_an_undecodable_hash(self):
        hasher = Argon2Hasher(time_cost=1, memory_cost=8)
        assert not hasher.verify("pw", "$argon2id$v=19$m=8,t=1,p=1$!!$!!")
