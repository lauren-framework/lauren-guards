"""``@public`` and WebSocket behaviour through a real Lauren application."""

from __future__ import annotations

import pytest
from lauren import (
    LaurenFactory,
    WebSocket,
    controller,
    get,
    module,
    on_connect,
    post,
    use_guards,
    ws_controller,
)
from lauren.testing import TestClient

from lauren_guards import (
    AuthUser,
    InMemorySessionStore,
    api_key,
    bearer_token,
    csrf,
    get_user,
    ip_allowlist,
    origin_allowlist,
    public,
    require_authenticated,
    require_roles,
    session_cookie,
    sign_cookie,
)

SECRET = "a-32-byte-or-longer-test-secret-value-12345"


def _verify(token: str) -> AuthUser | None:
    return AuthUser(id="u", roles=("user",)) if token == "good" else None


Bearer = bearer_token(verify=_verify)
AdminOnly = require_roles("admin")


@use_guards(Bearer, AdminOnly)
@controller("/mixed")
class MixedController:
    @get("/open")
    @public
    async def open(self) -> dict:
        return {"ok": True}

    @get("/closed")
    async def closed(self) -> dict:
        return {"ok": True}

    @get("/contradiction")
    @public
    @use_guards(require_authenticated())
    async def contradiction(self) -> dict:
        return {"ok": True}


@public
@controller("/open-controller")
class PublicController:
    @get("/open")
    async def open(self) -> dict:
        return {"ok": True}

    @get("/guarded")
    @use_guards(Bearer)
    async def guarded(self) -> dict:
        return {"ok": True}


@public
@use_guards(Bearer)
@controller("/same-level")
class SameLevelController:
    @get("/")
    async def index(self) -> dict:
        return {"ok": True}


@use_guards(csrf())
@controller("/csrf")
class CsrfController:
    @post("/")
    @public
    async def index(self) -> dict:
        return {"ok": True}


@module(
    controllers=[
        MixedController,
        PublicController,
        SameLevelController,
        CsrfController,
    ]
)
class HttpModule:
    pass


class TestPublic:
    @pytest.fixture
    def client(self):
        return TestClient(LaurenFactory.create(HttpModule))

    def test_public_handler_skips_inherited_guards(self, client):
        assert client.get("/mixed/open").status_code == 200

    def test_siblings_stay_protected(self, client):
        response = client.get("/mixed/closed")
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == 'Bearer realm="lauren"'
        headers = {"authorization": "Bearer good"}
        assert client.get("/mixed/closed", headers=headers).status_code == 403

    def test_guards_on_the_same_level_still_run(self, client):
        assert client.get("/mixed/contradiction").status_code == 401
        assert client.get("/same-level/").status_code == 401

    def test_public_controller_does_not_open_a_guarded_handler(self, client):
        assert client.get("/open-controller/open").status_code == 200
        assert client.get("/open-controller/guarded").status_code == 401

    def test_public_does_not_lift_csrf(self, client):
        assert client.post("/csrf/").status_code == 403

    def test_public_lifts_a_global_guard(self):
        client = TestClient(LaurenFactory.create(HttpModule, global_guards=[Bearer]))
        assert client.get("/open-controller/open").status_code == 200
        assert client.get("/mixed/open").status_code == 200


def _gateway_client(guard: type) -> TestClient:
    @use_guards(guard)
    @ws_controller("/ws")
    class Gateway:
        @on_connect
        async def connect(self, ws: WebSocket) -> None:
            await ws.accept()
            user = get_user(ws)
            await ws.send_json({"user": user.id if user else None})

    @module(controllers=[Gateway])
    class AppModule:
        pass

    return TestClient(LaurenFactory.create(AppModule))


def _connect(client: TestClient, path: str = "/ws", **headers: str) -> object:
    with client.websocket_connect(path, headers=headers) as ws:
        return ws.receive_json()["user"]


class TestWebSocket:
    def test_bearer(self):
        client = _gateway_client(Bearer)
        assert _connect(client, authorization="Bearer good") == "u"
        with pytest.raises(Exception, match=r"1008|closed|reject|denied"):
            _connect(client, authorization="Bearer bad")

    @pytest.mark.parametrize("location", ["query", "cookie"])
    def test_api_key(self, location):
        client = _gateway_client(api_key(verify=_verify, locations=[location]))
        if location == "query":
            assert _connect(client, "/ws?x=1&api_key=good") == "u"
        else:
            assert _connect(client, cookie="api_key=good") == "u"

    async def _signed(self, store: InMemorySessionStore) -> str:
        return sign_cookie((await store.create(user_id="s")).id, secret=SECRET)

    async def test_session_cookie_guard_reads_the_upgrade_request(self):
        from types import SimpleNamespace

        from lauren.reflect import WsConnectionContext
        from lauren.types import Headers, State

        store = InMemorySessionStore()
        cookie = await self._signed(store)
        request = SimpleNamespace(
            headers=Headers([("cookie", f"a; lauren_session={cookie}")]),
            state=State(),
        )
        guard = session_cookie(store=store, secret=SECRET)()
        context = WsConnectionContext(request=request, connection=None)
        assert await guard.can_activate(context)
        assert request.state.user.id == "s"

    def test_origin_allowlist(self):
        client = _gateway_client(origin_allowlist(allow=["https://app.example.com"]))
        assert _connect(client, origin="https://app.example.com") is None
        for headers in ({"origin": "https://evil.example"}, {}):
            with pytest.raises(Exception, match=r"1008|closed|reject|denied"):
                _connect(client, **headers)

    def test_ip_allowlist(self):
        assert _connect(_gateway_client(ip_allowlist(allow=["127.0.0.1"]))) is None
