<p align="center">
  <img src="https://raw.githubusercontent.com/lauren-framework/lauren-assets/refs/heads/main/framework/lauren-logo-only.png" width=40%></img>
</p>
<div align="center">
  <h1><i>lauren-guards</i></h1>
</div>
<p align="center">
    <em>lauren-guards: authentication and authorization guards for the <a href="https://lauren-py.dev">lauren</a> web framework &mdash; Basic, Bearer, JWT, OAuth 2.0 introspection, API keys, sessions, roles, scopes, CSRF, IP and Origin allowlists.</em>
</p>
<p align="center">
<a href="https://github.com/lauren-framework/lauren-guards/actions/workflows/ci.yml?query=branch%3Amain">
    <img src="https://github.com/lauren-framework/lauren-guards/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI">
</a>
<a href="https://pypi.org/project/lauren-guards">
    <img src="https://img.shields.io/pypi/v/lauren-guards?color=%2334D058&label=pypi%20package" alt="Package version">
</a>
<a href="https://pypi.org/project/lauren-guards">
    <img src="https://img.shields.io/pypi/pyversions/lauren-guards.svg?color=%2334D058" alt="Supported Python versions">
</a>
<a href="https://github.com/lauren-framework/lauren-guards/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/lauren-framework/lauren-guards.svg?color=%2334D058" alt="License">
</a>
<a href="https://github.com/astral-sh/ruff">
    <img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff">
</a>
</p>

---

**Documentation**: <a href="https://lauren-framework.github.io/lauren-guards/" target="_blank">https://lauren-framework.github.io/lauren-guards/</a>

**Source Code**: <a href="https://github.com/lauren-framework/lauren-guards" target="_blank">https://github.com/lauren-framework/lauren-guards</a>

---

## For AI Agents & Coding Assistants

| Resource | What it contains |
|---|---|
| [`llms.txt`](https://raw.githubusercontent.com/lauren-framework/lauren-guards/main/llms.txt) | Overview and link map: start here |
| [`llms-full.txt`](https://raw.githubusercontent.com/lauren-framework/lauren-guards/main/llms-full.txt) | Every public name, its signature and its failure modes |
| [`AGENTS.md`](https://github.com/lauren-framework/lauren-guards/blob/main/AGENTS.md) | Rules and invariants for changing this repository |
| [`CLAUDE.md`](https://github.com/lauren-framework/lauren-guards/blob/main/CLAUDE.md) | Claude Code companion to `AGENTS.md` |
| [`skills/`](https://github.com/lauren-framework/lauren-guards/tree/main/skills/) | Skill guide for protecting a Lauren application |

---

Every guard is a factory: call it with your configuration, pass the class it returns to
`@use_guards(...)`. The package is built on these rules:

* **Fail closed.** A missing, malformed or rejected credential is a 401, one that could not be
  checked because of an outage is a 503; an unusable
  configuration (empty secret, wrong key type) fails when the factory is called.
* **You own the lookup.** Guards parse and verify the transport; your `verify` callable
  decides who the caller is.
* **One principal.** Every authentication guard writes the same `AuthUser` to
  `request.state.user`, so authorization does not depend on how the caller logged in.
* **Bounded by design.** Token caches, key refreshes and expired sessions are capped, because
  unauthenticated clients can reach all of them.

## Features

* **Six authentication guards**: HTTP Basic, Bearer, API key, JWT (HMAC, RSA, EC; static key
  or JWKS with rotation), OAuth 2.0 introspection (RFC 7662), signed session cookie.
* **Three authorization guards**: `require_authenticated`, `require_roles`, `require_scopes`.
* **Three cross-cutting guards**: `csrf` (double-submit cookie), `ip_allowlist` (CIDR ranges,
  `X-Forwarded-For` only from proxies you trust) and `origin_allowlist` (which websites may open
  your WebSockets).
* **HTTP and WebSocket**: the same guard class protects a controller or a gateway.
* **Password hashing**: `BcryptHasher` and `Argon2Hasher` behind one `PasswordHasher` protocol.
* **Sessions**: `InMemorySessionStore` plus a three-method `SessionStore` protocol for Redis or
  a database.
* **Typed**: ships `py.typed`.

## Requirements

Python 3.11 to 3.15 and [lauren](https://pypi.org/project/lauren) 1.12.0 or newer.

## Installation

```console
$ pip install lauren-guards          # or: uv add lauren-guards
$ pip install "lauren-guards[jwt]"     # PyJWT + cryptography, for jwt_bearer
$ pip install "lauren-guards[http]"    # httpx, for oauth2_introspection and jwks_url=
$ pip install "lauren-guards[bcrypt]"  # BcryptHasher
$ pip install "lauren-guards[argon2]"  # Argon2Hasher
$ pip install "lauren-guards[all]"     # everything
```

## Quick start

Save this as `main.py`:

```python
from lauren import LaurenFactory, Request, controller, get, module, post, use_guards
from lauren_guards import AuthUser, bearer_token, public, require_roles, require_scopes


async def verify_token(token: str) -> AuthUser | None:
    # Replace with a database or cache lookup.
    if token == "good-token":
        return AuthUser(
            id="u-42", roles=("user",), scopes=("items.read", "items.write")
        )
    return None


@use_guards(bearer_token(verify=verify_token))
@controller("/items")
class ItemController:
    @get("/")
    @use_guards(require_scopes("items.read"))
    async def list_items(self, request: Request) -> dict:
        return {"items": [], "owner": request.state.user.id}

    @post("/")
    @use_guards(require_scopes("items.write"))
    async def create_item(self) -> dict:
        return {"created": True}

    @get("/admin")
    @use_guards(require_roles("admin"))
    async def admin_view(self) -> dict:
        return {"access": "granted"}

    @get("/status")
    @public  # lifts the controller's bearer guard
    async def status(self) -> dict:
        return {"status": "ok"}


@module(controllers=[ItemController])
class AppModule:
    pass


app = LaurenFactory.create(AppModule)
```

Run it with any ASGI server (`uvicorn main:app`) and try it:

```console
$ curl http://127.0.0.1:8000/items/status
{"status":"ok"}

$ curl -i http://127.0.0.1:8000/items/
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer realm="lauren"

{"error":{"code":"unauthorized","message":"authentication required","detail":{"realm":"lauren"}}}

$ curl http://127.0.0.1:8000/items/ -H "Authorization: Bearer good-token"
{"items":[],"owner":"u-42"}

$ curl -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/items/admin -H "Authorization: Bearer good-token"
403
```

## Guard catalog

| Guard | Use when | Extra |
|---|---|---|
| `bearer_token` | You issue opaque tokens and look them up yourself. | |
| `basic_auth` | A small admin area behind username and password. | |
| `api_key` | Service-to-service keys in a header, query parameter or cookie. | |
| `jwt_bearer` | An identity provider issues JWTs. | `[jwt]`, `[http]` for JWKS |
| `oauth2_introspection` | An authorization server issues opaque tokens. | `[http]` |
| `session_cookie` | Browser sessions backed by a `SessionStore`. | |
| `require_authenticated` | A handler needs somebody logged in. | |
| `require_roles` | Role checks: any of the listed roles, or all with `require_all=True`. | |
| `require_scopes` | Scope checks: all listed scopes, or any with `require_all=False`. | |
| `csrf` | State-changing routes behind cookie authentication. | |
| `ip_allowlist` | Routes reachable only from known networks. | |
| `origin_allowlist` | WebSocket gateways authenticated by cookie. | |

Guards run in the order they are listed, controller guards before handler guards, so put
authentication before authorization.

## JWT

```python
from lauren_guards import jwt_bearer

# An identity provider with a JWKS endpoint (Auth0, Cognito, Keycloak, ...).
ProviderGuard = jwt_bearer(
    jwks_url="https://example.auth0.com/.well-known/jwks.json",
    algorithms=["RS256"],
    issuer="https://example.auth0.com/",
    audience="https://api.example.com",
    required_claims=["exp"],
    role_claim=lambda claims: claims.get("realm_access", {}).get("roles", []),
)

# A secret shared with the issuer: at least 32 random bytes for HS256.
SharedSecretGuard = jwt_bearer(
    secret="replace-with-at-least-32-random-bytes", algorithms=["HS256"]
)
```

Pass exactly one of `secret=`, `public_key=` and `jwks_url=`. `exp` is checked when present;
`required_claims=["exp"]` also rejects tokens that never expire. With several audiences the
token must carry all of them.

## HTTP Basic

```python
import asyncio

from lauren_guards import BcryptHasher, basic_auth, basic_auth_challenge_handler

hasher = BcryptHasher()
USERS = {"alice": hasher.hash("wonderland")}
# Checked for unknown users, so response time does not reveal who exists.
DUMMY_HASH = hasher.hash("not-a-real-password")


async def verify_password(username: str, password: str) -> AuthUser | None:
    stored = USERS.get(username)
    # Hashing is slow on purpose: keep it off the event loop.
    matches = await asyncio.to_thread(hasher.verify, password, stored or DUMMY_HASH)
    if stored is None or not matches:
        return None
    return AuthUser(id=username, credential_type="basic")


AdminGuard = basic_auth(verify=verify_password, realm="Admin")

app = LaurenFactory.create(
    AppModule,
    # Optional: makes browsers show their login dialog on a 401.
    global_exception_handlers=[basic_auth_challenge_handler],
)
```

A plain `def` verifier is run in a worker thread for you.

## Sessions and CSRF

```python
import os

from lauren import Response
from lauren_guards import (
    InMemorySessionStore,
    csrf,
    generate_token,
    session_cookie,
    sign_cookie,
)

store = InMemorySessionStore()  # one process only; implement SessionStore for more
SESSION_SECRET = os.environ["SESSION_SECRET"]
SessionGuard = session_cookie(store=store, secret=SESSION_SECRET)
CsrfGuard = csrf(cookie_name="__Host-csrf")


# Call this from your login handler, after checking the password.
async def start_session(user_id: str) -> Response:
    session = await store.create(
        user_id=user_id, data={"roles": ["user"]}, ttl_seconds=3600
    )
    cookie = sign_cookie(session.id, secret=SESSION_SECRET)
    return (
        Response.json({"ok": True})
        .with_cookie(
            "lauren_session", cookie, http_only=True, secure=True, same_site="lax"
        )
        # Readable by your JavaScript, which echoes it in the X-CSRF-Token header.
        .with_cookie("__Host-csrf", generate_token(), secure=True, same_site="lax")
    )


@use_guards(SessionGuard, CsrfGuard)
@controller("/account")
class AccountController:
    @post("/email")
    async def change_email(self) -> dict:
        return {"ok": True}
```

Create a new session at every login and delete the old one; never promote an existing id. To rotate
`SESSION_SECRET` without logging everybody out, pass `[new, old]` as `secret=`.

## IP allowlist

```python
from lauren_guards import ip_allowlist

InternalOnly = ip_allowlist(
    allow=["10.0.0.0/8", "203.0.113.42"],
    trusted_proxies=["192.168.0.0/16"],  # your load balancers, if any
)
```

Without `trusted_proxies` the guard uses the socket peer and ignores `X-Forwarded-For`. With
it, the header counts only when the peer is a trusted proxy. If the application already
resolves proxies through Lauren's `ProxyConfig`, leave `trusted_proxies` empty.

## Public routes

`@public` lifts this package's authentication and authorization guards that a handler inherits
from its controller, module or application. Guards attached to the same handler still run, and
so do `csrf`, `ip_allowlist` and `origin_allowlist`. Custom guards can honour it with
`ctx.get_metadata(IS_PUBLIC_KEY, False)`.

## WebSockets

All guards except `csrf` work on a `@ws_controller` and run before the connection is accepted.
Browsers send cookies with cross-site WebSocket upgrades and cannot add headers to them, so a
gateway authenticated by cookie also needs `origin_allowlist`:

```python
from lauren import ws_controller
from lauren_guards import origin_allowlist


@use_guards(origin_allowlist(allow=["https://app.example.com"]), SessionGuard)
@ws_controller("/ws")
class NotificationsGateway: ...
```

## Contributing

See [CONTRIBUTING.md](https://github.com/lauren-framework/lauren-guards/blob/main/CONTRIBUTING.md).
`uv run nox` runs the static gates. The full test suite runs in GitHub Actions on `dev`, never
locally. Report vulnerabilities as described in
[SECURITY.md](https://github.com/lauren-framework/lauren-guards/blob/main/SECURITY.md).

## License

This project is licensed under the terms of the
[MIT license](https://github.com/lauren-framework/lauren-guards/blob/main/LICENSE).
