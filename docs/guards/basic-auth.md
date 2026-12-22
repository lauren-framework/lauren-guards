# Basic Auth Guard

`basic_auth(*, verify, realm)` — HTTP Basic authentication (RFC 7617).

## Signature

```python
def basic_auth(
    *,
    verify: Callable[[str, str], AuthUser | None],
    realm: str = "lauren",
) -> type: ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | callable | — | Sync or async `(username, password) -> AuthUser \| None`. Return an `AuthUser` to allow, `None` to reject. |
| `realm` | `str` | `"lauren"` | Realm used by `basic_auth_challenge_handler` for `WWW-Authenticate`. |

## Usage

```python
from lauren import LaurenFactory, controller, get, module, use_guards
from lauren_guards import AuthUser, BcryptHasher, basic_auth

hasher = BcryptHasher()
USERS = {"admin": hasher.hash("change-me")}
DUMMY_HASH = hasher.hash("not-a-real-password")


def verify(username: str, password: str) -> AuthUser | None:
    stored = USERS.get(username)
    # Always hash, so response time does not reveal which users exist.
    matches = hasher.verify(password, stored or DUMMY_HASH)
    if stored is None or not matches:
        return None
    return AuthUser(id=username, roles=("user",), credential_type="basic")


BasicGuard = basic_auth(verify=verify, realm="Admin Area")


@use_guards(BasicGuard)
@controller("/admin")
class AdminController:
    @get("/dashboard")
    async def dashboard(self) -> dict:
        return {"panel": "admin"}


@module(controllers=[AdminController])
class AppModule:
    pass


app = LaurenFactory.create(AppModule)
```

A sync `verify` like this one runs in a worker thread, because hashing a password takes a quarter of a second of CPU on purpose. It must therefore be thread-safe. An `async def` verifier runs on the event loop and has to move the hashing itself:

```python
import asyncio


async def verify_async(username: str, password: str) -> AuthUser | None:
    stored = USERS.get(username)
    matches = await asyncio.to_thread(hasher.verify, password, stored or DUMMY_HASH)
    return AuthUser(id=username) if stored is not None and matches else None
```

The guard does not limit attempts. Put rate limiting in front of it.

## Challenge handler

The guard itself raises `UnauthorizedError` (401). Pair it with `basic_auth_challenge_handler` in `global_exception_handlers` to attach `WWW-Authenticate: Basic realm="...", charset="UTF-8"` to every 401 so browsers show the native credential dialog:

```python
from lauren_guards import basic_auth_challenge_handler

app = LaurenFactory.create(
    AppModule,
    global_exception_handlers=[basic_auth_challenge_handler],
)
```

The handler reads the realm the guard recorded on the request, falling back to `"lauren"`. Other `WWW-Authenticate` challenges already on the error, such as the one from `bearer_token`, are kept after the Basic one.

## Browser prompt

Browsers automatically show a username/password dialog when they receive a `401 + WWW-Authenticate: Basic realm="..."` response, which makes Basic auth useful for quick admin areas without a login form.

## Security note

Basic auth transmits the password base64-encoded — never use it without TLS (HTTPS) in production.
