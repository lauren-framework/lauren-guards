# Basic Auth Guard

`basic_auth(verify, *, realm)` — HTTP Basic authentication (RFC 7235).

## Signature

```python
def basic_auth(
    verify: Callable[[str, str], AuthUser | None],
    *,
    realm: str = "Restricted",
) -> type:
    ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | callable | — | Receives `(username, password)`; return `AuthUser` to allow, `None` to reject. |
| `realm` | `str` | `"Restricted"` | Realm in the `WWW-Authenticate` response header. |

## Usage

```python
from lauren import controller, get, module, use_guards, LaurenFactory
from lauren_guards import basic_auth, AuthUser

USERS = {"admin": "secret", "alice": "hunter2"}

def verify(username: str, password: str) -> AuthUser | None:
    if USERS.get(username) == password:
        return AuthUser(id=username, roles=("user",))
    return None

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

## Challenge Handler

Pair with `basic_auth_challenge_handler` to emit a proper 401 + `WWW-Authenticate` header:

```python
from lauren_guards import basic_auth_challenge_handler

app = LaurenFactory.create(
    AppModule,
    global_exception_handlers=[basic_auth_challenge_handler],
)
```

Without the challenge handler the default 403 Forbidden response is returned.

## Browser Prompt

Browsers automatically show a username/password dialog when they receive a `401 + WWW-Authenticate: Basic realm="..."` response. This makes Basic Auth useful for quick admin areas without a login form.
