# Bearer Token Guard

`bearer_token(verify, *, realm, scheme)` — validates HTTP Bearer tokens with a caller-supplied verifier function.

## Signature

```python
def bearer_token(
    verify: Callable[[str], AuthUser | None] | Callable[[str], Awaitable[AuthUser | None]],
    *,
    realm: str = "API",
    scheme: str = "Bearer",
) -> type:
    ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | callable | — | Sync or async function receiving the raw token string; return `AuthUser` to allow, `None` to reject. |
| `realm` | `str` | `"API"` | Realm value in the `WWW-Authenticate` header on rejection. |
| `scheme` | `str` | `"Bearer"` | Authorization scheme to expect (case-insensitive). |

**Returns:** An `@injectable(scope=SINGLETON)` guard class.

## Usage

```python
from lauren import controller, get, module, use_guards, LaurenFactory
from lauren_guards import bearer_token, AuthUser

async def verify_token(token: str) -> AuthUser | None:
    # Replace with DB/cache lookup
    if token == "valid-token":
        return AuthUser(id="u1", roles=("viewer",), scopes=("read",))
    return None

BearerGuard = bearer_token(verify=verify_token, realm="MyAPI")

@use_guards(BearerGuard)
@controller("/api")
class ApiController:
    @get("/data")
    async def data(self) -> dict:
        return {"ok": True}

@module(controllers=[ApiController])
class AppModule:
    pass

app = LaurenFactory.create(AppModule)
```

## Accessing the Authenticated User

After successful authentication the guard stores the `AuthUser` on `request.state.user`:

```python
from lauren import Request

@controller("/api")
class ApiController:
    @get("/me")
    async def me(self, request: Request) -> dict:
        user = request.state.get("user")  # AuthUser instance
        return {"id": user.id, "roles": list(user.roles)}
```

## Rejection Behaviour

When authentication fails the guard raises `UnauthorizedError` (HTTP 401) with a `WWW-Authenticate: Bearer realm="MyAPI"` header.

```bash
curl -v http://localhost:8000/api/data
# < HTTP/1.1 401 Unauthorized
# < WWW-Authenticate: Bearer realm="MyAPI"
```

## Custom Scheme

For non-standard auth schemes (e.g. `Token`):

```python
TokenGuard = bearer_token(verify=verify_token, scheme="Token")

# Client sends: Authorization: Token my-value
```
