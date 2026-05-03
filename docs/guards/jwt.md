# JWT Bearer Guard

`jwt_bearer(...)` — validates JSON Web Tokens with support for HS256, RS256, and ES256 algorithms, including JWKS endpoint fetching.

Requires: `pip install "lauren-guards[jwt]"`

## Signature

```python
def jwt_bearer(
    *,
    secret: str | bytes | None = None,
    algorithm: str = "HS256",
    jwks_url: str | None = None,
    audience: str | list[str] | None = None,
    issuer: str | None = None,
    leeway: int = 0,
    user_from_claims: Callable[[dict], AuthUser] | None = None,
) -> type:
    ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `secret` | `str \| bytes \| None` | `None` | Symmetric secret for HS256/HS384/HS512. |
| `algorithm` | `str` | `"HS256"` | JWT algorithm. `RS256`/`ES256` requires `cryptography`. |
| `jwks_url` | `str \| None` | `None` | URL to fetch JWKS public keys for asymmetric algorithms. Mutually exclusive with `secret`. |
| `audience` | `str \| list[str] \| None` | `None` | Required `aud` claim value(s). |
| `issuer` | `str \| None` | `None` | Required `iss` claim value. |
| `leeway` | `int` | `0` | Clock-skew tolerance in seconds. |
| `user_from_claims` | callable | `None` | Custom function to build `AuthUser` from JWT claims dict. |

## Symmetric (HS256)

```python
import os
from lauren_guards import jwt_bearer

JwtGuard = jwt_bearer(
    secret=os.environ["JWT_SECRET"],
    algorithm="HS256",
    audience="my-api",
    issuer="https://auth.example.com",
)
```

Issue tokens with:

```python
import jwt

token = jwt.encode(
    {"sub": "user-123", "aud": "my-api", "iss": "https://auth.example.com"},
    os.environ["JWT_SECRET"],
    algorithm="HS256",
)
```

## Asymmetric (RS256 with JWKS)

```python
JwtGuard = jwt_bearer(
    jwks_url="https://auth.example.com/.well-known/jwks.json",
    algorithm="RS256",
    audience="my-api",
    issuer="https://auth.example.com",
)
```

JWKS keys are fetched once at first use and cached. The guard handles `kid` rotation automatically.

## Custom AuthUser Builder

By default `jwt_bearer` maps `sub` → `AuthUser.id` and `scope` → `AuthUser.scopes`. Override with `user_from_claims`:

```python
def build_user(claims: dict) -> AuthUser:
    return AuthUser(
        id=claims["sub"],
        roles=tuple(claims.get("roles", [])),
        scopes=tuple(claims.get("scope", "").split()),
        extra={"email": claims.get("email")},
    )

JwtGuard = jwt_bearer(
    secret="secret",
    user_from_claims=build_user,
)
```

## Full Example

```python
import os

from lauren import LaurenFactory, controller, get, module, use_guards
from lauren_guards import jwt_bearer, require_scopes, AuthUser

JwtGuard = jwt_bearer(
    jwks_url=os.environ.get("JWKS_URL"),
    audience=os.environ.get("JWT_AUDIENCE", "api"),
    issuer=os.environ.get("JWT_ISSUER"),
)

@use_guards(JwtGuard)
@controller("/api")
class ApiController:
    @get("/me")
    async def me(self, request) -> dict:
        user: AuthUser = request.state.get("user")
        return {"id": user.id, "scopes": list(user.scopes)}

    @get("/admin")
    @use_guards(require_scopes("admin"))
    async def admin(self) -> dict:
        return {"admin": True}

@module(controllers=[ApiController])
class AppModule:
    pass

app = LaurenFactory.create(AppModule)
```
