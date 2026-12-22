# JWT Bearer Guard

`jwt_bearer(...)` — validates JSON Web Tokens with support for HS256/HS384/HS512, RS256/RS384/RS512, and ES256/ES384/ES512, including JWKS endpoint fetching with `kid` rotation.

Requires: `pip install "lauren-guards[jwt]"` (plus `cryptography` for RS/ES; `httpx` for `jwks_url`).

## Signature

```python
def jwt_bearer(
    *,
    secret: str | bytes | None = None,
    public_key: str | bytes | None = None,
    jwks_url: str | None = None,
    algorithms: Iterable[str] = ("HS256",),
    issuer: str | None = None,
    audience: str | Iterable[str] | None = None,
    leeway: int = 0,
    sub_claim: str = "sub",
    role_claim: str | Callable[[dict], Iterable[str]] | None = None,
    scope_claim: str | Callable[[dict], Iterable[str]] | None = "scope",
    jwks_cache_seconds: int = 300,
    realm: str = "lauren",
    required_claims: Iterable[str] = (),
) -> type: ...
```

Provide **exactly one** of `secret` / `public_key` / `jwks_url` — otherwise `ValueError` is raised.

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `secret` | `str \| bytes \| None` | `None` | Symmetric secret for HS256/HS384/HS512. At least 32 random bytes for HS256. Only HMAC algorithms are allowed with `secret`. |
| `public_key` | `str \| bytes \| None` | `None` | Public key (PEM string or bytes) for RS/ES verification. HMAC algorithms are refused with it, so pass `algorithms`. |
| `jwks_url` | `str \| None` | `None` | Fetch the issuer's JWKS document, pick the key matching the token's `kid`, cache for `jwks_cache_seconds`. |
| `algorithms` | iterable | `("HS256",)` | Allowed algorithms. The JWT's `alg` header must be in this list — it is never trusted on its own. |
| `issuer` | `str \| None` | `None` | Required `iss` claim when set. |
| `audience` | `str \| Iterable[str] \| None` | `None` | Required `aud` claim value(s). The token must carry **all** of them. |
| `leeway` | `int` | `0` | Clock-skew tolerance (seconds) for `exp`/`nbf`/`iat`. |
| `sub_claim` | `str` | `"sub"` | Claim used for `AuthUser.id`. |
| `role_claim` | `str \| callable \| None` | `None` | Where to read roles; a string claim name or a callable `(claims) -> Iterable[str]` for nested paths (e.g. Keycloak's `realm_access.roles`). |
| `scope_claim` | `str \| callable \| None` | `"scope"` | Where to read scopes; OAuth standard space-separated string or list. |
| `jwks_cache_seconds` | `int` | `300` | TTL (seconds) for the cached JWKS document. |
| `realm` | `str` | `"lauren"` | Realm in the `WWW-Authenticate: Bearer` challenge and the error detail. |
| `required_claims` | iterable | `()` | Claims a token must carry. Pass `("exp",)` to reject tokens that never expire. |

## Symmetric (HS256)

```python
import os
from lauren_guards import jwt_bearer

JwtGuard = jwt_bearer(
    secret=os.environ["JWT_SECRET"],
    algorithms=["HS256"],
    audience="my-api",
    issuer="https://auth.example.com",
)
```

Issue tokens with:

```python
import time

import jwt

token = jwt.encode(
    {
        "sub": "user-123",
        "aud": "my-api",
        "iss": "https://auth.example.com",
        "exp": int(time.time()) + 900,
    },
    os.environ["JWT_SECRET"],
    algorithm="HS256",
)
```

## Asymmetric (RS256 with JWKS)

```python
JwtGuard = jwt_bearer(
    jwks_url="https://auth.example.com/.well-known/jwks.json",
    algorithms=["RS256"],
    audience="my-api",
    issuer="https://auth.example.com",
)
```

`jwks_url` needs the `[http]` extra.

- The document is fetched on first use and cached for `jwks_cache_seconds`.
- A token with an unknown `kid` triggers a refetch, so key rotation needs no restart. Because `kid` is
  attacker-controlled, this happens at most once every 10 seconds.
- While the issuer is unreachable the cached keys stay in use for up to an hour past their TTL. After
  that, or if no document was ever loaded, the guard answers 503: the token was not judged.
- Encryption keys and key types PyJWT does not support are skipped.
- A key is used only with the algorithms of its own type, and with its `alg` if it declares one.

Use an `https` URL. Whoever controls this response controls who can log in.

## Custom claims mapping

By default `jwt_bearer` maps `sub` → `AuthUser.id`, the `scope` claim →
`AuthUser.scopes`, and (if `role_claim` is set) roles →
`AuthUser.roles`. The full decoded payload is always available on
`AuthUser.claims`, and `credential_type` is `"jwt"`.

For non-standard layouts use the claim options — e.g. Auth0-style roles:

```python
JwtGuard = jwt_bearer(
    secret=os.environ["JWT_SECRET"],
    algorithms=["HS256"],
    scope_claim=lambda c: c.get("https://auth.example.com/scopes", []),
    role_claim=lambda c: c.get("https://auth.example.com/roles", []),
)
```

or Keycloak nested roles:

```python
role_claim = lambda c: c.get("realm_access", {}).get("roles", [])
```

## Full example

```python
import os

from lauren import LaurenFactory, Request, controller, get, module, use_guards
from lauren_guards import jwt_bearer, require_scopes

JwtGuard = jwt_bearer(
    jwks_url="https://auth.example.com/.well-known/jwks.json",
    algorithms=["RS256"],
    audience=os.environ.get("JWT_AUDIENCE", "api"),
    issuer=os.environ.get("JWT_ISSUER"),
)


@use_guards(JwtGuard)
@controller("/api")
class ApiController:
    @get("/me")
    async def me(self, request: Request) -> dict:
        user = request.state.get("user")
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

## Security checklist

- Pin `algorithms` to what the issuer uses. `none` is refused, and so is an HMAC algorithm together
  with `public_key`.
- Set `issuer` and `audience`; otherwise a token the same issuer made for another API is accepted.
- `exp` is checked only when the token has one. Add `required_claims=["exp"]`.
- A valid JWT stays valid until it expires. If you need to revoke tokens at once, keep them short-lived
  or use [introspection](oauth2.md).
