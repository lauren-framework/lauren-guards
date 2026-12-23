# Getting Started

This guide builds a small but complete API that requires JWT authentication and role-based authorization, from installation to running tests.

## Prerequisites

- Python 3.11+ (3.11, 3.12, 3.13, 3.14, and 3.15 are supported)
- The `lauren` web framework
- `pyjwt` and `cryptography` for JWT support

```bash
pip install lauren "lauren-guards[jwt]"
```

## Minimal bearer example

The fastest path to a protected endpoint:

```python
from lauren import LaurenFactory, controller, get, module, use_guards
from lauren_guards import bearer_token, AuthUser


# 1. Define a verifier
async def verify(token: str) -> AuthUser | None:
    if token == "my-secret-token":
        return AuthUser(id="u1", roles=("admin",), scopes=("read", "write"))
    return None


# 2. Build the guard class
BearerGuard = bearer_token(verify=verify, realm="MyAPI")


# 3. Apply it to the controller
@use_guards(BearerGuard)
@controller("/api")
class ApiController:
    @get("/me")
    async def me(self) -> dict:
        return {"id": "u1"}


@module(controllers=[ApiController])
class AppModule:
    pass


# 4. Build and run
app = LaurenFactory.create(AppModule)
```

Test it:

```bash
# Rejected — no token
curl http://localhost:8000/api/me
# {"error": {"code": "unauthorized", ...}}

# Accepted
curl -H "Authorization: Bearer my-secret-token" http://localhost:8000/api/me
# {"id": "u1"}
```

---

## JWT and role-based authorization

A typical setup with an identity provider that publishes its keys:

```python
import os

from lauren import LaurenFactory, Request, controller, get, module, use_guards
from lauren_guards import jwt_bearer, require_roles

JwtGuard = jwt_bearer(
    jwks_url=os.environ.get("JWKS_URL", "https://auth.example.com/jwks.json"),
    algorithms=["RS256"],
    audience="my-api",
    issuer="https://auth.example.com/",
    required_claims=["exp"],
    role_claim="roles",
)


@use_guards(JwtGuard)  # every route needs a valid token
@controller("/api/v1")
class ApiV1Controller:
    @get("/profile")
    async def profile(self, request: Request) -> dict:
        return {"id": request.state.user.id}

    @get("/admin")
    @use_guards(require_roles("admin"))  # and this one the 'admin' role
    async def admin_panel(self) -> dict:
        return {"panel": "admin"}


@module(controllers=[ApiV1Controller])
class ApiModule:
    pass


app = LaurenFactory.create(ApiModule, docs_url="/docs")
```

`jwks_url=` needs the `[http]` extra. See the [JWT guard](guards/jwt.md) for all options.

---

## Public routes

`@public` lifts the authentication and authorization guards a handler inherits:

```python
from lauren_guards import public


@use_guards(BearerGuard)
@controller("/status")
class StatusController:
    @get("/")
    @public  # no token needed
    async def health(self) -> dict:
        return {"status": "ok"}

    @get("/details")
    async def details(self) -> dict:  # token needed
        return {"secret": True}
```

See [Public routes](utilities/public-routes.md) for what it does not lift.

---

## Testing guards

Use `lauren.testing.TestClient` for full integration tests:

```python
from lauren.testing import TestClient
from lauren_guards import bearer_token, AuthUser


async def verify(t: str) -> AuthUser | None:
    return AuthUser(id="u1") if t == "ok" else None


Guard = bearer_token(verify=verify)


@use_guards(Guard)
@controller("/secure")
class SecureController:
    @get("/data")
    async def data(self) -> dict:
        return {"ok": True}


@module(controllers=[SecureController])
class Mod:
    pass


def test_auth():
    client = TestClient(LaurenFactory.create(Mod))

    # Unauthenticated
    r = client.get("/secure/data")
    assert r.status_code == 401

    # Authenticated
    r = client.get("/secure/data", headers={"Authorization": "Bearer ok"})
    assert r.status_code == 200
    assert r.json()["ok"] is True
```

---

## Where to go next

- [Guard catalog](guards/bearer.md) — every authentication guard in detail.
- [Authorization](authz/require-roles.md) — role and scope checks.
- [Reference](reference.md) — complete API surface.
