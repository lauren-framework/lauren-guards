# lauren-guards

**Batteries-included authentication and authorization guards for the [Lauren](https://lauren-py.dev) web framework.**

Every production service eventually needs the same cross-cutting auth concerns. `lauren-guards` ships them all as first-class Lauren guards so you can wire them in with a single decorator. The full site lives at [https://lauren-framework.github.io/lauren-guards/](https://lauren-framework.github.io/lauren-guards/).

---

## What's inside

- **Authentication** — Bearer token, Basic Auth, API key, JWT (RS256/HS256/ES256), OAuth2 introspection, session cookie.
- **Authorization** — `require_authenticated`, `require_roles`, `require_scopes`.
- **Cross-cutting** — CSRF (double-submit-cookie), IP allowlist.
- **Utilities** — `BcryptHasher`, `Argon2Hasher`, `generate_token`, `InMemorySessionStore`.
- **Public-route bypass** — `@public` and `IS_PUBLIC_KEY` lift inherited guards from a route.
- **DI-managed** — every guard factory returns an `@injectable(scope=SINGLETON)` class; the Lauren DI container owns its lifecycle.
- **HTTP and WebSocket** — the same guard class protects a controller or a gateway.
- **Composable** — use guards at the global, controller, or route level; combine multiple guards with `@use_guards(GuardA, GuardB)`.

---

## Installation

```bash
# Core guards (Bearer, Basic, API key, session cookie, CSRF, IP)
pip install lauren-guards

# JWT support (RS256/HS256/ES256)
pip install "lauren-guards[jwt]"

# OAuth2 token introspection, and JWKS for jwt_bearer
pip install "lauren-guards[http]"

# Password hashing — bcrypt
pip install "lauren-guards[bcrypt]"

# Password hashing — Argon2
pip install "lauren-guards[argon2]"

# Everything
pip install "lauren-guards[all]"
```

---

## Quick Start

```python
from lauren import LaurenFactory, controller, get, module, use_guards
from lauren_guards import bearer_token, require_scopes, AuthUser


async def verify_token(token: str) -> AuthUser | None:
    """Return an AuthUser if the token is valid, None otherwise."""
    if token == "secret":
        return AuthUser(id="user-1", scopes=("read", "write"))
    return None


BearerGuard = bearer_token(verify=verify_token)


@use_guards(BearerGuard)
@controller("/api")
class ApiController:
    @get("/profile")
    @use_guards(require_scopes("read"))
    async def profile(self) -> dict:
        return {"ok": True}


@module(controllers=[ApiController])
class AppModule:
    pass


app = LaurenFactory.create(AppModule)
```

Take the [getting started](getting-started.md) guide for a longer walkthrough, or jump straight to the [API reference](reference.md).

---

## Guard architecture

A guard is a class with `async def can_activate(self, ctx) -> bool`. Returning `False` answers 403; raising an `HTTPError` subclass such as `UnauthorizedError` chooses the response. The guards in this package always raise.

After authentication the principal is on `request.state.user`, where your own guards can read it:

```python
from lauren import ExecutionContext, Scope, injectable
from lauren_guards import get_user


@injectable(scope=Scope.SINGLETON)
class TenantGuard:
    async def can_activate(self, ctx: ExecutionContext) -> bool:
        user = get_user(ctx.request)
        return user is not None and "tenant" in user.claims
```

---

## Explore

- [Getting Started](getting-started.md) — full example with JWT guard and role-based authorization.
- [Bearer Token Guard](guards/bearer.md) — simple token-based authentication.
- [JWT Guard](guards/jwt.md) — RS256/HS256 JWT validation with JWKS support.
- [Reference](reference.md) — complete API surface.

Questions? Open an issue at [github.com/lauren-framework/lauren-guards](https://github.com/lauren-framework/lauren-guards).
