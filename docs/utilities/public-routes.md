# Public Routes

Sometimes a route must be reachable **without** authentication even
though its controller is protected. `lauren-guards` provides the
`@public` decorator and the `IS_PUBLIC_KEY` metadata key for exactly this.

## `@public`

```python
from lauren import controller, get, use_guards
from lauren_guards import AuthUser, bearer_token, public


def verify_token(token: str) -> AuthUser | None:
    return AuthUser(id="u1") if token == "ok" else None


BearerGuard = bearer_token(verify=verify_token)


@use_guards(BearerGuard)
@controller("/api")
class ApiController:
    @get("/status")
    @public  # exempt — no token needed
    async def health(self) -> dict:
        return {"status": "ok"}

    @get("/profile")
    async def profile(self) -> dict:  # still requires token
        return {"user": "..."}
```

## What it lifts

`@public` lifts the **authentication and authorization** guards of this package that the target
*inherits*:

| `@public` on | Lifts guards from | Still runs |
|---|---|---|
| a handler | its controller, module and the application | guards on the handler itself |
| a controller | its module and the application | guards on the controller and its handlers |

- A guard at the same level as `@public` was asked for explicitly, so the contradiction denies
  rather than opens the route.
- [`csrf`](../cross-cutting/csrf.md), [`ip_allowlist`](../cross-cutting/ip-allowlist.md) and
  [`origin_allowlist`](../cross-cutting/origin-allowlist.md) always run.
  They do not depend on who the caller is.
- `request.state.user` is not set on a public route, even if the client sent a valid credential.

## `IS_PUBLIC_KEY`

```python
from lauren_guards import IS_PUBLIC_KEY

assert IS_PUBLIC_KEY == "lauren-guards.authentication.is_public"
```

Custom guards can honour the same flag:

```python
from lauren_guards import IS_PUBLIC_KEY


class MyCustomGuard:
    async def can_activate(self, ctx) -> bool:
        if ctx.get_metadata(IS_PUBLIC_KEY, False):
            return True
        # ... your authentication logic ...
        return True
```

## Related

- [Getting started](../getting-started.md#public-routes) — a worked example.
- [Reference](../reference.md#public-routes) — API reference.
