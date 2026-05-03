# require_authenticated

Raises `ForbiddenError` (403) if `request.state.user` is not set. Use after any authentication guard.

## Usage

```python
from lauren import use_guards
from lauren_guards import bearer_token, require_authenticated, AuthUser

async def verify(t): return AuthUser(id="u1") if t == "ok" else None
BearerGuard = bearer_token(verify=verify)

@use_guards(BearerGuard, require_authenticated)
@controller("/secure")
class SecureController:
    @get("/data")
    async def data(self) -> dict:
        return {"secret": True}
```

`require_authenticated` is a class (not a factory), so pass it directly without calling it.
