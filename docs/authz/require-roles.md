# require_roles

`require_roles(*roles)` — checks that `request.state.user.roles` contains **all** of the specified roles.

## Signature

```python
def require_roles(*roles: str) -> type: ...
```

## Usage

```python
from lauren_guards import bearer_token, require_roles

@use_guards(BearerGuard, require_roles("admin"))
@controller("/admin")
class AdminController:
    @get("/panel")
    async def panel(self) -> dict:
        return {"panel": "admin"}
```

Multiple roles are ANDed — the user must have **all** of them:

```python
@use_guards(require_roles("editor", "verified"))
@get("/publish")
async def publish(self) -> dict:
    return {"published": True}
```
