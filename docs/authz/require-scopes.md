# require_scopes

`require_scopes(*scopes)` — checks that `request.state.user.scopes` contains **all** of the specified OAuth2-style scopes.

## Signature

```python
def require_scopes(*scopes: str) -> type: ...
```

## Usage

```python
from lauren_guards import jwt_bearer, require_scopes

@use_guards(JwtGuard)
@controller("/api")
class ApiController:
    @get("/read")
    @use_guards(require_scopes("read"))
    async def read_data(self) -> dict:
        return {"data": []}

    @post("/write")
    @use_guards(require_scopes("write"))
    async def write_data(self, body: Json[dict]) -> dict:
        return {"written": True}

    @delete("/{id}")
    @use_guards(require_scopes("write", "delete"))   # both required
    async def delete_item(self, id: Path[int]) -> dict:
        return {"deleted": id}
```
