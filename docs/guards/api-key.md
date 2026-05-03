# API Key Guard

`api_key(verify, *, header, query_param)` — validates API keys delivered in request headers or query strings.

## Signature

```python
def api_key(
    verify: Callable[[str], AuthUser | None] | Callable[[str], Awaitable[AuthUser | None]],
    *,
    header: str = "X-API-Key",
    query_param: str | None = None,
) -> type:
    ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | callable | — | Sync or async function receiving the key string; return `AuthUser` to allow, `None` to reject. |
| `header` | `str` | `"X-API-Key"` | Header name to look for the key. |
| `query_param` | `str \| None` | `None` | Query parameter name as fallback (e.g. `"api_key"`). |

## Usage

```python
from lauren import controller, get, module, use_guards, LaurenFactory
from lauren_guards import api_key, AuthUser

API_KEYS = {
    "key-abc123": AuthUser(id="service-a", scopes=("read",)),
    "key-xyz789": AuthUser(id="service-b", scopes=("read", "write")),
}

def verify_key(key: str) -> AuthUser | None:
    return API_KEYS.get(key)

ApiKeyGuard = api_key(
    verify=verify_key,
    header="X-API-Key",
    query_param="api_key",  # also accept ?api_key=...
)

@use_guards(ApiKeyGuard)
@controller("/v1")
class V1Controller:
    @get("/data")
    async def data(self) -> dict:
        return {"payload": "..."}

@module(controllers=[V1Controller])
class AppModule:
    pass

app = LaurenFactory.create(AppModule)
```

## Client Usage

```bash
# Via header (preferred)
curl -H "X-API-Key: key-abc123" http://localhost:8000/v1/data

# Via query string (less secure)
curl "http://localhost:8000/v1/data?api_key=key-abc123"
```

## Key Rotation

Since `verify` is a plain callable you can implement any lookup strategy — database, Redis cache, environment variables — without changing guard configuration:

```python
import redis

r = redis.Redis()

async def verify_key(key: str) -> AuthUser | None:
    raw = await r.get(f"api_keys:{key}")
    if raw is None:
        return None
    data = json.loads(raw)
    return AuthUser(id=data["service_id"], scopes=tuple(data["scopes"]))
```
