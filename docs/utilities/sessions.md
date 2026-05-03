# Sessions

`lauren-guards` provides a `SessionStore` Protocol and an `InMemorySessionStore` implementation for development and testing.

## SessionStore Protocol

```python
from lauren_guards import SessionStore, Session

class SessionStore(Protocol):
    async def get(self, session_id: str) -> Session | None: ...
    async def set(self, session_id: str, session: Session) -> None: ...
    async def delete(self, session_id: str) -> None: ...
```

## InMemorySessionStore

A thread-safe in-memory implementation. Suitable for development, testing, and single-worker deployments.

```python
from lauren_guards import InMemorySessionStore, Session

store = InMemorySessionStore()

# Store a session
session = Session(user_id="u1", data={"role": "admin"})
await store.set("session-id-abc", session)

# Retrieve
loaded = await store.get("session-id-abc")
assert loaded.user_id == "u1"

# Delete
await store.delete("session-id-abc")
```

## Cookie Signing Utilities

`sign_cookie` and `verify_cookie` implement HMAC-SHA256 cookie signing:

```python
from lauren_guards import sign_cookie, verify_cookie

secret = "my-signing-secret"

signed = sign_cookie("user-123", secret)
# e.g. "user-123.a1b2c3d4..."

original = verify_cookie(signed, secret)
# "user-123" if valid, raises ValueError if tampered
```

Use with the `session_cookie` guard for secure session management:

```python
from lauren_guards import session_cookie, InMemorySessionStore

store = InMemorySessionStore()
SessionGuard = session_cookie(store=store, cookie_name="sid", secret="my-secret")
```

## Production Session Backends

For multi-worker production deployments, implement the `SessionStore` Protocol against a shared store:

```python
import json
import redis.asyncio as redis
from lauren_guards import SessionStore, Session

class RedisSessionStore:
    def __init__(self, redis_url: str, ttl: int = 3600) -> None:
        self._r = redis.from_url(redis_url)
        self._ttl = ttl

    async def get(self, session_id: str) -> Session | None:
        raw = await self._r.get(f"sessions:{session_id}")
        if raw is None:
            return None
        return Session(**json.loads(raw))

    async def set(self, session_id: str, session: Session) -> None:
        await self._r.setex(
            f"sessions:{session_id}",
            self._ttl,
            json.dumps({"user_id": session.user_id, "data": session.data}),
        )

    async def delete(self, session_id: str) -> None:
        await self._r.delete(f"sessions:{session_id}")
```
