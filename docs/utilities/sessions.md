# Sessions

Session management: a store protocol, an in-memory implementation, cookie
signing helpers, and the `session_cookie` guard that ties them together.

## `Session`

```python
@dataclass(slots=True)
class Session:
    id: str
    user_id: str
    data: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    expires_at: float | None = None
```

## `SessionStore` (Protocol)

A session store is a three-method async protocol:

```python
class SessionStore(Protocol):
    async def create(
        self,
        *,
        user_id: str,
        data: dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> Session: ...

    async def get(self, session_id: str) -> Session | None: ...

    async def delete(self, session_id: str) -> None: ...
```

Implement it against Redis, Postgres, or anything else shared across
workers.

## `InMemorySessionStore`

```python
from lauren_guards import InMemorySessionStore

store = InMemorySessionStore()

session = await store.create(user_id="u1", data={"role": "admin"}, ttl_seconds=3600)
loaded = await store.get(session.id)
assert loaded.user_id == "u1"
await store.delete(session.id)
```

Process-local. Fine for development, tests, and single-worker deployments.
Expired sessions are removed when read, and swept at most once a minute while
new ones are created. A session created without `ttl_seconds` lives until it is
deleted, so pass one.

## Cookie signing utilities

`sign_cookie` / `verify_cookie` implement HMAC-SHA256 signing for cookie
values:

```python
from lauren_guards import sign_cookie, verify_cookie

secret = "my-signing-secret"
signed = sign_cookie("user-123", secret=secret)
# e.g. "user-123.<hex-hmac>"

value = verify_cookie(signed, secret=secret)
assert value == "user-123"  # str | None

assert verify_cookie(signed, secret="wrong-secret") is None
assert verify_cookie("tampered.value", secret=secret) is None
```

- `sign_cookie(session_id, *, secret) -> str` — returns `"<id>.<sig>"`;
  raises `ValueError` if the id contains a `.`.
- `verify_cookie(value, *, secret) -> str | None` — returns the original
  value on success, `None` on tamper / wrong secret / malformed input.
  An empty secret raises `ValueError`.
- Both accept a list of secrets for
  [rotation](../guards/session-cookie.md#rotating-the-secret): the first signs, all verify.

## Tying it together: `session_cookie`

```python
import os

from lauren import Response
from lauren_guards import InMemorySessionStore, session_cookie, sign_cookie

store = InMemorySessionStore()
SessionGuard = session_cookie(store=store, secret=os.environ["SESSION_SECRET"])
```

In a login handler, create the session and set the signed cookie; the
guard reads the cookie and re-hydrates the `Session` from the store on
subsequent requests:

```python
async def start_session(user_id: str) -> Response:
    session = await store.create(user_id=user_id, ttl_seconds=3600)
    signed = sign_cookie(session.id, secret=os.environ["SESSION_SECRET"])
    return Response.json({"ok": True}).with_cookie(
        "lauren_session",
        signed,
        http_only=True,
        secure=True,
        same_site="lax",
    )
```

See the [Session Cookie guard](../guards/session-cookie.md) for the full
guard documentation.

## Production backends

Implement `SessionStore` against something all workers share. A Redis version:

<!-- no-run: needs the redis package and a server -->

```python
import json
import time

import redis.asyncio as redis
from lauren_guards import Session, generate_token


class RedisSessionStore:
    def __init__(self, url: str, default_ttl: int = 3600) -> None:
        self._redis = redis.from_url(url)
        self._default_ttl = default_ttl

    async def create(self, *, user_id, data=None, ttl_seconds=None) -> Session:
        ttl = self._default_ttl if ttl_seconds is None else ttl_seconds
        session = Session(
            id=generate_token(),
            user_id=user_id,
            data=dict(data or {}),
            expires_at=time.time() + ttl,
        )
        record = {
            "user_id": session.user_id,
            "data": session.data,
            "created_at": session.created_at,
            "expires_at": session.expires_at,
        }
        await self._redis.set(
            f"sessions:{session.id}", json.dumps(record), ex=max(ttl, 1)
        )
        return session

    async def get(self, session_id: str) -> Session | None:
        raw = await self._redis.get(f"sessions:{session_id}")
        return None if raw is None else Session(id=session_id, **json.loads(raw))

    async def delete(self, session_id: str) -> None:
        await self._redis.delete(f"sessions:{session_id}")
```

Return `expires_at` from `get`: the guard checks it in addition to whatever expiry the backend
applies.
