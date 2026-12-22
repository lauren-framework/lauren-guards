# Session Cookie Guard

`session_cookie(*, store, secret, cookie_name, user_builder, realm)` — loads sessions from a signed cookie and validates that the session is active.

## Signature

```python
def session_cookie(
    *,
    store: SessionStore,
    secret: str | bytes,
    cookie_name: str = "lauren_session",
    user_builder: Callable[[Session], AuthUser | None] | None = None,
    realm: str = "lauren",
) -> type: ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `store` | `SessionStore` | — | Session backend (e.g. `InMemorySessionStore`). |
| `secret` | `str \| bytes` | — | HMAC signing key for the cookie value (see `sign_cookie`/`verify_cookie`). |
| `cookie_name` | `str` | `"lauren_session"` | Cookie to read the session id from. |
| `user_builder` | callable \| `None` | `None` | `(Session) -> AuthUser \| None`. Default builds from `session.user_id` plus `session.data["roles"]`/`["scopes"]`. |
| `realm` | `str` | `"lauren"` | Surfaced in error responses. |

## Usage

```python
import os

from lauren_guards import InMemorySessionStore, session_cookie

store = InMemorySessionStore()

SessionGuard = session_cookie(
    store=store,
    secret=os.environ["SESSION_SECRET"],
    cookie_name="lauren_session",
)
```

## Logging a user in

Create the session in your login handler, sign it, and set the cookie:

```python
from lauren import Response
from lauren_guards import InMemorySessionStore, session_cookie, sign_cookie

store = InMemorySessionStore()
SECRET = os.environ["SESSION_SECRET"]  # at least 32 random bytes
SessionGuard = session_cookie(store=store, secret=SECRET)


# Call this after checking the password.
async def start_session(username: str) -> Response:
    session = await store.create(user_id=username, ttl_seconds=3600)
    signed = sign_cookie(session.id, secret=SECRET)
    return Response.json({"ok": True}).with_cookie(
        "lauren_session",
        signed,
        http_only=True,
        secure=True,
        same_site="lax",
    )
```

Note the cookie flags: `http_only=True` keeps JavaScript away from the
session id, `secure=True` restricts it to HTTPS, and `same_site="lax"`
adds CSRF mitigation.

## Session fixation and logout

- Create a **new** session on every login and whenever privileges change, then `await store.delete(old_id)`.
  Reusing an id that existed before login lets whoever planted it share the session.
- Log out by deleting the session from the store. Removing only the cookie leaves the session valid.
- Pair the guard with [csrf](../cross-cutting/csrf.md) on routes that change state.
- A cross-site page can open a WebSocket with the user's cookies. On a gateway, check `Origin` as well.

## How the guard validates requests

On each request the guard reads the `cookie_name` cookie, verifies its HMAC
signature with `secret`, looks up the `Session` in `store`, and checks it is
not expired. It then builds the `AuthUser` via `user_builder` (default:
`session.user_id` plus `session.data["roles"]`/`["scopes"]`) and stores it on
`request.state.user`.

See [Sessions](../utilities/sessions.md) for the `SessionStore` protocol
and cookie utilities.

## Production store

Swap `InMemorySessionStore` for a shared store by implementing the
`SessionStore` protocol — see the Redis-backed example in
[Sessions](../utilities/sessions.md#production-backends).
