# Session Cookie Guard

`session_cookie(store, *, cookie_name, secret)` — loads sessions from a signed cookie and validates that the session is active.

## Signature

```python
def session_cookie(
    store: SessionStore,
    *,
    cookie_name: str = "session",
    secret: str | None = None,
) -> type:
    ...
```

## Usage

```python
from lauren_guards import session_cookie, InMemorySessionStore

store = InMemorySessionStore()

SessionGuard = session_cookie(
    store=store,
    cookie_name="sid",
    secret="my-hmac-secret",
)
```

See [Sessions](../utilities/sessions.md) for the full `SessionStore` API.
