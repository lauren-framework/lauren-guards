# Origin Allowlist Guard

`origin_allowlist(*, allow, allow_missing)` — accepts browser requests only from the websites you name.

## Why gateways need it

Browsers attach cookies to WebSocket upgrades from *any* website, and the same-origin policy does
not apply to them. If a gateway authenticates by cookie, a page on `evil.example` can open a socket
as your logged-in user and read everything it sends. [`csrf`](csrf.md) cannot help, because a page
cannot add headers to an upgrade. The browser does send `Origin`, and the page cannot change it.

## Signature

```python
def origin_allowlist(*, allow: Iterable[str], allow_missing: bool = False) -> type: ...
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `allow` | iterable | — | Exact origins, `scheme://host[:port]`. List each subdomain. Wildcards, paths and `"null"` raise `ValueError`. |
| `allow_missing` | `bool` | `False` | Accept requests without `Origin`, which come from clients that are not browsers. |

## Usage

```python
import os

from lauren import WebSocket, on_connect, use_guards, ws_controller
from lauren_guards import InMemorySessionStore, origin_allowlist, session_cookie

store = InMemorySessionStore()


@use_guards(
    origin_allowlist(allow=["https://app.example.com"]),
    session_cookie(store=store, secret=os.environ["SESSION_SECRET"]),
)
@ws_controller("/ws")
class NotificationsGateway:
    @on_connect
    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
```

A refused upgrade never reaches the handler. In development, add the address of your dev server,
for example `"http://localhost:5173"`.

## On HTTP routes

The guard checks `POST`, `PUT`, `PATCH`, `DELETE` and every other method that can change state.
`GET`, `HEAD`, `OPTIONS` and `TRACE` are exempt, because browsers omit `Origin` on ordinary page
loads. Use it next to `csrf`, not in its place.

## Limits

- It protects browser users. Any other client can send the `Origin` it likes, so keep an
  authentication guard.
- [`@public`](../utilities/public-routes.md) does not lift this guard.
