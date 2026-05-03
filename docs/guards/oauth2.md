# OAuth2 Introspection Guard

`oauth2_introspection(introspect_url, *, client_id, client_secret)` — validates tokens via RFC 7662 introspection endpoint.

Requires: `pip install "lauren-guards[http]"`

## Signature

```python
def oauth2_introspection(
    introspect_url: str,
    *,
    client_id: str,
    client_secret: str,
    user_from_response: Callable[[dict], AuthUser] | None = None,
) -> type:
    ...
```

## Usage

```python
import os
from lauren_guards import oauth2_introspection

OAuth2Guard = oauth2_introspection(
    introspect_url="https://auth.example.com/introspect",
    client_id=os.environ["OAUTH2_CLIENT_ID"],
    client_secret=os.environ["OAUTH2_CLIENT_SECRET"],
)
```

The guard posts the bearer token to the introspection endpoint and checks the `active` field. If `active` is `false`, it rejects with 401.
