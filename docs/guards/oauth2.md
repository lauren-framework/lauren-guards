# OAuth2 Introspection Guard

`oauth2_introspection(...)` — validates opaque tokens via RFC 7662 token introspection.

Requires: `pip install "lauren-guards[http]"`.

## Signature

```python
def oauth2_introspection(
    *,
    introspection_url: str,
    client_id: str,
    client_secret: str,
    sub_claim: str = "sub",
    role_claim: str | None = None,
    scope_claim: str = "scope",
    cache_seconds: int = 60,
    issuer: str | None = None,
    audience: str | Iterable[str] | None = None,
    realm: str = "lauren",
    timeout_seconds: float = 5.0,
) -> type: ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `introspection_url` | `str` | — | Auth server's RFC 7662 introspection endpoint. |
| `client_id` | `str` | — | Resource server client id (sent as Basic auth). |
| `client_secret` | `str` | — | Resource server client secret. |
| `sub_claim` | `str` | `"sub"` | Response field used for `AuthUser.id`. |
| `role_claim` | `str \| None` | `None` | Response field for roles. |
| `scope_claim` | `str` | `"scope"` | Response field for scopes (space-separated or list). |
| `cache_seconds` | `int` | `60` | Per-token cache TTL, never past the token's own `exp`; `0` disables caching. A revoked token keeps working until the entry expires. |
| `issuer` | `str \| None` | `None` | Required `iss` in the response when set. |
| `audience` | `str \| Iterable[str] \| None` | `None` | Required `aud` in the response when set; all listed audiences must be present. |
| `realm` | `str` | `"lauren"` | Realm in the `WWW-Authenticate: Bearer` challenge and the error detail. |
| `timeout_seconds` | `float` | `5.0` | HTTP timeout for the introspection call. |

## Usage

```python
import os
from lauren_guards import oauth2_introspection

OAuth2Guard = oauth2_introspection(
    introspection_url="https://auth.example.com/introspect",
    client_id=os.environ["CLIENT_ID"],
    client_secret=os.environ["CLIENT_SECRET"],
)
```

The guard POSTs the bearer token to the introspection endpoint (form-encoded
`token=`), authenticating as the resource server with HTTP Basic. If the
response's `active` field is not the JSON value `true`, the guard rejects with 401. On
success it stamps `AuthUser` (`credential_type="oauth2"`) on
`request.state.user`.

If the call gives no verdict (server unreachable, error status, a body that is not
a JSON object), the guard answers 503: the token was never judged, and a 401 would make
clients throw away a good one. Successful introspection results are
cached per token for `cache_seconds` so repeated requests with the same
token don't hammer the auth server. Tokens are cached by digest, and rejected
tokens are kept apart so that a flood of them cannot evict valid ones.

## When to reach for this guard

Use `oauth2_introspection` when your tokens are opaque (no local JWT
verification possible) and you already run an OAuth2 authorization server
that exposes RFC 7662 introspection — e.g. Keycloak, Auth0, Okta, or a
custom provider.
