# API Reference

Complete reference for all public symbols exported from `lauren_guards`.

---

## Authentication Guards

### `bearer_token(verify, *, realm, scheme)`

Validates HTTP Bearer tokens.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | `Callable[[str], AuthUser \| None]` | — | Sync or async token verifier. |
| `realm` | `str` | `"API"` | `WWW-Authenticate` realm. |
| `scheme` | `str` | `"Bearer"` | Authorization scheme. |

Returns an `@injectable(scope=SINGLETON)` guard class.

---

### `basic_auth(verify, *, realm)`

Validates HTTP Basic credentials.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | `Callable[[str, str], AuthUser \| None]` | — | Receives `(username, password)`. |
| `realm` | `str` | `"Restricted"` | `WWW-Authenticate` realm. |

### `basic_auth_challenge_handler`

Pre-built `@exception_handler` that converts `UnauthorizedError` to `401 + WWW-Authenticate: Basic realm="..."`.
Pass as a `global_exception_handlers` entry.

---

### `api_key(verify, *, header, query_param)`

Validates API keys from headers or query parameters.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify` | `Callable[[str], AuthUser \| None]` | — | Sync or async key verifier. |
| `header` | `str` | `"X-API-Key"` | Header name. |
| `query_param` | `str \| None` | `None` | Query parameter name fallback. |

---

### `jwt_bearer(*, secret, algorithm, jwks_url, audience, issuer, leeway, user_from_claims)`

Validates JSON Web Tokens (HS256/RS256/ES256).

Requires: `pip install "lauren-guards[jwt]"`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `secret` | `str \| bytes \| None` | `None` | Symmetric secret. |
| `algorithm` | `str` | `"HS256"` | JWT algorithm. |
| `jwks_url` | `str \| None` | `None` | JWKS endpoint URL. |
| `audience` | `str \| list[str] \| None` | `None` | Required `aud` claim. |
| `issuer` | `str \| None` | `None` | Required `iss` claim. |
| `leeway` | `int` | `0` | Clock-skew tolerance (seconds). |
| `user_from_claims` | callable | `None` | Custom `AuthUser` builder. |

---

### `oauth2_introspection(introspect_url, *, client_id, client_secret, user_from_response)`

Validates tokens via RFC 7662 introspection.

Requires: `pip install "lauren-guards[http]"`

| Parameter | Type | Description |
|-----------|------|-------------|
| `introspect_url` | `str` | Introspection endpoint URL. |
| `client_id` | `str` | Client credentials. |
| `client_secret` | `str` | Client secret. |
| `user_from_response` | callable | Custom `AuthUser` builder from introspection response. |

---

### `session_cookie(store, *, cookie_name, secret)`

Validates session cookies via a `SessionStore`.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `store` | `SessionStore` | — | Session backend. |
| `cookie_name` | `str` | `"session"` | Cookie name. |
| `secret` | `str \| None` | `None` | HMAC signing secret (optional). |

---

## Authorization Guards

### `require_authenticated`

Guard class (not a factory). Raises `ForbiddenError` if `request.state.user` is absent.

```python
@use_guards(BearerGuard, require_authenticated)
```

---

### `require_roles(*roles)`

Checks `AuthUser.roles` contains all of `roles`.

```python
@use_guards(require_roles("admin", "verified"))
```

---

### `require_scopes(*scopes)`

Checks `AuthUser.scopes` contains all of `scopes`.

```python
@use_guards(require_scopes("read", "write"))
```

---

## Cross-Cutting Guards

### `csrf(*, cookie_name, header_name)`

Double-submit-cookie CSRF protection.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `cookie_name` | `"csrftoken"` | Cookie holding the CSRF token. |
| `header_name` | `"X-CSRFToken"` | Header the client must send. |

---

### `ip_allowlist(*cidrs)`

Restricts access by client IP or CIDR range.

```python
ip_allowlist("10.0.0.0/8", "127.0.0.1")
```

---

## Data Types

### `AuthUser`

Principal record populated on `request.state.user` after authentication.

```python
@dataclass
class AuthUser:
    id: str
    roles: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    credential_type: str = ""
    extra: dict = field(default_factory=dict)
```

---

## Sessions

### `SessionStore` (Protocol)

```python
class SessionStore(Protocol):
    async def get(self, session_id: str) -> Session | None: ...
    async def set(self, session_id: str, session: Session) -> None: ...
    async def delete(self, session_id: str) -> None: ...
```

### `Session`

```python
@dataclass
class Session:
    user_id: str
    data: dict = field(default_factory=dict)
```

### `InMemorySessionStore`

In-process `SessionStore` for development and testing. Not suitable for multi-worker production.

### `sign_cookie(value, secret) -> str`

HMAC-SHA256 cookie signing. Returns `"value.signature"`.

### `verify_cookie(signed, secret) -> str`

Verifies HMAC signature; returns the original value or raises `ValueError`.

---

## Password Hashing

### `PasswordHasher` (Protocol)

```python
class PasswordHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, password: str, hashed: str) -> bool: ...
```

### `BcryptHasher(rounds=12)`

Requires: `pip install "lauren-guards[bcrypt]"`

### `Argon2Hasher()`

Requires: `pip install "lauren-guards[argon2]"`

### `generate_token(nbytes=32) -> str`

Cryptographically-secure hex token (`2 * nbytes` characters).

---

## Public Routes

### `IS_PUBLIC_KEY`

Metadata key constant: `"lauren-guards.authentication.is_public"`.

### `@public`

Route decorator that sets `IS_PUBLIC_KEY = True` metadata. All built-in guards respect this flag and skip authentication for the decorated route.

---

## Version

```python
from lauren_guards import __version__

print(__version__)  # e.g. "0.1.0"
```
