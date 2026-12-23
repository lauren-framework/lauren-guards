---
name: using-lauren-guards
description: "Protect a Lauren web application with lauren-guards: Bearer, Basic, API key, JWT/JWKS, OAuth 2.0 introspection, session cookies, roles, scopes, CSRF, IP and Origin allowlists. Use when asked to add login, authentication, authorization, permissions, public routes or CSRF protection to a Lauren controller or WebSocket gateway, or when a guarded route answers 401, 403 or 503 unexpectedly."
---

# Using lauren-guards

## Choose the guard

| Credential | Guard |
|---|---|
| JWT from an identity provider | `jwt_bearer(jwks_url=..., algorithms=["RS256"], issuer=..., audience=...)` |
| Opaque token from an authorization server | `oauth2_introspection(...)` |
| Opaque token you issued | `bearer_token(verify=...)` |
| Service key | `api_key(verify=...)` |
| Browser session | `session_cookie(store=..., secret=...)` together with `csrf()` |
| Username and password on each request | `basic_auth(verify=...)` |

Authentication goes on the controller, authorization on the handler. Guards run in listed order.

```python
from lauren import LaurenFactory, Request, controller, get, module, use_guards
from lauren.testing import TestClient
from lauren_guards import AuthUser, bearer_token, public, require_roles


def verify(token: str) -> AuthUser | None:
    return AuthUser(id="u1", roles=("admin",)) if token == "ok" else None


@use_guards(bearer_token(verify=verify))
@controller("/admin")
class AdminController:
    @get("/me")
    @use_guards(require_roles("admin"))
    async def me(self, request: Request) -> dict:
        return {"id": request.state.user.id}

    @get("/health")
    @public
    async def health(self) -> dict:
        return {"ok": True}


@module(controllers=[AdminController])
class AppModule:
    pass


def test_admin() -> None:
    client = TestClient(LaurenFactory.create(AppModule))
    assert client.get("/admin/health").status_code == 200
    assert client.get("/admin/me").status_code == 401
    response = client.get("/admin/me", headers={"authorization": "Bearer ok"})
    assert response.json() == {"id": "u1"}
```

## Rules that prevent holes

- Pass `algorithms=` with `public_key=` or `jwks_url=`; the default is HS256.
- Set `issuer=` and `audience=`, and `required_claims=["exp"]` unless eternal tokens are intended.
- Signing secrets come from the environment and have at least 32 random bytes.
- In an `async def` password verifier use `await asyncio.to_thread(hasher.verify, ...)`, and hash a
  dummy value for unknown users. A `def` verifier of `basic_auth` runs in a thread already.
- Create a new session at login and delete the old one. Pass `ttl_seconds=`.
- Set `trusted_proxies=` only to your own proxies; leave it empty with Lauren's `ProxyConfig`.
- `@public` does not lift a guard on the same handler, `csrf`, `ip_allowlist` or `origin_allowlist`.
- `csrf()` does not protect WebSocket gateways. Put `origin_allowlist(allow=[...])` on every gateway
  that uses `session_cookie`.
- Rotate a session secret with `secret=[new, old]`; replacing it logs everybody out.

## Reading failures

| Response | Meaning |
|---|---|
| 401 | Missing or rejected credential. A `verify` that raised is logged on the `lauren_guards` logger. |
| 403 | Authenticated but lacking a role or scope, a CSRF mismatch, or an address or `Origin` outside the allowlist. |
| 503 | The credential could not be judged: JWKS endpoint (no cached keys left), introspection server or session store unavailable. |
| `ValueError` at startup | Empty secret, unusable key, or an HMAC algorithm with `public_key=`. |

Full reference: [`llms-full.txt`](https://raw.githubusercontent.com/lauren-framework/lauren-guards/main/llms-full.txt)
