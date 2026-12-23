# Changelog

All notable changes to `lauren-guards` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-23

### Added

- Python 3.15 support.
- `origin_allowlist`, a guard for the `Origin` header. Until now the documentation told you to check
  it yourself on WebSocket gateways that authenticate by cookie; without it any website can open
  such a socket as the logged-in user.
- `session_cookie`, `sign_cookie` and `verify_cookie` accept a sequence of secrets. The first signs
  and all verify, so the secret can be rotated without logging everybody out.
- `BcryptHasher.needs_rehash` and `Argon2Hasher.needs_rehash`, to upgrade stored hashes at login.

### Changed

- `oauth2_introspection` answers 503 instead of 401 when the call gives no verdict (server
  unreachable, error status, no JSON object). Clients that treat 401 as "log in again" no longer
  discard good tokens during an outage of the authorization server.
- `session_cookie` answers 503 instead of 500 when the session store raises.

### Fixed

- `Argon2Hasher.verify` raised for some malformed hashes; it returns `False` as documented.

## [0.2.0] - 2026-12-22

**Before upgrading:** search your code for `@public`. It had no effect before; those routes now become
reachable without credentials.

An audit of the whole package. Several of the fixes below close ways around a guard; upgrade if
you use `ip_allowlist` with `trusted_proxies`, `oauth2_introspection`, or string-valued roles.

### Security

- `ip_allowlist` with `trusted_proxies` read `X-Forwarded-For` from **any** peer, so a client that
  reached the application directly could claim an allowed address. The header now counts only when
  the direct peer is a trusted proxy, as documented. Repeated header lines are all read, and a hop
  that is not an address is denied instead of falling back to the proxy's own address.
- `AuthUser(roles="nonadmin")` satisfied `require_roles("admin")`, because a bare string was
  searched for substrings. `roles` and `scopes` are now always tuples.
- `jwt_bearer` split a string role claim on spaces, so the single role `"not admin"` granted
  `admin`. A string is now one role. Scope strings are still split.
- `jwt_bearer(audience=[...])` accepted a token with *any* of the audiences; it now requires all of
  them, as documented.
- `oauth2_introspection` accepted any truthy `active`, including the string `"false"`. Only `true`
  is accepted. Cached responses no longer outlive the token's `exp`, are keyed by token digest,
  and rejected tokens can no longer push valid ones out of the cache.
- Empty secrets are refused by `jwt_bearer`, `session_cookie`, `sign_cookie`, `verify_cookie` and
  `oauth2_introspection`. An unset environment variable used to make every token forgeable.
- `jwt_bearer(public_key=...)` refuses HMAC algorithms, `alg: none` is refused in `algorithms`, a
  JWKS key is used only with algorithms of its own type, and unknown critical headers are rejected.
- An unknown `kid` forces at most one JWKS refresh per 10 seconds. Previously every such token
  made the application call the issuer and discard its cached keys.
- `session_cookie` checks `Session.expires_at` itself, so a store that forgets to does not keep
  sessions alive. `InMemorySessionStore` sweeps expired sessions instead of keeping them forever.
- A denied `ip_allowlist` response no longer lists the allowed ranges.
- PyJWT 2.10.0 (CVE-2024-53861) is excluded from the `jwt` extra.

### Added

- `jwt_bearer(required_claims=...)`, for example `("exp",)` to reject tokens that never expire.
- `WWW-Authenticate: Bearer` challenges on the 401 responses of `bearer_token`, `jwt_bearer` and
  `oauth2_introspection`.
- `api_key`, `session_cookie` and `ip_allowlist` work on WebSocket gateways, where they used to
  refuse every connection that needed a cookie, a query parameter or the client address.
- Exceptions swallowed into a 401 are logged on the `lauren_guards` logger.
- `llms.txt`, `llms-full.txt`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md` and a
  usage skill.

### Changed

- **Requires `lauren>=1.12.0`** (was 1.0.0).
- `@public` now works: no guard honoured it before. It lifts inherited authentication and
  authorization guards; guards at the same level, `csrf` and `ip_allowlist` still run. Check
  existing uses of `@public` before upgrading, because those routes become reachable.
- A sync `basic_auth` verifier runs in a worker thread and must be thread-safe.
- `jwt_bearer` answers 503 when the JWKS endpoint is unavailable and no usable keys are cached (was
  500), and keeps using cached keys for up to an hour past their TTL.
- A `public_key` that cannot be used, an empty `audience` and control characters in `realm` raise
  `ValueError` when the guard is built. `jwt_bearer(jwks_url=...)` without `httpx` raises
  `ImportError` there too.
- `BcryptHasher.hash` raises `ValueError` above 72 bytes on every bcrypt version. `verify` still
  accepts hashes that older versions made from longer passwords.
- `basic_auth_challenge_handler` keeps other headers of the error and quotes the realm.

### Fixed

- Non-ASCII bytes in a session cookie, a CSRF header or Basic credentials caused a 500.
- One unsupported or encryption key in a JWKS document made every request fail.
- A JWT whose algorithm does not fit the key caused a 500; it is a 401.
- Sync callables that return an awaitable work as verifiers.
- A blank `api_key` header no longer hides a key in a later location.
- IPv4-mapped IPv6 addresses and `ip:port` entries are understood by `ip_allowlist`.
- Documentation examples run, and signatures match the code.

### Removed

- The published `dev` extra; development tools moved to a dependency group.

## [0.1.1] — 2026-08-22

### Changed

- README examples verified against the real API surface: `ip_allowlist` is
  keyword-only (`allow=[...]`), `AuthUser` is a mutable `slots` dataclass (not
  frozen), authorization failures raise `ForbiddenError` (403) rather than
  returning `False`, and missing imports / unused imports in the example
  snippets were fixed.
- Changelog documents the `[0.1.0]` release that shipped previously as a git
  tag only; `0.1.1` is the first build published to PyPI.

## [0.1.0] — 2026-04-28

### Added

- `bearer_token(verify, *, realm, scheme)` — configurable Bearer token guard with sync/async verifier support.
- `basic_auth(verify, *, realm)` — HTTP Basic authentication guard; emits a `WWW-Authenticate` challenge on rejection.
- `basic_auth_challenge_handler` — companion `@exception_handler` that renders `401 + WWW-Authenticate`.
- `api_key(verify, *, header, query_param)` — API key guard supporting header and query-string delivery.
- `jwt_bearer(*, secret, algorithm, jwks_url, audience, issuer)` — JWT validation guard (requires `pyjwt`; RS256/ES256 support requires `cryptography`).
- `oauth2_introspection(introspect_url, *, client_id, client_secret)` — RFC 7662 token-introspection guard (requires `httpx`).
- `session_cookie(store, *, cookie_name, secret)` — session-cookie authentication guard.
- `require_authenticated` — authorization guard that demands a populated `request.state.user`.
- `require_roles(*roles)` — authorization guard that checks `AuthUser.roles` membership.
- `require_scopes(*scopes)` — authorization guard that checks `AuthUser.scopes` membership.
- `csrf(*, cookie_name, header_name)` — double-submit-cookie CSRF protection guard.
- `ip_allowlist(*cidrs)` — IP allowlist guard; supports CIDR notation and exact IPs.
- `AuthUser` — principal record (`id`, `roles`, `scopes`, `credential_type`, `extra`).
- `BcryptHasher` — bcrypt-based password hasher (requires `bcrypt`).
- `Argon2Hasher` — Argon2-based password hasher (requires `argon2-cffi`).
- `PasswordHasher` — Protocol that both hashers satisfy.
- `generate_token(nbytes)` — cryptographically secure token generator.
- `InMemorySessionStore` — in-process `SessionStore` implementation for development and testing.
- `SessionStore` — `Protocol` type for custom session backends.
- `sign_cookie(value, secret)` / `verify_cookie(signed, secret)` — HMAC-SHA256 cookie signing utilities.
- `IS_PUBLIC_KEY` constant and `@public` decorator — opt-out metadata key for routes that bypass all guards.
- All guard factories return `@injectable(scope=Scope.SINGLETON)` classes so the DI container manages their lifecycle.

[Unreleased]: https://github.com/lauren-framework/lauren-guards/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/lauren-framework/lauren-guards/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lauren-framework/lauren-guards/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/lauren-framework/lauren-guards/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/lauren-framework/lauren-guards/releases/tag/v0.1.0
