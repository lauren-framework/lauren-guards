# Changelog

All notable changes to `lauren-guards` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[Unreleased]: https://github.com/lauren-framework/lauren-guards/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/lauren-framework/lauren-guards/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/lauren-framework/lauren-guards/releases/tag/v0.1.0
