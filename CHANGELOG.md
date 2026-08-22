# Changelog

All notable changes to `lauren-guards` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Python 3.14 support: added to the CI test matrix, nox `SUPPORTED_PYTHONS`,
  and the package classifiers.
- GitHub Pages deployment: the documentation site now builds and publishes to
  `https://lauren-framework.github.io/lauren-guards/` on every push to `main`
  (`.github/workflows/pages.yml`).

### Changed

- Project is publish-ready: coverage raised above 90% (currently 91.78%) with
  the failing bcrypt/argon2 hasher tests fixed and new RS256/JWKS/audience
  JWT tests added.
- Build metadata corrected to the real project URLs
  (`lauren-framework/lauren-guards`); the local-path `lauren` override was
  removed so the package publishes against PyPI `lauren>=1.0.0`.
- CI and nox sessions cleaned up: sibling-repo installs and placeholder
  organization references removed; lint, tests, typecheck, and docs all run
  clean.
- Documentation brought in line with the public API; `mkdocs build --strict`
  passes with no broken links or warnings.
- Added a GitHub Actions release pipeline: `v*` tags build the distribution,
  run `twine check`, perform a TestPyPI dry-run, and publish to PyPI via
  trusted publishing (OIDC). CI enforces the >90% coverage gate.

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

[Unreleased]: https://github.com/lauren-framework/lauren-guards/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/lauren-framework/lauren-guards/releases/tag/v0.1.0
