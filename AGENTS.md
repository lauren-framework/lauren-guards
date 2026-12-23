# AGENTS.md

Rules for anyone, human or agent, changing `lauren-guards`. `CLAUDE.md` only points here.

## Never run the full test suite locally

This overrides every other instruction, habit or skill. Do **not** run `nox -s tests`,
`nox -s tests_floor`, bare `pytest`, `pytest tests`, or the whole suite split into pieces.

- Locally: `uv run nox` (static gates, no tests) plus the test files that cover your change:
  `uv run nox -s tests_target -- tests/unit/test_jwt.py`.
- The full suite runs in GitHub Actions on `dev`. The flow is: change, merge to `dev`, full CI
  on `dev`, green, merge `dev` to `main`, tag.
- Pull requests target `dev`. Checks on the pull request do not replace the run on `dev`.
- Hooks must not run the full suite either.

## Where things are

| Task | Files |
|---|---|
| Principal, `@public` semantics, shared request access, challenges | `lauren_guards/_common.py` |
| JWT verification / JWKS fetching and caching | `lauren_guards/jwt.py` / `_jwks.py` |
| Introspection and its caches | `lauren_guards/oauth2.py` |
| Session store, cookie signing, session guard | `lauren_guards/sessions.py` |
| Basic auth and the browser challenge handler | `lauren_guards/basic.py` |
| Bearer, API key, roles and scopes | `bearer.py`, `api_key.py`, `authz.py` |
| CSRF, IP allowlist, Origin allowlist | `csrf.py`, `ip.py`, `origin.py` |
| Password hashing, random tokens | `lauren_guards/passwords.py` |
| Security regression tests | `tests/unit/test_hardening.py` |
| `@public` and WebSocket behaviour end to end | `tests/integration/test_public_and_websocket.py` |
| Documentation is executed by | `tests/unit/test_docs.py` |

## Invariants

1. **Fail closed.** Anything unexpected denies: 401 for a credential, 403 for a permission, 503
   only when a token could not be judged. No client input may end in a 500.
2. **Misconfiguration fails in the factory**, with a `ValueError` or `ImportError` naming the
   argument, not on the first request.
3. **Secrets are compared as bytes with `hmac.compare_digest`.** It raises on non-ASCII `str`,
   which any client can send.
4. **State an anonymous client can grow is bounded**: caches, forced JWKS refreshes, sessions.
5. **`X-Forwarded-For` is read only when the direct peer is a trusted proxy.**
6. **`@public` lifts inherited authentication and authorization guards only.** Guards at the same
   level run, and so do `csrf`, `ip_allowlist` and `origin_allowlist`.
7. **Guards work on `Request` and on `WsUpgradeRequest`**, which has no `cookies`,
   `query_params` or `ClientInfo`. Use the helpers in `_common.py`.
8. **Never log or return** a token, password, cookie value or the configured IP ranges.
9. Optional dependencies are imported inside functions; `import lauren_guards` needs `lauren` only.
10. Only documented `lauren` API, at or above the floor in `pyproject.toml`. The `tests_floor` job
    proves the floor: raise it in the same commit that needs it.

## Definition of done

- A test that fails without the change, run through `tests_target`.
- `uv run nox` is green.
- New or changed public names: `__all__`, `llms-full.txt`, `docs/reference.md` and the guide page.
- `CHANGELOG.md` under `## [Unreleased]`; changed defaults go under "Changed" or "Security".
- The coverage floor in `pyproject.toml` only goes up.
- No version edits, tags or uploads: releases come from a `v*` tag pushed by a maintainer.
