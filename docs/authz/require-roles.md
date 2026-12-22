# `require_roles`

`require_roles(*roles, require_all=False)` — builds a guard that requires `AuthUser.roles` to cover the given roles.

## Signature

```python
def require_roles(*roles: str, require_all: bool = False) -> type: ...
```

## Semantics

Roles are **OR by default**: the user must possess at least one of
the listed roles (classic RBAC "any-of").

| `require_all` | Meaning |
|---------------|---------|
| `False` (default) | user has **at least one** of `roles` (OR) |
| `True` | user has **all** of `roles` (AND) |

## Examples

```python
from lauren_guards import require_roles

AdminOnly = require_roles("admin")
Billing = require_roles("admin", "billing.manager")  # either
DeleteTenant = require_roles("admin", "audit.confirm", require_all=True)  # both
```

Attach them with `@use_guards(...)`, after an authentication guard. Matching is exact and
case-sensitive.

## Behaviour

- No `AuthUser` on state → `UnauthorizedError` (401).
- User present but roles don't satisfy the requirement → `ForbiddenError`
  (403).

## Where roles come from

Authentication guards populate `AuthUser.roles` from the credential — for
`jwt_bearer`, configure `role_claim` to map custom claim layouts (e.g.
Keycloak's `realm_access.roles`).

## Related

- [require_authenticated](require-authenticated.md) — just needs a user.
- [require_scopes](require-scopes.md) — gate by OAuth scopes.
