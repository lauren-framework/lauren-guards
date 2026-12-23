# Password Hashing

`lauren-guards` ships two production-grade password hashers behind a
common `PasswordHasher` protocol, plus a secure token generator.

## `PasswordHasher` (Protocol)

```python
from typing import Protocol


class PasswordHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, password: str, hashed: str) -> bool: ...
```

Both built-in hashers implement it. `hash` produces a self-describing
hash (algorithm + parameters + salt embedded), and `verify` returns
`False` — never raises — for wrong passwords *and* malformed hashes, so
your auth flow can branch on the boolean.

Depend on the protocol, not the concrete class, so hashers can be swapped:

```python
from lauren_guards import PasswordHasher


def auth_service(hasher: PasswordHasher): ...
```

## Do not block the event loop

Hashing takes tens to hundreds of milliseconds of CPU. In async code run it in
a thread; both libraries release the GIL:

```python
import asyncio


async def check(hasher: PasswordHasher, password: str, stored: str) -> bool:
    return await asyncio.to_thread(hasher.verify, password, stored)
```

A sync verifier passed to `basic_auth` is moved to a thread for you.

## `BcryptHasher(*, rounds=12)`

Requires: `pip install "lauren-guards[bcrypt]"`.

```python
from lauren_guards import BcryptHasher

hasher = BcryptHasher(rounds=12)  # 4..31; 12 is a sensible modern baseline

stored = hasher.hash("hunter2")
assert hasher.verify("hunter2", stored) is True
assert hasher.verify("wrong", stored) is False
```

bcrypt reads at most 72 bytes, so `hash` raises `ValueError` for a longer
password (count UTF-8 bytes, not characters). `verify` still accepts hashes
that older bcrypt versions made from longer passwords. Use `Argon2Hasher` if
you need long passphrases.

`rounds` is the bcrypt cost factor (must be 4–31). Each hash uses a random
salt, so the same password hashes differently every time.

## `Argon2Hasher(...)`

Requires: `pip install "lauren-guards[argon2]"`.

```python
from lauren_guards import Argon2Hasher

hasher = Argon2Hasher()  # defaults follow the OWASP cheat sheet
```

Parameters (all keyword-only, all optional):

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `time_cost` | `2` | Iterations |
| `memory_cost` | `19_456` (19 MiB) | Memory used per hash |
| `parallelism` | `1` | Threads |
| `hash_len` | `32` | Output length (bytes) |
| `salt_len` | `16` | Random salt length (bytes) |

Argon2id is memory-hard (resists GPU/ASIC attacks) and is OWASP's
recommendation for new applications.

## Upgrading stored hashes

Raising `rounds` or the argon2 costs affects new hashes only. The password is known only while
somebody logs in, so upgrade the stored hash then:

```python
current = BcryptHasher(rounds=12)
stored = BcryptHasher(rounds=10).hash("hunter2")

if current.verify("hunter2", stored) and current.needs_rehash(stored):
    stored = current.hash("hunter2")  # and save it

assert not current.needs_rehash(stored)
```

Both hashers have `needs_rehash`. It is not part of the `PasswordHasher` protocol, so existing
custom hashers stay valid.

## `generate_token(length=32)`

URL-safe, cryptographically secure random token (wraps
`secrets.token_urlsafe`):

```python
from lauren_guards import generate_token

token = generate_token()  # ~32 chars, URL-safe
session_id = generate_token(48)
```

Raises `ValueError` for `length < 8`. Useful for session ids, API keys,
password-reset tokens, and CSRF cookie values.

## Picking a hasher

- **bcrypt** — the industry standard since 1999; widely supported across
  languages and tools.
- **argon2** — PHC winner (2015), memory-hard; recommended by OWASP for
  new apps.

Both are interchangeable behind `PasswordHasher`, so migrating is a
one-line change (store both old and new hashes side-by-side during a
transition window: `verify` against the format prefix).
