# Password Hashing

`lauren-guards` ships two production-grade password hashers and a `PasswordHasher` Protocol.

## BcryptHasher

Requires: `pip install "lauren-guards[bcrypt]"`

```python
from lauren_guards import BcryptHasher

hasher = BcryptHasher(rounds=12)

# Hash a password
hashed = hasher.hash("my-password")

# Verify
assert hasher.verify("my-password", hashed) is True
assert hasher.verify("wrong", hashed) is False
```

**Parameters:**

| Parameter | Default | Description |
|-----------|---------|-------------|
| `rounds` | `12` | bcrypt work factor (2^rounds iterations). Higher = slower = more secure. |

## Argon2Hasher

Requires: `pip install "lauren-guards[argon2]"`

```python
from lauren_guards import Argon2Hasher

hasher = Argon2Hasher()

hashed = hasher.hash("my-password")
assert hasher.verify("my-password", hashed) is True
```

## PasswordHasher Protocol

Both hashers satisfy this protocol, making them interchangeable:

```python
from lauren_guards import PasswordHasher

def register_user(username: str, password: str, hasher: PasswordHasher) -> dict:
    return {"username": username, "password_hash": hasher.hash(password)}
```

## generate_token

Cryptographically-secure random token generator (uses `secrets.token_hex`):

```python
from lauren_guards import generate_token

token = generate_token()        # 32 bytes → 64 hex chars (default)
token = generate_token(16)      # 16 bytes → 32 hex chars
```

**Parameters:**

| Parameter | Default | Description |
|-----------|---------|-------------|
| `nbytes` | `32` | Number of random bytes (output is `2 * nbytes` hex characters). |
