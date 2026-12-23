"""Password hashing utilities.

A thin wrapper around the two production-grade Python password hashers:

* **bcrypt** (default) — the industry standard since 1999; widely
  available, well-understood, supported by every framework. Tunable
  cost factor (``rounds``) so deployments can crank up CPU work as
  hardware improves.
* **argon2** — winner of the Password Hashing Competition (2015);
  memory-hard so resists GPU/ASIC attacks better than bcrypt. Tunable
  time/memory/parallelism. Recommended by OWASP for new apps.

Both hashers implement the same :class:`PasswordHasher` Protocol so
the rest of this package — and your application — can be hasher-agnostic.

The module degrades gracefully: importing this file with NEITHER
``bcrypt`` nor ``argon2-cffi`` installed succeeds, and the absence of
hashers only blows up when a user actually tries to construct one.

Example
-------

>>> from lauren_guards.passwords import BcryptHasher
>>> hasher = BcryptHasher()
>>> stored = hasher.hash("hunter2")
>>> hasher.verify("hunter2", stored)
True
>>> hasher.verify("wrong", stored)
False

The :class:`PasswordHasher` Protocol is what every authentication
verifier in your codebase should depend on, never a concrete class —
swapping bcrypt → argon2 (or wrapping with a custom pepper) becomes
a one-line DI registration change.
"""

from __future__ import annotations

import secrets
from typing import Protocol, runtime_checkable


@runtime_checkable
class PasswordHasher(Protocol):
    """Structural protocol for password hashers.

    Implementations must:

    * produce a self-describing hash (so verification doesn't need to
      remember which algorithm or parameters produced the value);
    * use a random salt per hash;
    * be safe against timing attacks in :meth:`verify`;
    * raise no exception for the "wrong password" case — return
      ``False`` instead, so guards can branch on the boolean.
    """

    def hash(self, password: str) -> str: ...

    def verify(self, password: str, hashed: str) -> bool: ...


# ---------------------------------------------------------------------------
# bcrypt
# ---------------------------------------------------------------------------


_BCRYPT_MAX_BYTES = 72


class BcryptHasher:
    """Hash and verify passwords with bcrypt.

    Args:
        rounds: bcrypt cost factor (4-31). Default 12 — a sensible
            modern baseline (~250ms per hash on a typical server).
            Increase as hardware improves.

    Raises:
        ImportError: if the ``bcrypt`` package isn't installed. Catch
            this and fall back to :class:`Argon2Hasher` if you've
            opted into the ``[argon2]`` extra instead.
    """

    __slots__ = ("_bcrypt", "_rounds")

    def __init__(self, *, rounds: int = 12) -> None:
        try:
            import bcrypt
        except ImportError as exc:  # pragma: no cover - exercised when extra absent
            raise ImportError(
                "BcryptHasher requires the 'bcrypt' package. "
                "Install with: pip install lauren-guards[bcrypt]"
            ) from exc
        if not 4 <= rounds <= 31:
            raise ValueError(f"BcryptHasher.rounds must be 4..31; got {rounds}")
        self._rounds = rounds
        self._bcrypt = bcrypt

    def hash(self, password: str) -> str:
        """Hash ``password``; more than 72 UTF-8 bytes raise ``ValueError``.

        bcrypt ignores everything after byte 72. bcrypt 5 refuses such input
        and bcrypt 4 truncated it silently; refusing on both keeps two long
        passwords with a common prefix from being interchangeable.
        """
        raw = password.encode("utf-8")
        if len(raw) > _BCRYPT_MAX_BYTES:
            raise ValueError("bcrypt passwords must not exceed 72 bytes")
        salt = self._bcrypt.gensalt(rounds=self._rounds)
        return self._bcrypt.hashpw(raw, salt).decode("ascii")

    def verify(self, password: str, hashed: str) -> bool:
        try:
            # Truncate like bcrypt < 5 did, so hashes it stored for longer
            # passwords keep verifying.
            return self._bcrypt.checkpw(
                password.encode("utf-8")[:_BCRYPT_MAX_BYTES], hashed.encode("ascii")
            )
        except (ValueError, TypeError):
            # Malformed hash — treat as a non-match so the caller can
            # still compare-against-dummy to avoid timing leaks.
            return False

    def needs_rehash(self, hashed: str) -> bool:
        """Whether ``hashed`` was made with other settings than this hasher's.

        Check it after a successful :meth:`verify`, the only moment the
        password is known, and store a new :meth:`hash` when it is true. A
        hash of another algorithm needs one too.
        """
        parts = hashed.split("$")
        return (
            len(parts) != 4
            or parts[1] not in ("2a", "2b", "2y")
            or parts[2] != f"{self._rounds:02d}"
        )


# ---------------------------------------------------------------------------
# argon2
# ---------------------------------------------------------------------------


class Argon2Hasher:
    """Hash and verify passwords with argon2id.

    Defaults follow the [OWASP cheat sheet][owasp]:

    * ``time_cost=2`` — number of iterations
    * ``memory_cost=19_456`` (19 MiB) — memory used per hash
    * ``parallelism=1`` — single-threaded
    * ``hash_len=32`` — output length in bytes
    * ``salt_len=16`` — random salt length

    [owasp]: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

    Raises:
        ImportError: if the ``argon2-cffi`` package isn't installed.
    """

    __slots__ = ("_hasher",)

    def __init__(
        self,
        *,
        time_cost: int = 2,
        memory_cost: int = 19_456,
        parallelism: int = 1,
        hash_len: int = 32,
        salt_len: int = 16,
    ) -> None:
        try:
            from argon2 import PasswordHasher as _PH
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "Argon2Hasher requires the 'argon2-cffi' package. "
                "Install with: pip install lauren-guards[argon2]"
            ) from exc
        self._hasher = _PH(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
        )

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password: str, hashed: str) -> bool:
        try:
            from argon2.exceptions import InvalidHashError, VerificationError
        except ImportError:  # pragma: no cover
            return False
        try:
            return self._hasher.verify(hashed, password)
        except (VerificationError, InvalidHashError, ValueError):
            # VerificationError also covers a hash that starts like an argon2
            # one but cannot be decoded.
            return False

    def needs_rehash(self, hashed: str) -> bool:
        """Whether ``hashed`` was made with other settings than this hasher's.

        See :meth:`BcryptHasher.needs_rehash`.
        """
        from argon2.exceptions import InvalidHashError

        try:
            return self._hasher.check_needs_rehash(hashed)
        except (InvalidHashError, ValueError):
            return True


# ---------------------------------------------------------------------------
# Helpers — secure secret generation
# ---------------------------------------------------------------------------


def generate_token(length: int = 32) -> str:
    """Return a URL-safe random token of approximately ``length`` chars.

    Wraps :func:`secrets.token_urlsafe`. Useful for generating session
    ids, API keys, password-reset tokens, CSRF cookie values — any
    high-entropy string that should never be guessable.
    """
    if length < 8:
        raise ValueError("generate_token length must be ≥ 8")
    # secrets.token_urlsafe takes the *byte* count; result length is ~33% larger.
    nbytes = max(6, length * 3 // 4)
    return secrets.token_urlsafe(nbytes)


__all__ = [
    "PasswordHasher",
    "BcryptHasher",
    "Argon2Hasher",
    "generate_token",
]
