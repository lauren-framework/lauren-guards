"""Unit tests for password-hashing utilities."""

from __future__ import annotations

import pytest

from lauren_guards import (
    Argon2Hasher,
    BcryptHasher,
    PasswordHasher,
    generate_token,
)


class TestBcryptHasher:
    def test_hash_and_verify_roundtrip(self):
        h = BcryptHasher(rounds=4)  # cheap rounds for test speed
        stored = h.hash("hunter2")
        assert h.verify("hunter2", stored)

    def test_wrong_password_returns_false(self):
        h = BcryptHasher(rounds=4)
        stored = h.hash("right")
        assert not h.verify("wrong", stored)

    def test_each_hash_is_distinct(self):
        # Random salt → same input gives different hashes.
        h = BcryptHasher(rounds=4)
        a = h.hash("same-password")
        b = h.hash("same-password")
        assert a != b
        assert h.verify("same-password", a)
        assert h.verify("same-password", b)

    def test_invalid_rounds_rejected(self):
        with pytest.raises(ValueError):
            BcryptHasher(rounds=2)
        with pytest.raises(ValueError):
            BcryptHasher(rounds=99)

    def test_malformed_hash_returns_false(self):
        h = BcryptHasher(rounds=4)
        # Doesn't raise — returns False so callers can branch.
        assert h.verify("anything", "not-a-real-hash") is False

    def test_satisfies_password_hasher_protocol(self):
        h = BcryptHasher(rounds=4)
        assert isinstance(h, PasswordHasher)


class TestArgon2Hasher:
    def test_hash_and_verify_roundtrip(self):
        h = Argon2Hasher()
        stored = h.hash("hunter2")
        assert h.verify("hunter2", stored)

    def test_wrong_password_returns_false(self):
        h = Argon2Hasher()
        assert not h.verify("wrong", h.hash("right"))

    def test_malformed_hash_returns_false(self):
        h = Argon2Hasher()
        assert h.verify("anything", "garbage") is False

    def test_satisfies_password_hasher_protocol(self):
        assert isinstance(Argon2Hasher(), PasswordHasher)


class TestGenerateToken:
    def test_default_length_reasonable(self):
        t = generate_token()
        assert len(t) >= 8

    def test_uniqueness(self):
        tokens = {generate_token() for _ in range(50)}
        assert len(tokens) == 50

    def test_short_length_rejected(self):
        with pytest.raises(ValueError):
            generate_token(length=4)

    def test_url_safe_chars(self):
        # token_urlsafe → only A-Z, a-z, 0-9, -, _
        t = generate_token(64)
        assert all(c.isalnum() or c in "-_" for c in t)
