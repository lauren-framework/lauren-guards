"""JWKS fetching and caching for :func:`lauren_guards.jwt_bearer`.

The ``kid`` that selects a key comes from an *unverified* token header, so
everything here has to stay bounded when an anonymous client sends garbage:
unknown ``kid`` values may force only one refresh per ``REFRESH_COOLDOWN``, and
an unreachable issuer is retried once per ``FAILURE_COOLDOWN`` rather than once
per request.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

from lauren.exceptions import ServiceUnavailableError

from ._common import logger

# Seconds between refreshes caused by an unknown ``kid``.
REFRESH_COOLDOWN = 10.0
# Seconds to wait before contacting an issuer that just failed.
FAILURE_COOLDOWN = 5.0
# How long past its TTL a document may still be used while the issuer is down.
STALE_GRACE = 3600.0

# Signature algorithm families each key type can verify. Binding them here
# keeps a public RSA/EC key from ever being used as an HMAC secret.
_KTY_ALGORITHMS = {
    "RSA": ("RS", "PS"),
    "EC": ("ES",),
    "OKP": ("EdDSA",),
    "oct": ("HS",),
}


@dataclass(frozen=True, slots=True)
class SigningKey:
    """One usable verification key from the document."""

    key: Any
    kty: str
    alg: str | None

    def allows(self, algorithm: str) -> bool:
        """Whether a token signed with ``algorithm`` may be checked by this key."""
        if self.alg is not None and algorithm != self.alg:
            return False
        return algorithm.startswith(_KTY_ALGORITHMS.get(self.kty, ()))


def parse_jwks(document: Any) -> dict[str, SigningKey]:
    """Return the signature keys of ``document`` by ``kid``.

    Issuers publish keys this package cannot or must not use next to the ones
    it needs (encryption keys, new curves). Those are skipped, so one of them
    does not take down authentication.
    """
    from jwt import PyJWK

    entries = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise ValueError("JWKS document has no 'keys' array")
    keys: dict[str, SigningKey] = {}
    for entry in entries:
        kid = entry.get("kid") if isinstance(entry, dict) else None
        if not isinstance(kid, str) or not kid or kid in keys:
            continue
        operations = entry.get("key_ops")
        if entry.get("use", "sig") != "sig" or (
            isinstance(operations, list) and "verify" not in operations
        ):
            continue
        try:
            key = PyJWK(entry).key
        except Exception as exc:
            # PyJWT raises several unrelated types here depending on its version.
            logger.debug("skipping unusable JWKS key %r: %s", kid, exc)
            continue
        alg = entry.get("alg")
        keys[kid] = SigningKey(key=key, kty=str(entry.get("kty")), alg=alg)
    return keys


class JwksCache:
    """Single-flight cache of one issuer's JWKS document."""

    def __init__(self, url: str, ttl: float) -> None:
        self._url = url
        self._ttl = ttl
        self._keys: dict[str, SigningKey] = {}
        self._fetched_at: float | None = None
        self._refreshed_at: float | None = None
        self._failed_at: float | None = None
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> SigningKey | None:
        """The key for ``kid``, or ``None`` when the issuer does not publish it.

        Raises :class:`ServiceUnavailableError` when no usable document could
        be obtained: the token was never judged, so 401 would be a lie.
        """
        if self._is_fresh() and kid in self._keys:
            return self._keys[kid]
        async with self._lock:
            if not self._is_fresh():
                await self._refresh_expired()
            if kid not in self._keys and self._may_force_refresh():
                self._refreshed_at = time.monotonic()
                await self._fetch()
            return self._keys.get(kid)

    def _age(self, since: float | None) -> float:
        return float("inf") if since is None else time.monotonic() - since

    def _is_fresh(self) -> bool:
        return self._age(self._fetched_at) < self._ttl

    def _may_force_refresh(self) -> bool:
        return (
            self._age(self._refreshed_at) >= REFRESH_COOLDOWN
            and self._age(self._failed_at) >= FAILURE_COOLDOWN
        )

    async def _refresh_expired(self) -> None:
        cooling_down = self._age(self._failed_at) < FAILURE_COOLDOWN
        if not cooling_down and await self._fetch():
            return
        if self._age(self._fetched_at) < self._ttl + STALE_GRACE:
            return
        raise ServiceUnavailableError(
            "token signing keys are unavailable", retry_after=int(FAILURE_COOLDOWN)
        )

    async def _fetch(self) -> bool:
        """Replace the document; on failure keep the old one and return ``False``."""
        import httpx

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(self._url)
                response.raise_for_status()
                keys = parse_jwks(response.json())
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            logger.warning("could not fetch JWKS from %s: %r", self._url, exc)
            self._failed_at = time.monotonic()
            return False
        if not keys:
            logger.warning("JWKS from %s contains no usable signing key", self._url)
        self._keys = keys
        self._fetched_at = time.monotonic()
        self._failed_at = None
        return True
