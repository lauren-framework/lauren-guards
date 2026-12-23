"""Cookie-based session authentication.

For traditional server-rendered apps (and APIs that pair them) the
canonical authentication mechanism is a **signed session cookie**:
the client receives a cookie at login (set by some `/login` endpoint
the application owns), and every subsequent request rides on it.

This module ships:

* :class:`SessionStore` — Protocol every store implements.
* :class:`InMemorySessionStore` — process-local default. Fine for
  development; for production with multiple workers, swap in a
  Redis-backed implementation.
* :class:`Session` — value record produced by the store.
* :func:`session_cookie` — guard that reads the configured cookie,
  hands the value to the store, and writes an :class:`AuthUser` to
  ``request.state.user``. The cookie value is **HMAC-signed** so a
  client can't forge a session id without the server-side secret.

The guard does **not** implement the login endpoint — that's the
application's responsibility. The pattern is::

    @injectable()
    class Sessions:
        def __init__(self, store: SessionStore) -> None:
            self.store = store

    @controller("/auth")
    class AuthController:
        @post("/login")
        async def login(self, body: Json[LoginBody], sessions: Sessions) -> Response:
            # ... verify password ...
            session = await sessions.store.create(user_id="u-42", ttl_seconds=3600)
            signed = sign_cookie(session.id, secret=SESSION_SECRET)
            return Response.json({"ok": True}).with_cookie(
                "lauren_session", signed,
                http_only=True, secure=True, same_site="lax",
            )

Always create a *new* session at login (and after a privilege change) and
delete the previous one: reusing an id that existed before authentication is
how session fixation works.

The matching guard then reads ``lauren_session``, verifies the
signature, and populates the user.
"""

from __future__ import annotations

import hmac
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any, Protocol, runtime_checkable

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import (
    HTTPError,
    ServiceUnavailableError,
    UnauthorizedError,
)

from ._common import (
    AuthUser,
    _as_strings,
    _cookies,
    _is_public,
    _resolve_verifier,
    _set_user,
    logger,
)
from .passwords import generate_token

# ---------------------------------------------------------------------------
# Cookie signing — HMAC-SHA256 prevents the client forging a session id.
# ---------------------------------------------------------------------------

# Format: "<session_id>.<base64url(hmac)>". Tightly controlled so callers
# don't accidentally introduce ambiguity (e.g. "." appearing inside the id).
_SEP = "."


# One secret, or the current one followed by retired ones that still verify.
Secret = str | bytes | Sequence[str | bytes]


def _signing_keys(secret: Secret) -> tuple[bytes, ...]:
    """``secret`` as bytes; an empty one would let anybody forge a cookie."""
    secrets = (secret,) if isinstance(secret, (str, bytes)) else tuple(secret)
    if not secrets or not all(secrets):
        raise ValueError("the session signing secret must not be empty")
    return tuple(s.encode("utf-8") if isinstance(s, str) else s for s in secrets)


def sign_cookie(session_id: str, *, secret: Secret) -> str:
    """Return ``"<id>.<sig>"`` where ``<sig>`` is the HMAC of ``id``.

    The application's login flow calls this after creating a session
    in the store, then sets the result as the value of the session
    cookie. The :func:`session_cookie` guard reverses the operation
    on every request.

    The HMAC is keyed on a server-side secret so a client who guesses
    a session id can't forge a valid cookie without it. Given several
    secrets, the first one signs.
    """
    key = _signing_keys(secret)[0]
    if _SEP in session_id:
        raise ValueError(f"session_id must not contain {_SEP!r}; got {session_id!r}")
    sig = hmac.new(key, session_id.encode("utf-8"), sha256).hexdigest()
    return f"{session_id}{_SEP}{sig}"


def verify_cookie(value: str, *, secret: Secret) -> str | None:
    """Return the session id if the signature matches; ``None`` otherwise.

    Constant-time comparison via :func:`hmac.compare_digest` prevents
    timing attacks against the signature. Given several secrets, a
    signature by any of them is accepted.
    """
    keys = _signing_keys(secret)
    session_id, sep, sig = value.rpartition(_SEP)
    if not sep:
        return None
    raw_id = session_id.encode("utf-8", "surrogatepass")
    # Compare bytes: compare_digest() raises on non-ASCII strings, which any
    # client can put in a cookie.
    raw_sig = sig.encode("utf-8", "surrogatepass")
    for key in keys:
        expected = hmac.new(key, raw_id, sha256).hexdigest()
        if hmac.compare_digest(raw_sig, expected.encode()):
            return session_id
    return None


# ---------------------------------------------------------------------------
# Session record + store
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Session:
    """One session row.

    The application controls everything inside ``data`` — the store
    is just persistence. ``user_id`` is conventionally where the
    authenticated subject lives.
    """

    id: str
    user_id: str
    data: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    expires_at: float | None = None


@runtime_checkable
class SessionStore(Protocol):
    """Pluggable session store.

    Implementations must be safe under concurrent access.
    """

    async def create(
        self,
        *,
        user_id: str,
        data: dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> Session: ...

    async def get(self, session_id: str) -> Session | None: ...

    async def delete(self, session_id: str) -> None: ...


# Seconds between sweeps of expired sessions in the in-memory store.
_SWEEP_INTERVAL = 60.0


def _expired(session: Session) -> bool:
    return session.expires_at is not None and time.time() >= session.expires_at


class InMemorySessionStore:
    """Process-local session store.

    Fine for development and single-worker deployments. Multi-worker
    production should swap in a Redis-backed store with the same
    surface.

    Expired sessions are dropped when read and swept at most once a minute
    while new ones are created. A session created without ``ttl_seconds``
    lives until it is deleted.
    """

    # No lock: no method awaits while touching the dict.
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._next_sweep = 0.0

    def _sweep(self) -> None:
        """Forget expired sessions whose cookie never came back."""
        now = time.time()
        if now < self._next_sweep:
            return
        self._next_sweep = now + _SWEEP_INTERVAL
        for sid, sess in list(self._sessions.items()):
            if _expired(sess):
                self._sessions.pop(sid, None)

    async def create(
        self,
        *,
        user_id: str,
        data: dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> Session:
        sid = generate_token(32)
        # Use ``is not None`` so a caller can pass ttl_seconds=0 to mean
        # "already expired" (useful for cookie-revocation flows).
        expires_at = time.time() + ttl_seconds if ttl_seconds is not None else None
        sess = Session(
            id=sid,
            user_id=user_id,
            data=dict(data or {}),
            expires_at=expires_at,
        )
        self._sweep()
        self._sessions[sid] = sess
        return sess

    async def get(self, session_id: str) -> Session | None:
        sess = self._sessions.get(session_id)
        if sess is None:
            return None
        if _expired(sess):
            self._sessions.pop(session_id, None)
            return None
        return sess

    async def delete(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------


SessionUserBuilder = Callable[[Session], Awaitable[AuthUser | None] | AuthUser | None]


def session_cookie(
    *,
    store: SessionStore,
    secret: Secret,
    cookie_name: str = "lauren_session",
    user_builder: SessionUserBuilder | None = None,
    realm: str = "lauren",
) -> type:
    """Build a configured session-cookie guard class.

    Parameters
    ----------
    store:
        :class:`SessionStore` implementation. Use
        :class:`InMemorySessionStore` for development; a Redis-backed
        store in production.
    secret:
        HMAC key for verifying the cookie value. To rotate it without
        logging everybody out, pass ``[new, old]`` here and to
        :func:`sign_cookie`, and drop ``old`` once its sessions have
        expired. Replacing it outright invalidates every active cookie.
    cookie_name:
        Cookie to read from the request. Default ``"lauren_session"``.
    user_builder:
        Optional callable ``(Session) -> AuthUser | None`` to convert
        a stored session into the public :class:`AuthUser`. The
        default reads ``session.user_id`` and ``session.data["roles"]``
        / ``session.data["scopes"]`` if present.
    realm:
        Surfaced in error responses.
    """
    cfg_store = store
    cfg_secret = _signing_keys(secret)  # reject an unusable secret at startup
    cfg_cookie_name = cookie_name
    cfg_realm = realm

    if user_builder is None:

        def _default_builder(sess: Session) -> AuthUser:
            return AuthUser(
                id=sess.user_id,
                roles=_as_strings(sess.data.get("roles")),
                scopes=_as_strings(sess.data.get("scopes"), split=True),
                claims=dict(sess.data),
                credential_type="session",
            )

        cfg_builder = _resolve_verifier(_default_builder)
    else:
        cfg_builder = _resolve_verifier(user_builder)

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        request = ctx.request
        cookie_value = _cookies(request).get(cfg_cookie_name)
        if not cookie_value:
            raise UnauthorizedError(
                "missing session",
                detail={"realm": cfg_realm},
            )

        session_id = verify_cookie(cookie_value, secret=cfg_secret)
        if session_id is None:
            raise UnauthorizedError(
                "session signature invalid",
                detail={"realm": cfg_realm},
            )

        try:
            sess = await cfg_store.get(session_id)
        except HTTPError:
            raise
        except Exception as exc:
            # The session was not judged: a 401 would log the user out.
            logger.warning("session store failed; answering 503", exc_info=exc)
            raise ServiceUnavailableError("session store is unavailable") from exc
        # Checked here as well: a custom store may leave expiry to its backend.
        if sess is None or _expired(sess):
            raise UnauthorizedError(
                "session expired or revoked",
                detail={"realm": cfg_realm},
            )

        try:
            user = await cfg_builder(sess)
        except UnauthorizedError:
            raise
        except Exception as exc:
            logger.warning("session user_builder raised; answering 401", exc_info=exc)
            raise UnauthorizedError(
                "session user_builder failed",
                detail={"realm": cfg_realm, "error": type(exc).__name__},
            ) from exc

        if user is None:
            raise UnauthorizedError(
                "session has no associated user",
                detail={"realm": cfg_realm},
            )
        if not isinstance(user, AuthUser):
            raise UnauthorizedError(
                f"user_builder must return AuthUser; got {type(user).__name__}",
                detail={"realm": cfg_realm},
            )

        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredSessionCookieGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Session-cookie guard configured by lauren_guards.session_cookie().",
            "_session_cookie_config": {
                "cookie_name": cfg_cookie_name,
                "realm": cfg_realm,
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


__all__ = [
    "Session",
    "SessionStore",
    "InMemorySessionStore",
    "session_cookie",
    "sign_cookie",
    "verify_cookie",
]
