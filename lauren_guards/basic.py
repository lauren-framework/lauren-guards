"""HTTP Basic authentication guard.

Implements [RFC 7617]: the client sends ``Authorization: Basic <b64>``
where ``<b64>`` is ``base64(username + ":" + password)``. The guard
decodes the header, hands the credentials to a user-supplied verifier,
and writes an :class:`AuthUser` to ``request.state.user`` on success.

[RFC 7617]: https://datatracker.ietf.org/doc/html/rfc7617

The verifier callable owns the actual credential check — looking up the
user, comparing the hash, applying lockouts. The guard is intentionally
ignorant of those concerns so it works with any user store. Both
synchronous and asynchronous verifiers are accepted.

When the credential is missing or invalid, the guard raises
``UnauthorizedError`` (401). To make browsers display their built-in
credential prompt, **also register
:func:`basic_auth_challenge_handler`** as an exception handler — it
attaches the ``WWW-Authenticate: Basic realm="…"`` header to every 401
response. Pure REST APIs that don't want the browser challenge can
skip it.
"""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable

from lauren import (
    ExecutionContext,
    Request,
    Response,
    Scope,
    exception_handler,
    injectable,
)
from lauren.exceptions import UnauthorizedError

from ._common import (
    AuthUser,
    _is_public,
    _quote_param,
    _resolve_verifier,
    _set_user,
    logger,
)

# A verifier returns either:
# * an :class:`AuthUser` on success;
# * ``None`` when the credentials are valid for the *protocol* (well-formed
#   header) but don't match a real user — i.e. wrong password.
# * raises any exception to signal "treat as 401" (the guard catches and
#   re-raises as ``UnauthorizedError``).
BasicVerifier = Callable[[str, str], Awaitable[AuthUser | None] | AuthUser | None]


# Stash the configured realm on the request so an upstream exception
# handler (basic_auth_challenge_handler) can include it in the
# WWW-Authenticate response header. Using request.state keeps the
# coupling tight and avoids a global "current realm" variable.
_REALM_STATE_KEY = "_lauren_guards_basic_realm"


def basic_auth(
    *,
    verify: BasicVerifier,
    realm: str = "lauren",
) -> type:
    """Build a configured HTTP-Basic authentication guard class.

    Parameters
    ----------
    verify:
        Callable ``(username, password) -> AuthUser | None``. Return
        an :class:`AuthUser` on a successful match, ``None`` otherwise.
        May be sync or async. A sync verifier runs in a worker thread, so
        password hashing does not block the event loop; an async verifier
        must offload it itself (``await asyncio.to_thread(hasher.verify, …)``).
    realm:
        Realm string used by :func:`basic_auth_challenge_handler` if
        registered. Defaults to ``"lauren"``. Use a concrete name in
        production so the browser's stored-credentials prompt is
        useful (``realm="Acme Admin"``).

    Examples
    --------

    Synchronous verifier hitting a hashed password store::

        @injectable()
        class UserRepo:
            def __init__(self, hasher: BcryptHasher) -> None:
                self.hasher = hasher

            def find_and_verify(self, username, password) -> AuthUser | None:
                row = db.fetch_one("SELECT * FROM users WHERE username = ?", username)
                if row is None:
                    # Compare against a dummy hash to keep timing flat —
                    # otherwise the request takes measurably less time
                    # for unknown users than wrong-password users, leaking
                    # the user's existence.
                    self.hasher.verify(password, DUMMY_HASH)
                    return None
                if not self.hasher.verify(password, row.password_hash):
                    return None
                return AuthUser(
                    id=str(row.id),
                    roles=tuple(row.roles or ()),
                    credential_type="basic",
                )

        @use_guards(basic_auth(verify=app.repo.find_and_verify, realm="Admin"))
        @controller("/admin")
        class AdminController: ...

    Async verifier::

        async def verify(u, p) -> AuthUser | None:
            row = await db.fetch_one(...)
            ...

        basic_auth(verify=verify)
    """
    # Sync verifiers usually hash a password: keep that off the event loop.
    cfg_verify = _resolve_verifier(verify, offload=True)
    cfg_realm = realm
    _quote_param(cfg_realm)  # reject an unusable realm at startup

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        if _is_public(self, ctx):
            return True
        request = ctx.request
        # Stash the realm so the exception handler can use it.
        try:
            request.state.set(_REALM_STATE_KEY, cfg_realm)
        except (AttributeError, TypeError):
            setattr(request.state, _REALM_STATE_KEY, cfg_realm)

        header = request.headers.get("authorization", "")

        if not header or not header.lower().startswith("basic "):
            raise UnauthorizedError(
                "missing Basic credentials",
                detail={"realm": cfg_realm},
            )

        encoded = header[6:].strip()
        try:
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        except ValueError:
            # binascii.Error, UnicodeDecodeError, or the plain ValueError that
            # b64decode raises for non-ASCII input.
            raise UnauthorizedError(
                "malformed Basic credentials",
                detail={"realm": cfg_realm},
            ) from None

        # The first colon separates username from password — passwords
        # are allowed to contain colons.
        if ":" not in decoded:
            raise UnauthorizedError(
                "malformed Basic credentials",
                detail={"realm": cfg_realm},
            )
        username, password = decoded.split(":", 1)

        try:
            user = await cfg_verify(username, password)
        except UnauthorizedError:
            # User code chose to raise an explicit 401; let it through.
            raise
        except Exception as exc:
            logger.warning("basic_auth verifier raised; answering 401", exc_info=exc)
            # A bug in the verifier — surface as 401 so it doesn't
            # leak stack traces, but include the type for log triage.
            raise UnauthorizedError(
                "credential verification failed",
                detail={"verifier_error": type(exc).__name__, "realm": cfg_realm},
            ) from exc

        if user is None:
            raise UnauthorizedError(
                "invalid credentials",
                detail={"realm": cfg_realm},
            )

        if not isinstance(user, AuthUser):
            raise UnauthorizedError(
                f"basic_auth verifier must return AuthUser or None; "
                f"got {type(user).__name__}",
                detail={"realm": cfg_realm},
            )

        _set_user(request, user)
        return True

    cls = type(
        "ConfiguredBasicAuthGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "Basic-auth guard configured by lauren_guards.basic_auth().",
            "_basic_auth_config": {"realm": cfg_realm},
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


# ---------------------------------------------------------------------------
# Optional 401 → WWW-Authenticate exception handler
# ---------------------------------------------------------------------------


@exception_handler(UnauthorizedError)
class basic_auth_challenge_handler:
    """Exception handler that attaches ``WWW-Authenticate: Basic …``
    to every 401 response.

    Browsers only show their built-in credential prompt when the 401
    response carries a ``WWW-Authenticate: Basic`` header. That prompt is
    unwelcome in a pure API, so it is opt-in through this handler. Headers
    the error already carries (such as a ``Bearer`` challenge) are kept
    after the Basic one.

    The handler reads the realm from ``request.state`` (where the
    :func:`basic_auth` guard stashes it) so different routes can
    advertise different realms in one process. If the state attribute
    is absent — i.e. the 401 came from somewhere other than a basic
    guard — the handler falls back to the literal realm string
    ``"lauren"``.

    Register globally::

        from lauren_guards import basic_auth_challenge_handler

        app = await LaurenFactory.create(
            AppModule,
            global_exception_handlers=[basic_auth_challenge_handler],
        )
    """

    async def catch(self, exc: UnauthorizedError, request: Request) -> Response:
        # Read realm from state if the basic_auth guard set it.
        realm = "lauren"
        state = getattr(request, "state", None)
        if state is not None:
            getter = getattr(state, "get", None)
            if callable(getter):
                stashed = getter(_REALM_STATE_KEY)
                if isinstance(stashed, str) and stashed:
                    realm = stashed
            else:
                stashed = getattr(state, _REALM_STATE_KEY, None)
                if isinstance(stashed, str) and stashed:
                    realm = stashed

        response = Response.json(exc.to_payload(), status=401)
        headers = response.headers.mutable_copy()
        headers.append(
            "www-authenticate", f'Basic realm={_quote_param(realm)}, charset="UTF-8"'
        )
        for name, value in exc.headers:
            headers.append(name, value)
        return Response(response.body, status=401, headers=headers)


__all__ = ["basic_auth", "basic_auth_challenge_handler", "BasicVerifier"]
