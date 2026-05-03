"""Shared test helpers.

Most guard tests build a tiny ``ExecutionContext`` and call
``can_activate`` directly — fast, hermetic, no event loop tax. The
integration tests (under ``tests/integration/``) drive a real
``LaurenApp`` through ``TestClient`` to verify the framework wiring.
"""

from __future__ import annotations

from typing import Iterable

from lauren import ExecutionContext, Request
from lauren.types import ClientInfo, Headers, ServerInfo


def build_request(
    method: str = "GET",
    path: str = "/",
    headers: dict[str, str] | None = None,
    *,
    client_host: str = "127.0.0.1",
    raw_query_string: bytes = b"",
    cookies: dict[str, str] | None = None,
) -> Request:
    """Build a :class:`Request` directly from the framework's constructor.

    ``cookies`` is a convenience that's converted into a single
    ``Cookie:`` header for the request.
    """
    hdr_list = [(k.lower(), v) for k, v in (headers or {}).items()]
    if cookies:
        cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
        hdr_list.append(("cookie", cookie_header))
    return Request(
        method=method,
        path=path,
        raw_query_string=raw_query_string,
        headers=Headers(hdr_list),
        client=ClientInfo(host=client_host, port=12345),
        server=ServerInfo(host="testserver", port=80),
    )


def make_ctx(request: Request | None = None, **kwargs) -> ExecutionContext:
    """Wrap a request in an :class:`ExecutionContext` for guard.can_activate."""
    return ExecutionContext(request=request or build_request(), **kwargs)
