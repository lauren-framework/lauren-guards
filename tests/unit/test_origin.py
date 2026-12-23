"""Unit tests for :func:`lauren_guards.origin_allowlist`."""

from __future__ import annotations

import pytest
from lauren.exceptions import ForbiddenError
from lauren.types import ClientInfo, Headers, Request, ServerInfo

from lauren_guards import origin_allowlist
from tests.conftest import build_request, make_ctx

APP = "https://app.example.com"


async def _check(guard: type, *origins: str, method: str = "POST") -> bool:
    request = Request(
        method=method,
        path="/",
        raw_query_string=b"",
        headers=Headers([("origin", origin) for origin in origins]),
        client=ClientInfo(host="127.0.0.1", port=1),
        server=ServerInfo(host="testserver", port=80),
    )
    return await guard().can_activate(make_ctx(request))


@pytest.mark.parametrize(
    ("allowed", "sent"),
    [
        (APP, APP),
        (APP, "https://app.example.com:443"),
        ("HTTPS://App.Example.com:443/", APP),
        ("http://localhost:5173", "http://localhost:5173"),
        ("http://[::1]:8000", "http://[::1]:8000"),
        ("http://[::1]", "http://[::1]:80"),
    ],
)
async def test_same_origin_in_another_spelling_is_allowed(allowed, sent):
    assert await _check(origin_allowlist(allow=[allowed]), sent)


@pytest.mark.parametrize(
    "sent",
    [
        "null",
        "http://app.example.com",
        "https://app.example.com:8443",
        "https://app.example.com.evil.example",
        "https://evil.example/https://app.example.com",
        "https://evil@app.example.com",
        "https://app.example.com/",
        "https://app.example.com?x",
        "https://app.example.com\t",
        "https://app.example.com:99999",
        "https://[app.example.com",
        "https://\u0430pp.example.com",
        "app.example.com",
        " ",
    ],
)
async def test_anything_else_is_forbidden(sent):
    with pytest.raises(ForbiddenError, match="origin not allowed"):
        await _check(origin_allowlist(allow=APP), sent)


async def test_two_origin_lines_are_forbidden():
    with pytest.raises(ForbiddenError):
        await _check(origin_allowlist(allow=[APP]), APP, APP)


async def test_missing_origin_is_forbidden_unless_allowed():
    with pytest.raises(ForbiddenError, match="missing"):
        await _check(origin_allowlist(allow=[APP]))
    assert await _check(origin_allowlist(allow=[APP], allow_missing=True))


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE"])
async def test_safe_http_methods_are_exempt(method):
    guard = origin_allowlist(allow=[APP])
    assert await guard().can_activate(make_ctx(build_request(method=method)))


@pytest.mark.parametrize(
    "origin", ["*", "null", "", "app.example.com", f"{APP}/x", "https://*.example.com"]
)
def test_unusable_configuration_fails_at_startup(origin):
    with pytest.raises(ValueError, match="invalid origin"):
        origin_allowlist(allow=[origin])


def test_empty_allowlist_fails_at_startup():
    with pytest.raises(ValueError, match="at least one origin"):
        origin_allowlist(allow=[])
