"""IP allowlist guard.

Restricts a route or controller to clients whose source IP falls
inside a configured set of CIDR ranges. The classic use case: an
internal admin endpoint that should only be reachable from the office
VPN or a bastion host.

The guard is intentionally **conservative** about which client IP it
trusts:

* By default it reads ``request.client.host`` — the direct peer ASGI
  reports. That's the truth when the service is exposed directly to
  the internet, but **wrong** when behind a load balancer / proxy
  (every request comes from the load balancer's IP).
* Pass ``trusted_proxies=[...]`` (a list of CIDR ranges your proxies
  use) to enable ``X-Forwarded-For`` parsing. The header is read only
  when the direct peer is one of those proxies; the guard then walks it
  from the rightmost entry, skipping trusted proxies, and uses the first
  untrusted hop as the client IP. An unparseable hop is denied.
* When the app itself resolves proxies (Lauren's ``ProxyConfig``),
  ``request.client`` is already the real client: leave
  ``trusted_proxies`` empty.

Using this guard without either in a deployment that *does* have a proxy
is a **silent security bug**: the guard sees only the proxy's IP and
ignores the real client. A warning is printed to stderr the first time
the guard observes ``X-Forwarded-For`` while ``trusted_proxies`` is
empty, so the configuration mistake surfaces quickly in the logs.
"""

from __future__ import annotations

import ipaddress
import sys
from collections.abc import Iterable
from typing import Any

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ForbiddenError

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def ip_allowlist(
    *,
    allow: Iterable[str],
    trusted_proxies: Iterable[str] = (),
) -> type:
    """Build a configured IP-allowlist guard class.

    Parameters
    ----------
    allow:
        Iterable of CIDR strings describing the permitted client IP
        ranges (``"10.0.0.0/8"``, ``"203.0.113.42/32"``,
        ``"2001:db8::/32"``). Single addresses are accepted in their
        host form (``"203.0.113.42"``); they're auto-promoted to a
        ``/32`` (IPv4) or ``/128`` (IPv6) network.
    trusted_proxies:
        CIDR ranges for proxies whose ``X-Forwarded-For`` entries can
        be trusted. Empty (default) disables ``X-Forwarded-For``
        parsing — the guard uses the direct ASGI peer. Set this to
        your load-balancer / reverse-proxy ranges in production.
    """
    cfg_allow = tuple(_to_network(c) for c in allow)
    if not cfg_allow:
        raise ValueError("ip_allowlist requires at least one CIDR in allow=")

    cfg_trusted = tuple(_to_network(c) for c in trusted_proxies)

    # Mutable so we only warn once per guard instance.
    warning_state = {"warned": False}

    def _client_ip(request: Any) -> _Address | None:
        """The effective client address, or ``None`` when it cannot be known."""
        client = getattr(request, "client", None)
        # HTTP requests expose ClientInfo, WebSocket upgrades a (host, port) pair.
        host = client[0] if isinstance(client, tuple) else getattr(client, "host", None)
        peer = _parse_address(host or "")

        # A client can send its own X-Forwarded-For line next to the proxy's.
        forwarded = ",".join(request.headers.getall("x-forwarded-for"))
        if not forwarded:
            return peer
        if not cfg_trusted:
            if not warning_state["warned"]:
                warning_state["warned"] = True
                print(
                    "[lauren_guards.ip_allowlist] "
                    "received X-Forwarded-For but trusted_proxies is empty; "
                    "using direct peer instead. Configure trusted_proxies to "
                    "honour the header (and avoid silent allow/deny mistakes).",
                    file=sys.stderr,
                )
            return peer

        # Walk outwards from the socket. Each hop vouches for the entry to its
        # left only if it is itself a trusted proxy, starting with the peer.
        hop = peer
        for entry in reversed([h.strip() for h in forwarded.split(",") if h.strip()]):
            if hop is None or not _addr_in(hop, cfg_trusted):
                break
            hop = _parse_address(entry)
        return hop

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        addr = _client_ip(ctx.request)
        if addr is None:
            raise ForbiddenError(
                "client IP not determinable",
                detail={"hint": "no valid client address in the ASGI scope or proxy"},
            )
        if not _addr_in(addr, cfg_allow):
            # The configured ranges stay out of the response: they describe
            # the internal network to whoever is being turned away.
            raise ForbiddenError("client IP not in allowlist", detail={"ip": str(addr)})
        return True

    cls = type(
        "ConfiguredIpAllowlistGuard",
        (),
        {
            "can_activate": can_activate,
            "__doc__": "IP allowlist guard configured by lauren_guards.ip_allowlist().",
            "_ip_allowlist_config": {
                "allow": tuple(str(n) for n in cfg_allow),
                "trusted_proxies": tuple(str(n) for n in cfg_trusted),
            },
        },
    )
    return injectable(scope=Scope.SINGLETON)(cls)


def _to_network(cidr: str) -> _Network:
    """Parse a CIDR string. Auto-promote bare host IPs to /32 or /128."""
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR / IP address {cidr!r}: {exc}") from exc


def _parse_address(value: str) -> _Address | None:
    """Parse one peer / ``X-Forwarded-For`` entry; ``None`` when it is not an IP.

    Accepts the ``ip:port`` and ``[v6]:port`` forms some proxies write, and
    unwraps IPv4-mapped IPv6 (``::ffff:10.0.0.1``) as seen on dual-stack sockets.
    """
    text = value.strip()
    if text.startswith("["):
        text = text[1:].partition("]")[0]
    elif text.count(":") == 1:
        text = text.partition(":")[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _addr_in(addr: _Address, networks: Iterable[_Network]) -> bool:
    return any(addr in n for n in networks)


__all__ = ["ip_allowlist"]
