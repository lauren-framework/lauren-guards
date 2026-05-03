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
  use) to enable ``X-Forwarded-For`` parsing. The guard then walks
  the header from the rightmost entry, skipping addresses that match
  ``trusted_proxies``, and uses the first untrusted hop as the
  client IP. This is the recommended-and-safe interpretation per
  the [PSR-15 forwarded headers writeup][psr15].

[psr15]: https://www.php-fig.org/psr/psr-15/

Returning a guard from this factory without ``trusted_proxies`` set
in a deployment that *does* have a proxy is a **silent security bug**
— the guard will see only the proxy's IP, fail-open or fail-closed
based on whether that IP is in the allowlist, and either way ignore
the real client. We log a warning to stderr at startup the first time
the guard observes ``X-Forwarded-For`` while ``trusted_proxies`` is
empty, so the configuration mistake surfaces quickly in the logs.
"""

from __future__ import annotations

import ipaddress
import sys
from typing import Iterable

from lauren import ExecutionContext, Scope, injectable
from lauren.exceptions import ForbiddenError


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

    def _client_ip(request) -> str | None:
        # Direct peer.
        client = getattr(request, "client", None)
        peer = getattr(client, "host", None) if client else None

        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded and not cfg_trusted:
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

        if forwarded and cfg_trusted:
            # Walk from the right, skipping trusted-proxy hops.
            chain = [h.strip() for h in forwarded.split(",") if h.strip()]
            chain.reverse()
            for hop in chain:
                try:
                    addr = ipaddress.ip_address(hop)
                except ValueError:
                    return peer
                if not _addr_in(addr, cfg_trusted):
                    return hop
            # Every hop was a trusted proxy — fall back to the first
            # entry as the original client.
            return chain[-1] if chain else peer
        return peer

    async def can_activate(self, ctx: ExecutionContext) -> bool:
        ip = _client_ip(ctx.request)
        if ip is None:
            raise ForbiddenError(
                "client IP not determinable",
                detail={"hint": "ASGI scope did not include client info"},
            )
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise ForbiddenError(
                "client IP is not a valid address",
                detail={"ip": ip},
            )
        if not _addr_in(addr, cfg_allow):
            raise ForbiddenError(
                "client IP not in allowlist",
                detail={"ip": ip, "allow": [str(n) for n in cfg_allow]},
            )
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


def _to_network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse a CIDR string. Auto-promote bare host IPs to /32 or /128."""
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(
            f"invalid CIDR / IP address {cidr!r}: {exc}"
        ) from exc


def _addr_in(addr, networks: Iterable) -> bool:
    return any(addr in n for n in networks)


__all__ = ["ip_allowlist"]
