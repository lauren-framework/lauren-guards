# IP Allowlist Guard

`ip_allowlist(*, allow, trusted_proxies)` — restricts access to clients whose IP falls inside configured CIDR ranges.

## Signature

```python
def ip_allowlist(
    *,
    allow: Iterable[str],
    trusted_proxies: Iterable[str] = (),
) -> type: ...
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `allow` | iterable | — | CIDR ranges or bare IPs, e.g. `"10.0.0.0/8"`, `"127.0.0.1"`. At least one required. |
| `trusted_proxies` | iterable | `()` | CIDR ranges of your proxies, e.g. `"100.64.0.0/10"`. When non-empty, `X-Forwarded-For` is honoured for clients coming from trusted proxies. |

## Usage

```python
from lauren_guards import ip_allowlist

InternalGuard = ip_allowlist(allow=["10.0.0.0/8", "192.168.1.0/24"])
```

With a trusted reverse proxy in front (load balancer / VPN):

```python
InternalGuard = ip_allowlist(
    allow=["10.0.0.0/8"],
    trusted_proxies=["100.64.0.0/10"],  # your proxy range
)
```

## How the IP is determined

- With `trusted_proxies=()` (default) the guard uses the direct socket
  peer address — `X-Forwarded-For` is **ignored**, so a client cannot spoof
  its way past the allowlist.
- With `trusted_proxies` set, the guard inspects `X-Forwarded-For` **only**
  when the direct peer is within a trusted proxy range, and picks the
  rightmost untrusted hop. This lets deployments behind a known proxy write
  allowlists for the real client IP.
- `ip:port`, `[v6]:port` and IPv4-mapped IPv6 addresses are understood. A hop
  that is not an address makes the client unknown, which is a 403.
- If the application resolves proxies itself through Lauren's `ProxyConfig`,
  the peer already is the real client. Leave `trusted_proxies` empty.

## Behaviour

A client whose effective IP is not in `allow` → `ForbiddenError` (403).
Allowed clients pass through unchanged. The response names the client's own
address but not the configured ranges. [`@public`](../utilities/public-routes.md)
does not lift this guard.
