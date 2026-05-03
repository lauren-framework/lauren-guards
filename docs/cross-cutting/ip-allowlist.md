# IP Allowlist Guard

`ip_allowlist(*cidrs)` — restricts access to requests originating from specific IP addresses or CIDR ranges.

## Signature

```python
def ip_allowlist(*cidrs: str) -> type: ...
```

**Parameters:** One or more CIDR strings (e.g. `"10.0.0.0/8"`) or exact IPs (e.g. `"192.168.1.5"`).

## Usage

```python
from lauren_guards import ip_allowlist

# Internal network only
InternalGuard = ip_allowlist("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

# Specific IPs only
OfficeGuard = ip_allowlist("203.0.113.10", "203.0.113.11")

@use_guards(InternalGuard)
@controller("/internal")
class InternalController:
    @get("/metrics")
    async def metrics(self) -> dict:
        return {"requests": 1234}
```

## Proxy Headers

If your application sits behind a reverse proxy, configure the proxy to forward the real client IP in `X-Forwarded-For` or `X-Real-IP`. The guard reads `request.client.host` — ensure your proxy setup strips or rewrites these headers to prevent spoofing.

## Loopback

`127.0.0.1` and `::1` are NOT in any CIDR range by default. Add them explicitly for local development:

```python
DevGuard = ip_allowlist("127.0.0.1", "::1", "10.0.0.0/8")
```
