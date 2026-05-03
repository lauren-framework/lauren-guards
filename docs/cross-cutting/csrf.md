# CSRF Guard

`csrf(*, cookie_name, header_name)` — double-submit-cookie CSRF protection.

## How It Works

On every state-mutating request (POST/PUT/PATCH/DELETE) the guard:

1. Reads the CSRF token from the cookie named `cookie_name`.
2. Reads the same token from the request header named `header_name`.
3. Raises `ForbiddenError` (403) if either is missing or they don't match.

GET and HEAD requests are always allowed.

## Signature

```python
def csrf(
    *,
    cookie_name: str = "csrftoken",
    header_name: str = "X-CSRFToken",
) -> type:
    ...
```

## Usage

```python
from lauren_guards import csrf

CsrfGuard = csrf(cookie_name="csrftoken", header_name="X-CSRFToken")

# Apply globally
app = LaurenFactory.create(AppModule, global_guards=[CsrfGuard])
```

## Client Setup (JavaScript)

```javascript
// Read the CSRF cookie
function getCookie(name) {
    const match = document.cookie.match(new RegExp('(^| )' + name + '=([^;]+)'));
    return match ? decodeURIComponent(match[2]) : null;
}

// Include in every mutating request
fetch('/api/items', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': getCookie('csrftoken'),
    },
    body: JSON.stringify({ name: 'Widget' }),
});
```
