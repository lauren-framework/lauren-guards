# Public Routes

The `@public` decorator and `IS_PUBLIC_KEY` constant let you opt individual routes out of guard protection without changing the guard or controller configuration.

## `@public` Decorator

```python
from lauren_guards import public

@use_guards(BearerGuard)          # all routes in the controller require auth
@controller("/api")
class ApiController:
    @get("/status")
    @public                       # this route is exempt
    async def health(self) -> dict:
        return {"status": "ok"}

    @get("/profile")
    async def profile(self) -> dict:   # this route requires auth
        return {"user": "..."}
```

`@public` sets `IS_PUBLIC_KEY` metadata on the route. Every guard class in `lauren-guards` checks this key at the start of `can_activate` and returns `True` immediately.

## `IS_PUBLIC_KEY`

The metadata key used by `@public`:

```python
from lauren_guards import IS_PUBLIC_KEY

# Equivalent to @public
@set_metadata(IS_PUBLIC_KEY, True)
@get("/status")
async def health(self) -> dict:
    return {"status": "ok"}
```

## Custom Guards

To respect `@public` in your own guards, add the same check:

```python
from lauren_guards import IS_PUBLIC_KEY

class MyCustomGuard:
    async def can_activate(self, ctx: ExecutionContext) -> bool:
        # Respect @public routes
        if ctx.get_metadata(IS_PUBLIC_KEY):
            return True

        # ... your guard logic ...
        return True
```
