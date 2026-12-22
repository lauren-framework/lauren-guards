"""Fail when ``lauren_guards.__all__`` and ``llms-full.txt`` drift apart.

Every public name needs its own ``### `name``` heading, and every such heading
must still be a public name.
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def public_names() -> set[str]:
    """``__all__`` read statically, so the check needs no installed package."""
    tree = ast.parse((ROOT / "lauren_guards" / "__init__.py").read_text("utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in node.targets
        ):
            return set(ast.literal_eval(node.value))
    raise SystemExit("error: lauren_guards.__all__ not found")


def main() -> int:
    """Print the differences and return the process exit status."""
    text = (ROOT / "llms-full.txt").read_text("utf-8")
    documented = set(re.findall(r"^### `(\w+)", text, flags=re.M))
    names = public_names()
    for name in sorted(names - documented):
        print(f"error: llms-full.txt has no section for {name}", file=sys.stderr)
    for name in sorted(documented - names):
        print(f"error: llms-full.txt documents unknown {name}", file=sys.stderr)
    if names != documented:
        return 1
    print(f"ok: llms-full.txt documents all {len(names)} public names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
