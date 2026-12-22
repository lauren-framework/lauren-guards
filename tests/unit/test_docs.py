"""Run the documentation: every Python block executes, every signature matches.

Blocks of one file share a namespace and run top to bottom, as a reader would
paste them. A block preceded by ``<!-- no-run: reason -->`` is only compiled.
A block that merely restates a public function or class is compared with the
real one instead of being executed.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
import inspect
import pathlib
import re
from typing import Any

import pytest

import lauren_guards

ROOT = pathlib.Path(__file__).resolve().parents[2]
FILES = [
    ROOT / "README.md",
    ROOT / "llms-full.txt",
    *sorted((ROOT / "docs").rglob("*.md")),
    *sorted((ROOT / "skills").rglob("*.md")),
]
BLOCK = re.compile(
    r"(?P<skip><!-- no-run: .+ -->\n+)?^```python\n(?P<code>.*?)^```", re.M | re.S
)
FLAGS = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT


def _is_stub(body: list[ast.stmt]) -> bool:
    return all(
        isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        for node in body
    )


def _parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Parameter names mapped to their default (``None`` marks a missing one)."""
    args = node.args
    positional = args.posonlyargs + args.args
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults))
    pairs = list(zip(positional, [*defaults, *args.defaults], strict=True))
    pairs += list(zip(args.kwonlyargs, args.kw_defaults, strict=True))
    out = {
        arg.arg: ... if default is None else ast.literal_eval(default)
        for arg, default in pairs
    }
    if args.vararg:
        out[args.vararg.arg] = ...
    return out


def _check_signature(node: ast.FunctionDef | ast.AsyncFunctionDef, real: Any) -> None:
    signature = inspect.signature(real)
    expected = {
        name: ... if p.default is inspect.Parameter.empty else p.default
        for name, p in signature.parameters.items()
    }
    assert _parameters(node) == expected, f"documented signature of {node.name}"


def _check_restatement(tree: ast.Module) -> bool:
    """Compare a stub of public names with the package; ``False`` if it is code."""
    if len(tree.body) != 1:
        return False
    node = tree.body[0]
    if isinstance(node, ast.FunctionDef) and _is_stub(node.body):
        _check_signature(node, getattr(lauren_guards, node.name))
        return True
    if isinstance(node, ast.ClassDef) and node.name in lauren_guards.__all__:
        real = getattr(lauren_guards, node.name)
        fields = [
            ast.unparse(n.target) for n in node.body if isinstance(n, ast.AnnAssign)
        ]
        if fields:
            assert fields == [f.name for f in dataclasses.fields(real)]
        for method in node.body:
            if isinstance(method, ast.FunctionDef | ast.AsyncFunctionDef):
                _check_signature(method, getattr(real, method.name))
        return True
    return False


@pytest.mark.parametrize(
    "path", FILES, ids=lambda path: path.relative_to(ROOT).as_posix()
)
async def test_python_blocks(path, monkeypatch):
    for name in ("JWT_SECRET", "SESSION_SECRET", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.setenv(name, "a-32-byte-or-longer-example-value-0123456789")
    text = path.read_text("utf-8")
    namespace: dict[str, Any] = {"__name__": f"docs_{path.stem}".replace("-", "_")}
    for match in BLOCK.finditer(text):
        code = match["code"]
        # Keep the line numbers of the document in tracebacks.
        padding = "\n" * text.count("\n", 0, match.start("code"))
        tree = ast.parse(code)
        if match["skip"] or _check_restatement(tree):
            continue
        compiled = compile(padding + code, str(path), "exec", flags=FLAGS)
        result = eval(compiled, namespace)
        if inspect.iscoroutine(result):
            await result
    # Examples of tests are run as tests, away from this test's event loop.
    for name, value in namespace.items():
        if name.startswith("test_"):
            await asyncio.to_thread(value)


@pytest.mark.parametrize(
    "path", FILES, ids=lambda path: path.relative_to(ROOT).as_posix()
)
def test_repository_links_resolve(path):
    text = path.read_text("utf-8")
    base = r"https://(?:github\.com|raw\.githubusercontent\.com)/lauren-framework"
    pattern = rf"{base}/lauren-guards/(?:blob/|tree/)?main/([^\s)\"#]+)"
    for target in re.findall(pattern, text):
        assert (ROOT / target).exists(), target


def test_every_public_name_is_importable():
    for name in lauren_guards.__all__:
        assert hasattr(lauren_guards, name)
