"""Nox sessions for lauren-guards: the only place a check's command line lives.

The full test suite is never run on a developer machine. It runs in GitHub
Actions on ``dev`` (see AGENTS.md), so the default gate below holds the static
checks only and ``tests_target`` runs the test files you name.
"""

from __future__ import annotations

import pathlib
import shutil

import nox

PRIMARY_PYTHON = "3.12"
SUPPORTED_PYTHONS = ["3.11", "3.12", "3.13", "3.14", "3.15"]

nox.options.default_venv_backend = "uv"
nox.options.reuse_venv = "yes"
nox.options.sessions = ["lint", "typecheck", "docs", "build_check", "prek"]


def _sync(session: nox.Session) -> None:
    """Install the locked dev environment into the session's virtualenv."""
    session.run_install(
        "uv",
        "sync",
        "--frozen",
        "--group",
        "dev",
        external=True,
        env={"UV_PROJECT_ENVIRONMENT": session.virtualenv.location},
    )


@nox.session(python=PRIMARY_PYTHON)
def lint(session: nox.Session) -> None:
    """Check lint rules, formatting and the machine-readable API reference."""
    _sync(session)
    session.run("ruff", "check", *session.posargs)
    session.run("ruff", "format", "--check")
    session.run("python", "scripts/check_llms_full.py")


@nox.session(python=PRIMARY_PYTHON)
def format(session: nox.Session) -> None:
    """Rewrite the tree into canonical form and apply safe lint fixes."""
    _sync(session)
    session.run("ruff", "check", "--fix", *session.posargs)
    session.run("ruff", "format")


@nox.session(python=PRIMARY_PYTHON)
def typecheck(session: nox.Session) -> None:
    """Type-check the package, the scripts and the tests."""
    _sync(session)
    session.run("ty", "check", *session.posargs)


@nox.session(python=PRIMARY_PYTHON)
def tests_target(session: nox.Session) -> None:
    """Run the test files named after ``--``; use this one locally."""
    if not session.posargs:
        session.error("name test files: nox -s tests_target -- tests/unit/test_jwt.py")
    _sync(session)
    session.run("pytest", *session.posargs)


@nox.session(python=SUPPORTED_PYTHONS)
def tests(session: nox.Session) -> None:
    """CI only: the full suite with the coverage floor."""
    _sync(session)
    session.run(
        "pytest",
        "--cov",
        "--cov-report=term-missing",
        "--cov-report=xml",
        *session.posargs,
    )


@nox.session(python=SUPPORTED_PYTHONS[0])
def tests_floor(session: nox.Session) -> None:
    """CI only: the full suite on the lowest versions ``pyproject.toml`` allows."""
    session.install("pytest>=8.3", "pytest-asyncio>=0.24")
    session.run_install(
        "uv",
        "pip",
        "install",
        "--resolution=lowest-direct",
        "-e",
        ".[all]",
        external=True,
    )
    session.run("uv", "pip", "list", external=True)
    # Dependencies this old warn about newer transitive ones; behaviour is the point.
    session.run("pytest", "-W", "default", *session.posargs)


@nox.session(python=PRIMARY_PYTHON)
def docs(session: nox.Session) -> None:
    """Build the documentation site, treating warnings as errors."""
    _sync(session)
    session.run("mkdocs", "build", "--strict", *session.posargs)


@nox.session(python=PRIMARY_PYTHON)
def docs_serve(session: nox.Session) -> None:
    """Serve the documentation with live reload."""
    _sync(session)
    session.run("mkdocs", "serve", *session.posargs)


@nox.session(python=PRIMARY_PYTHON)
def build_check(session: nox.Session) -> None:
    """Build into an empty ``dist/`` and validate metadata and archive contents."""
    _sync(session)
    shutil.rmtree("dist", ignore_errors=True)
    session.run("uv", "build", external=True)
    archives = [
        str(path)
        for path in sorted(pathlib.Path("dist").iterdir())
        if path.name.endswith((".whl", ".tar.gz"))
    ]
    session.run("twine", "check", "--strict", *archives)
    session.run("python", "scripts/check_dist.py")


@nox.session(python=PRIMARY_PYTHON)
def prek(session: nox.Session) -> None:
    """Run every commit hook over the whole tree."""
    _sync(session)
    session.run("prek", "run", "--all-files", "--show-diff-on-failure")


@nox.session(python=False)
def clean(session: nox.Session) -> None:
    """Delete build output, coverage reports and tool caches."""
    for name in (
        "build",
        "dist",
        "htmlcov",
        "site",
        ".pytest_cache",
        ".ruff_cache",
        "lauren_guards.egg-info",
    ):
        shutil.rmtree(name, ignore_errors=True)
    for name in (".coverage", "coverage.xml"):
        pathlib.Path(name).unlink(missing_ok=True)
