"""Nox automation for the lauren-guards module.

List every session::

    nox -l

Run the default session set (lint + tests + typecheck)::

    nox

Run one session::

    nox -s tests
    nox -s lint
    nox -s docs

Pass extra arguments after ``--``::

    nox -s tests -- -k bearer -v
    nox -s benchmark -- -v
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import nox

# ---------------------------------------------------------------------------
# Project layout
# ---------------------------------------------------------------------------
ROOT = Path(__file__).parent
PACKAGE_SRC = ROOT / "lauren_guards"
TESTS_DIR = ROOT / "tests"
DOCS_BUILD_DIR = ROOT / "site"
DIST_DIR = ROOT / "dist"
BUILD_DIR = ROOT / "build"
DOCS_REQUIREMENTS = ROOT / "docs-requirements.txt"

# ---------------------------------------------------------------------------
# Nox global configuration
# ---------------------------------------------------------------------------
PRIMARY_PYTHON = os.environ.get("LAUREN_GUARDS_PRIMARY_PYTHON", "3.12")
SUPPORTED_PYTHONS = ["3.11", "3.12", "3.13"]

nox.options.sessions = ["lint", "tests", "typecheck"]
nox.options.reuse_existing_virtualenvs = True
nox.options.error_on_missing_interpreters = False
nox.options.stop_on_first_error = False


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
@nox.session(python=SUPPORTED_PYTHONS)
def tests(session: nox.Session) -> None:
    """Run the full test suite (unit + integration)."""
    session.install("-e", ".[dev]")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or ["-q", "--ignore=tests/benchmarks"]
    session.run("pytest", *args)


@nox.session(python=PRIMARY_PYTHON, name="tests_unit")
def tests_unit(session: nox.Session) -> None:
    """Run only unit tests under tests/unit/."""
    session.install("-e", ".[dev]")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or ["-q"]
    session.run("pytest", str(TESTS_DIR / "unit"), *args)


@nox.session(python=PRIMARY_PYTHON, name="tests_integration")
def tests_integration(session: nox.Session) -> None:
    """Run only integration tests under tests/integration/."""
    session.install("-e", ".[dev]")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or ["-q"]
    session.run("pytest", str(TESTS_DIR / "integration"), *args)


@nox.session(python=PRIMARY_PYTHON, name="benchmark")
def benchmark(session: nox.Session) -> None:
    """Run benchmarks under tests/benchmarks/ (NOT in default run).

    Must be invoked explicitly::

        nox -s benchmark
    """
    session.install("-e", ".[dev]", "pytest-benchmark>=4.0")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or [str(TESTS_DIR / "benchmarks"), "-v"]
    session.run("pytest", *args)


@nox.session(python=PRIMARY_PYTHON)
def coverage(session: nox.Session) -> None:
    """Run tests under coverage and print a terminal summary."""
    session.install("-e", ".[dev]", "coverage[toml]", "pytest-cov")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or [
        "tests/unit",
        "--cov-report=term-missing",
    ]
    session.run(
        "pytest",
        "--cov=lauren_guards",
        "--cov-branch",
        *args,
        "-q",
    )


# ---------------------------------------------------------------------------
# Lint / type-check
# ---------------------------------------------------------------------------
@nox.session(python=PRIMARY_PYTHON, reuse_venv=True)
def lint(session: nox.Session) -> None:
    """Run ruff against the package and tests.

    Use ``nox -s lint -- --fix`` to auto-fix.
    """
    session.install("ruff>=0.6")
    extra = session.posargs or []
    session.run("ruff", "check", "lauren_guards", "tests", *extra)
    session.run(
        "ruff", "format", "--check", "lauren_guards", "tests", external=False
    )


@nox.session(python=PRIMARY_PYTHON, reuse_venv=True)
def format(session: nox.Session) -> None:  # noqa: A001
    """Auto-format the codebase with ruff."""
    session.install("ruff>=0.6")
    session.run("ruff", "format", "lauren_guards", "tests")
    session.run("ruff", "check", "--fix", "lauren_guards", "tests")


@nox.session(python=PRIMARY_PYTHON, reuse_venv=True)
def typecheck(session: nox.Session) -> None:
    """Run mypy over the lauren_guards package."""
    session.install("-e", ".[dev]", "mypy>=1.10")
    session.install("-e", str(ROOT.parent / "lauren-framework"))
    args = session.posargs or ["lauren_guards"]
    session.run("mypy", *args)


# ---------------------------------------------------------------------------
# Documentation
# ---------------------------------------------------------------------------
@nox.session(python=PRIMARY_PYTHON, reuse_venv=True)
def docs(session: nox.Session) -> None:
    """Build the documentation site into ./site (strict mode)."""
    if DOCS_REQUIREMENTS.exists():
        session.install("-r", str(DOCS_REQUIREMENTS))
    else:
        session.install("mkdocs>=1.6", "mkdocs-material>=9.5")
    args = session.posargs or ["--strict"]
    session.run("mkdocs", "build", *args)


@nox.session(python=PRIMARY_PYTHON, reuse_venv=True, name="docs_serve")
def docs_serve(session: nox.Session) -> None:
    """Serve the docs locally with live reload at http://localhost:8000."""
    if DOCS_REQUIREMENTS.exists():
        session.install("-r", str(DOCS_REQUIREMENTS))
    else:
        session.install("mkdocs>=1.6", "mkdocs-material>=9.5")
    session.run("mkdocs", "serve", *session.posargs)


# ---------------------------------------------------------------------------
# Build & release
# ---------------------------------------------------------------------------
def _clean_build_artifacts() -> None:
    for path in (DIST_DIR, BUILD_DIR):
        if path.exists():
            shutil.rmtree(path)
    for egg in ROOT.glob("*.egg-info"):
        shutil.rmtree(egg)


@nox.session(python=PRIMARY_PYTHON)
def build(session: nox.Session) -> None:
    """Build wheel + sdist into ./dist."""
    _clean_build_artifacts()
    session.install("build>=1.2")
    session.run("python", "-m", "build")
    if DIST_DIR.exists():
        session.log("Built artefacts:")
        for art in sorted(DIST_DIR.iterdir()):
            session.log(f"  {art.name}  ({art.stat().st_size} bytes)")


@nox.session(python=PRIMARY_PYTHON, name="build_check")
def build_check(session: nox.Session) -> None:
    """Validate the built distributions with ``twine check``."""
    if not DIST_DIR.exists() or not any(DIST_DIR.iterdir()):
        session.error(
            "dist/ is empty; run `nox -s build` first or chain them: "
            "`nox -s build build_check`."
        )
    session.install("twine>=5.1")
    session.run("twine", "check", *[str(p) for p in DIST_DIR.iterdir()])


@nox.session(python=PRIMARY_PYTHON, name="release_test")
def release_test(session: nox.Session) -> None:
    """Upload wheel + sdist to TestPyPI.

    Set ``TWINE_USERNAME=__token__`` and ``TWINE_PASSWORD=pypi-XXX``.
    """
    build(session)  # type: ignore[arg-type]
    build_check(session)  # type: ignore[arg-type]
    session.install("twine>=5.1")
    session.log("Uploading to TestPyPI...")
    session.run(
        "twine",
        "upload",
        "--repository-url",
        "https://test.pypi.org/legacy/",
        *[str(p) for p in DIST_DIR.iterdir()],
    )


@nox.session(python=PRIMARY_PYTHON)
def release(session: nox.Session) -> None:
    """Upload wheel + sdist to PyPI.

    Refuses to run without an explicit ``--yes`` posarg::

        nox -s release -- --yes
    """
    if "--yes" not in session.posargs:
        session.error(
            "Refusing to release without --yes. "
            "Run: nox -s release -- --yes\n"
            "Better: tag the commit and let CI publish via OIDC."
        )
    build(session)  # type: ignore[arg-type]
    build_check(session)  # type: ignore[arg-type]
    session.install("twine>=5.1")
    session.log("Publishing to https://pypi.org/project/lauren-guards/ ...")
    session.run("twine", "upload", *[str(p) for p in DIST_DIR.iterdir()])


# ---------------------------------------------------------------------------
# Repository hygiene
# ---------------------------------------------------------------------------
@nox.session(python=False)
def clean(session: nox.Session) -> None:
    """Remove build artefacts, caches, and the docs site."""
    targets = [
        BUILD_DIR,
        DIST_DIR,
        DOCS_BUILD_DIR,
        ROOT / ".pytest_cache",
        ROOT / ".mypy_cache",
        ROOT / ".ruff_cache",
        ROOT / ".coverage",
        ROOT / "htmlcov",
        ROOT / "coverage.xml",
    ]
    for path in targets:
        if path.exists():
            session.log(f"Removing {path.relative_to(ROOT)}")
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
    for egg in ROOT.glob("*.egg-info"):
        session.log(f"Removing {egg.relative_to(ROOT)}")
        shutil.rmtree(egg)
    removed = 0
    for pycache in ROOT.rglob("__pycache__"):
        if any(part in {".venv", "venv", ".nox"} for part in pycache.parts):
            continue
        shutil.rmtree(pycache)
        removed += 1
    if removed:
        session.log(f"Removed {removed} __pycache__ directories")


# ---------------------------------------------------------------------------
# Convenience aggregator
# ---------------------------------------------------------------------------
@nox.session(python=False, name="ci")
def ci(session: nox.Session) -> None:
    """Run the full CI matrix locally (lint + tests + typecheck + docs)."""
    sessions = ["lint", "tests", "typecheck", "docs"]
    nox_bin = shutil.which("nox") or "nox"
    for s in sessions:
        session.log(f"--- nox -s {s} ---")
        session.run(nox_bin, "-s", s, external=True)


__all__ = [
    "benchmark",
    "build",
    "build_check",
    "ci",
    "clean",
    "coverage",
    "docs",
    "docs_serve",
    "format",
    "lint",
    "release",
    "release_test",
    "tests",
    "tests_integration",
    "tests_unit",
    "typecheck",
]
