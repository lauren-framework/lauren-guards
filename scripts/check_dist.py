"""Fail when an archive in ``dist/`` carries anything a user does not need.

``twine check`` validates metadata only, and setuptools-scm offers every tracked
file to the sdist, so a slip in MANIFEST.in would silently publish tests, CI
files or the lockfile.
"""

from __future__ import annotations

import pathlib
import sys
import tarfile
import zipfile

PACKAGE = "lauren_guards"
DIST = pathlib.Path("dist")

ALLOWED_SDIST_ENTRIES = frozenset(
    {
        PACKAGE,
        f"{PACKAGE}.egg-info",
        "CHANGELOG.md",
        "LICENSE",
        "MANIFEST.in",
        "PKG-INFO",
        "README.md",
        "pyproject.toml",
        "setup.cfg",
    }
)
REQUIRED_SDIST_ENTRIES = frozenset({PACKAGE, "LICENSE", "README.md", "pyproject.toml"})


def _check_package(archive: str, files: set[str]) -> list[str]:
    """Problems with the package files, given relative to the archive root."""
    source = {p.as_posix() for p in pathlib.Path(PACKAGE).glob("*.py")}
    expected = source | {f"{PACKAGE}/py.typed"}
    found = {name for name in files if name.startswith(f"{PACKAGE}/")}
    problems = [f"{archive}: missing {name}" for name in sorted(expected - found)]
    problems += [f"{archive}: unexpected {name}" for name in sorted(found - expected)]
    return problems


def check_wheel(path: pathlib.Path) -> list[str]:
    """Problems found in one wheel."""
    with zipfile.ZipFile(path) as archive:
        files = {name for name in archive.namelist() if not name.endswith("/")}
    stray = {
        top
        for top in (name.split("/", 1)[0] for name in files)
        if top != PACKAGE and not top.endswith(".dist-info")
    }
    problems = _check_package(path.name, files)
    if stray:
        problems.append(f"{path.name}: unexpected top-level entries {sorted(stray)}")
    if not any(name.endswith(".dist-info/licenses/LICENSE") for name in files):
        problems.append(f"{path.name}: missing LICENSE")
    return problems


def check_sdist(path: pathlib.Path) -> list[str]:
    """Problems found in one sdist."""
    with tarfile.open(path) as archive:
        names = [m.name.split("/", 1) for m in archive.getmembers() if m.isfile()]
    files = {parts[1] for parts in names if len(parts) == 2}
    top = {name.split("/", 1)[0] for name in files}
    problems = _check_package(path.name, files)
    if unexpected := top - ALLOWED_SDIST_ENTRIES:
        problems.append(f"{path.name}: unexpected entries {sorted(unexpected)}")
    if missing := REQUIRED_SDIST_ENTRIES - top:
        problems.append(f"{path.name}: missing entries {sorted(missing)}")
    return problems


def main() -> int:
    """Print every problem and return the process exit status."""
    wheels, sdists = sorted(DIST.glob("*.whl")), sorted(DIST.glob("*.tar.gz"))
    problems: list[str] = []
    if len(wheels) != 1 or len(sdists) != 1:
        problems.append(f"expected one wheel and one sdist, found {wheels + sdists}")
    for wheel in wheels:
        problems += check_wheel(wheel)
    for sdist in sdists:
        problems += check_sdist(sdist)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not problems:
        print(f"ok: {wheels[0].name} and {sdists[0].name} contain only {PACKAGE}")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
