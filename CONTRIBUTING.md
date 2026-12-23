# Contributing

## Setup

Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync --frozen --group dev
uv run prek install
```

## Checks

**Never run the full test suite locally.** It runs in GitHub Actions on `dev`. Locally, run the
static gates and only the test files that cover your change:

```bash
uv run nox                                               # static gates
uv run nox -s tests_target -- tests/unit/test_jwt.py     # the files you name
```

| Session | What it does | Where |
|---|---|---|
| `lint` | ruff check, format check, `llms-full.txt` in sync | default gate |
| `typecheck` | `ty check` | default gate |
| `docs` | `mkdocs build --strict` | default gate |
| `build_check` | build, `twine check --strict`, archive contents | default gate |
| `prek` | commit hooks over the whole tree | default gate |
| `tests_target` | the test files named after `--` | local |
| `format` | apply formatting and safe lint fixes | local |
| `docs_serve` | live-reload documentation | local |
| `tests` | full suite with the coverage floor, Python 3.11 to 3.15 | CI only |
| `tests_floor` | full suite on the lowest allowed dependency versions | CI only |

## Changes

1. Branch from `dev` and open the pull request against `dev`.
2. Every behaviour fix comes with a test that fails without it.
3. Python blocks in the documentation are executed by `tests/unit/test_docs.py`; run that file
   when you touch documentation or a signature.
4. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.

## Flow and release

change, merge to `dev`, full CI on `dev` is green, merge `dev` to `main`, tag.

A maintainer renames `## [Unreleased]` to `## [X.Y.Z]`, merges to `main` and pushes the tag
`vX.Y.Z`. `release.yml` then re-runs CI, builds, publishes to PyPI through trusted publishing
(environment `pypi`) and creates the GitHub Release. The version is the tag; there is no version
number to edit.
