# CLAUDE.md

Read [`AGENTS.md`](AGENTS.md) first; it is the authority and this file adds no rules.

The one most often broken: **never run the full test suite locally.** Use `uv run nox` for the
static gates and `uv run nox -s tests_target -- <test files>` for the tests that cover your
change. The full suite runs in GitHub Actions on `dev`, and pull requests target `dev`.
