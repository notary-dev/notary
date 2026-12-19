# Contributing

Thanks for looking at `notary`. It is a small educational project, so keep changes focused.

## Setup

```
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install              # optional: runs ruff before each commit
```

## Before sending a change

```
python -m pytest -q
ruff check .
mypy
```

The tests need neither a DNIe nor network access. If you change behaviour, add a test (`tests/`); for a verifier bug, add the file or case that used to pass wrongly (`tools/forger.py` builds tampered proofs).

## Conventions

- Code, comments and docstrings are in English.
- User-facing messages are written in Spanish in the code, inside `t("...")`, and translated in the catalogue in `notary/i18n.py`: the Spanish text is the lookup key, so change both together. `tests/test_i18n.py` checks that every key has an English text with the same placeholders.
- The verifier must fail closed: anything unexpected is `INVALID` or `INDETERMINATE`, never `VALID`.
- Commit messages: a short summary line in the imperative, with the reason in the body if it is not obvious.

## Releasing

For the maintainers. A release is a tag plus a PyPI upload, and a PyPI version can never be replaced, so check twice.

1. Update `CHANGELOG.md` and `version` in `pyproject.toml`; CI must be green on `main`.
2. `python -m build` and `twine check dist/*`; try the wheel in a clean virtual environment.
3. Tag `vX.Y.Z` and create the GitHub release from it. Publishing the release runs `.github/workflows/publish.yml`, which uploads to PyPI with Trusted Publishing (no token stored): PyPI → *Publishing* must list this repository, workflow `publish.yml` and environment `pypi`.

## Reporting problems

Bugs and ideas: GitHub issues. Security problems: see [SECURITY.md](SECURITY.md).
