# Contributing

## Setup

```console
uv sync --extra dev
uv run pre-commit install
```

## Checks

```console
uv run ruff check src tests
uv run mypy
uv run pytest --cov
```

To also validate SARIF against the OASIS schema, download it and set `QREADY_SARIF_SCHEMA` to its path (CI does this with a pinned SHA-256).

## Adding a detection rule

1. Add the rule to `src/qready/scanners/code/rules.toml`.
2. Add a line that triggers it to the fixture for that language in `tests/fixtures/code/`.
3. Add the expected `(line, rule id, algorithm, severity)` to `EXPECTED` in `tests/test_code.py`.

If the algorithm name is new, extend `core/catalog.py` and add a row to `tests/test_catalog.py`.

## Rules for code

- Comments are lowercase with no space after `#` (`#reads the frames`), only where the logic is not obvious. For this reason `ruff format` is not used: it would rewrite them.

- `core` must not import scanners, reporters, `app` or the CLI.
- No scanner may execute, import or evaluate scanned content.
- Never put key material in a finding. Fingerprints only.
- Architecture changes need an ADR in `docs/adr`.
