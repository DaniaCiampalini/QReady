# Contributing

## Setup

```console
uv sync --extra dev
uv run pre-commit install
```

## Checks to run before a pull request

```console
uv run ruff check src tests
uv run mypy
uv run pytest --cov
uvx zizmor@1.34.0 --offline --persona=pedantic .
uvx --from actionlint-py==1.7.12.25 actionlint .github/workflows/*.yml examples/*.yml
```

To also validate SARIF against the OASIS schema, download it and set `QREADY_SARIF_SCHEMA` to its path. CI does this with a pinned SHA-256.

## Adding a detection rule

1. Add the rule to `src/qready/scanners/code/rules.toml`.
2. Add a line that triggers it to the fixture for that language in `tests/fixtures/code/`.
3. Add the expected `(line, rule id, algorithm, severity)` to `EXPECTED` in `tests/test_code.py`.

If the algorithm name is new, extend `core/catalog.py` and add a row to `tests/test_catalog.py`.

## Testing image scanning

`tests/oci_helpers.py` builds OCI layouts in memory: `build_layout` takes layers as `(tar bytes, media type)` and can corrupt a layer or add a multi-platform index; `write_dir` and `write_tar` store them. Use it for any new image test instead of committing binary images.

## Code rules

- `core` must not import scanners, reporters, `app`, the CLI or the dashboard.
- No scanner may execute, import or evaluate scanned content, or write it to disk.
- Never put key material in a finding. Fingerprints only.
- Every dashboard value comes from untrusted files: keep templates ending in `.html` so autoescape applies, and never mark values as safe.
- In workflows and `action.yml`, pin actions by commit SHA and pass inputs to scripts through `env:` only.
- Comments are lowercase with no space after `#` (`#reads the frames`) and only where the logic is not obvious. For this reason `ruff format` is not used: it would rewrite them.
- Architecture changes need an ADR in `docs/adr`.
