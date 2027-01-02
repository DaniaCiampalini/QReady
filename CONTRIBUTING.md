# Contributing

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Report wrong or missed detections with the issue form, and security problems privately as [SECURITY.md](SECURITY.md) explains.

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

## Making a release

One-time setup, before the first release:

1. On PyPI, under "Your account" > "Publishing", add a pending trusted publisher: PyPI project `qready`, owner `DaniaCiampalini`, repository `QReady`, workflow `release.yml`, environment `pypi`.
2. On GitHub, under Settings > Environments, create an environment named `pypi`. Under "Deployment branches and tags" choose "Selected branches and tags" and add the tag rule `v*`. Adding yourself as a required reviewer makes every upload wait for your approval; nothing is published to GHCR before that approval either.
3. Under Settings > Rules > Rulesets, add a tag ruleset for `v*` that restricts creation to yourself and blocks updates and deletions, so a published version can never point at another commit.
4. Under Settings > General, turn on release immutability if it is offered for the repository.
5. Under Settings > Code security, turn on private vulnerability reporting.

For each release:

1. Set `version` in `pyproject.toml` and `CITATION.cff`, run `uv lock` and move the changelog entries under a `## X.Y.Z (YYYY-MM-DD)` heading. `python tools/release.py check vX.Y.Z` and `python tools/release.py notes X.Y.Z` must both succeed.
2. Merge to `main` and wait for CI to pass.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`. The release workflow builds the distributions once, publishes them to PyPI, pushes the image to `ghcr.io/daniaciampalini/qready` and creates the GitHub release with provenance attestations. A tag such as `v0.5.0rc1` is published as a pre-release and does not move the `latest` image tag.
4. After the first image is pushed, set the package visibility to public under the repository's Packages page.
5. Update the `# vX.Y.Z` pin in the README, the user guide and `examples/qready-workflow.yml` to the release commit.

If a release job fails, use "Re-run failed jobs": it reuses the files built in the first run, which stay available for 7 days. "Re-run all jobs" after PyPI accepted the upload fails at the PyPI step, because PyPI refuses a file it already has. Tag a new patch version instead of retrying after 7 days.

`build-constraints.txt` pins the build backend with hashes. Refresh it from time to time with `uv pip compile build-constraints.in --generate-hashes --python-version 3.13 --no-header -o build-constraints.txt` and commit the change. When bumping the uv version pinned in `release.yml`, run a local `uv build` with the new version first.

`latest` on GHCR and "Latest" on GitHub follow the most recent stable tag pushed, so tag a patch for an older line only if you accept that it becomes `latest`.
