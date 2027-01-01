# ADR-0008: Composite GitHub Action that installs from the lock file

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

The action runs inside other people's workflows, often with `security-events: write` and repository tokens. GitHub's documentation on script injection recommends passing untrusted values to scripts through intermediate environment variables, and composite actions do not receive `INPUT_*` variables automatically.

## Decision

Ship a composite `action.yml` at the repository root. Install `qready` with `uv sync --locked --project "$GITHUB_ACTION_PATH"`, so the dependencies are exactly those in the committed lock file with their hashes. Run one scan that writes SARIF and JSON, upload SARIF with `github/codeql-action/upload-sarif`, then fail the job if the scan exit code was 1. Pin every action by commit SHA. Pass inputs to scripts only through `env:`.

## Options Considered

### Option A: composite action with `uv sync --locked`

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low |
| Cost | None |
| Scalability | Runs on Linux, macOS and Windows runners |
| Team familiarity | YAML and shell |

**Pros:** reproducible install; nothing to publish beyond the repository; easy to audit.
**Cons:** installs dependencies on each run (cached by `setup-uv`).

### Option B: Docker container action

**Pros:** fully isolated environment.
**Cons:** Linux only; image must be built, published and signed; slower start.

### Option C: `pip install qready` from PyPI

**Pros:** simple.
**Cons:** resolves dependencies at run time unless pinned elsewhere; adds a publishing step to trust.

## Consequences

- Easier: users pin one commit and get a reproducible scanner.
- Harder: SARIF upload is not allowed from fork pull requests; the user guide explains `upload-sarif: false`.
- Revisit: verify signed release provenance before installing (M5).

## Action Items

1. [x] `action.yml`, example workflow, test that forbids expressions in `run:` blocks and requires SHA pins.
2. [x] zizmor and actionlint in CI.
