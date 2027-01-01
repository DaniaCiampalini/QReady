# ADR-0006: Supply chain controls

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

A security scanner runs with access to source code and CI tokens. If its own dependencies or workflow are compromised, the damage reaches every repository it scans.

## Decision

- Dependencies locked in `uv.lock` with hashes; CI installs with `uv sync --locked`.
- `pip-audit` on the exported lock, Bandit and CodeQL on the source, OpenSSF Scorecard on the repository.
- Every action pinned to a full commit SHA; workflows default to `contents: read`; checkout without persisted credentials.
- Dependabot for uv and actions.
- The tool scans its own source in CI and uploads the SARIF.
- Releases (M3) built in CI with SLSA provenance and Sigstore signatures, so the GitHub Action can verify what it installs.

## Consequences

- Easier: reproducing any build; showing users how the tool is built.
- Harder: every update goes through a reviewed PR.
- Revisit: SBOM of the tool itself as a release asset.

## Action Items

1. [x] Lock, audit and pin.
3. [x] zizmor and actionlint on workflows and `action.yml`; Dependabot cooldown of 7 days.
2. [ ] Signed releases with provenance (M3).
