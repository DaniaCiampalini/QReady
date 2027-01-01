# Changelog

All notable changes are listed here. Versions follow semantic versioning.

## 0.2.0 (unreleased)

### Added
- Container image scanning: OCI image layouts as a directory or uncompressed tar, every blob digest verified while read, layers read in memory, hostile members skipped, size and count limits.
- Baselines: `--baseline` marks new findings, gates only on them and sets SARIF `baselineState`.
- `--store` to keep scan history, and `qready dashboard`: a read-only local dashboard with migration trend, status breakdown and filterable findings.
- `--sarif-output` and `--json-output` to write extra reports in the same run.
- Composite GitHub Action (`action.yml`) that installs from the lock file and uploads SARIF, with an example workflow.
- CI: zizmor and actionlint on workflows and the action; tests that require SHA-pinned actions and forbid expressions in `run:` blocks.
- `.gitattributes` to keep LF line endings on every platform.
- Documentation: user guide, documentation index, ADR index, ADR-0007 (image scanning) and ADR-0008 (action).

### Changed
- Dependabot waits 7 days before proposing a new version.
- Workflow permissions narrowed and documented per job.
- zstd-compressed layers are opened with an explicit mode and need Python 3.14.

### Security
- PEM parsing is linear time; a crafted 5 MB file previously stalled the scanner for about two minutes.
- Fixes from the independent M3 review:
  - image indexes and manifests are visited once per digest, with caps on descriptors and manifests and a size check against each descriptor; a repeated descriptor previously multiplied the work;
  - any image layer that is not fully read and verified (digest mismatch, broken compression, missing blob, size cap) makes the run exit with code 2; broken streams are hashed to the end and reported as digest mismatches; `--allow-unscanned-layers` relaxes only the non-tampering cases;
  - the action sets `UV_NO_CONFIG=1` so a `uv.toml` in the scanned workspace cannot steer its install, uploads SARIF only when the scan wrote it and deletes any SARIF already in the workspace first.

### Fixed
- Dashboard filter form returned 422 when "any" was selected.
- Dashboard rejected `[::1]` as a host; the Host check is now done by an own middleware.
- `--store` no longer changes the permissions of an existing directory.
- Finding ids in images no longer depend on the layer digest, so baselines survive image rebuilds.
- Files from discarded layers no longer count toward totals; the findings cap applies while a layer is read.
- The dashboard cache is guarded by a lock and bounded.

## 0.1.0

### Added
- Algorithm catalogue with quantum status, NIST categories and use-dependent replacements.
- Mosca-based risk model with per-path overrides, configured in TOML.
- Certificate and key scanner: X.509 PEM and DER, public and private keys, OpenSSH keys, ML-DSA and ML-KEM keys.
- tree-sitter code scanner for Python, Java, Go, C and JavaScript with 64 built-in TOML rules and custom rules.
- CycloneDX 1.6 CBOM, SARIF 2.1.0, JSON and text output.
- CLI: `scan`, `explain`, `version`.
