# ADR-0001: Layered core with pluggable scanners and reporters

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

The tool reads several kinds of input (code, certificates, images, later live endpoints) and writes several formats (CBOM, SARIF, JSON, a dashboard). Every combination must rate the same algorithm the same way.

## Decision

One `core` package owns the catalogue, the risk model and the finding model. Scanners implement a two-method protocol (`wants`, `scan`) and return findings. Reporters turn a `ScanResult` into a format. The `app` layer runs scanners over a tree; the CLI and the future dashboard only call `app` and reporters.

## Options Considered

### Option A: shared core, scanner protocol

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | None |
| Scalability | New input types and formats are independent |
| Team familiarity | Standard layered design |

**Pros:** a severity change happens in one place; scanners are testable in isolation; a failing scanner cannot stop the others.
**Cons:** some indirection.

### Option B: one script per input type

**Pros:** quick to write.
**Cons:** each script grows its own idea of what "vulnerable" means; outputs drift.

## Consequences

- Easier: adding the OCI scanner in M3 and the network probes in M4.
- Harder: the finding model must stay general enough for all of them.
- Revisit: whether certificate and key findings need their own model once the network probes report certificate chains.

## Action Items

1. [x] Scanner protocol and orchestrator with per-file error isolation.
3. [x] Image scanning reuses the same scanners through the `scan_image` use case.
2. [ ] Import rule in CI that forbids `core` from importing outer layers.
