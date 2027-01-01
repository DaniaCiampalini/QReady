# ADR-0007: Scan OCI image layouts in memory with digest verification

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

Cryptography in production often lives in container images: base image libraries, copied certificates, keys baked in by mistake. Images come from registries and CI artifacts and must be treated as hostile. The OCI image layout specification requires that the content of `blobs/<alg>/<encoded>` match its digest. Python's `tarfile` documentation warns that no extraction filter prevents denial of service and recommends extra limits.

## Decision

Read OCI image layouts (directory or uncompressed tar) directly. Verify every blob digest while streaming it. Read layer members into memory one at a time with `TarFile.extractfile` and never extract to disk. Keep only regular files with safe relative paths. Cap layer size, unpacked size, file size, layer count, JSON size and index depth. Discard the findings of a layer whose digest does not match.

## Options Considered

### Option A: in-memory streaming with verification

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | None |
| Scalability | Memory bounded by the largest scanned file, not the image |
| Team familiarity | Python standard library |

**Pros:** no disk writes, so no traversal into the host; integrity checked; same scanners as directories.
**Cons:** a layer is decompressed once per scan; zstd needs Python 3.14.

### Option B: extract with `tarfile` `data` filter, then scan the directory

**Pros:** reuses the directory walker as is.
**Cons:** disk writes, filters do not stop bombs, cleanup on failure, slower.

### Option C: call an external tool (skopeo, crane, syft)

**Pros:** mature parsers.
**Cons:** new binary dependency and trust boundary; harder to test.

## Trade-off Analysis

Option A keeps the attack surface inside code that is tested here and makes digest verification part of reading, not a separate step that could be skipped.

## Consequences

- Easier: scanning images in CI without privileges or Docker.
- Harder: registry pulls are out of scope; users export the image first (podman, skopeo, docker buildx, docker save).
- Revisit: opening language archives (wheels, jars) found inside layers.

## Action Items

1. [x] Directory and tar stores, digest verification, limits, hostile member tests.
2. [ ] Optional registry pull with digest pinning.
