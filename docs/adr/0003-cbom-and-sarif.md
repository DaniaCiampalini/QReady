# ADR-0003: CycloneDX 1.6 CBOM and SARIF 2.1.0 as primary outputs

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

An inventory is only useful if other systems can read it: asset management, vulnerability management, GitHub code scanning, auditors.

## Decision

Emit CycloneDX 1.6 (which added `cryptographic-asset` components) as the inventory format and SARIF 2.1.0 for developer-facing alerts. Validate both against the official schemas in tests: CycloneDX through `cyclonedx-python-lib`, SARIF against the OASIS schema downloaded with a pinned SHA-256.

## Options Considered

### Option A: CycloneDX CBOM plus SARIF

**Pros:** open standards, existing consumers, GitHub shows SARIF natively.
**Cons:** CycloneDX crypto properties are young and some fields (mode, padding) are closed enumerations, so details outside them map to `other`.

### Option B: own JSON format only

**Pros:** full control.
**Cons:** nobody else can read it; every integration needs custom work.

## Consequences

- Easier: feeding Dependency-Track or GitHub without adapters.
- Harder: schema changes in CycloneDX 1.7 need a migration.
- Revisit: SPDX 3.0 security profile if customers ask for it.

## Action Items

1. [x] Schema validation for both formats in the test suite.
2. [x] Pinned SARIF schema download in CI.
