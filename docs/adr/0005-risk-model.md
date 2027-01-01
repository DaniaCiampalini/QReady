# ADR-0005: Mosca's inequality for prioritisation

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

An inventory of hundreds of RSA uses is not a plan. Teams need an order of work that reflects how long their data must stay secret and how slowly their systems change.

## Decision

Rate Shor-vulnerable assets with Mosca's inequality: shelf life x plus migration time y against time to a cryptographically relevant quantum computer z. Key establishment is high when x + y > z. Signatures are high when y ≥ z or a certificate outlives now + z. All three values are configurable, globally and per path glob, and printed in every reason.

## Options Considered

### Option A: Mosca with per-path overrides

**Pros:** widely used in post-quantum migration planning; explainable in one sentence; lets a payments service weigh more than a demo app.
**Cons:** z is a guess.

### Option B: fixed severity per algorithm

**Pros:** simple.
**Cons:** treats a 30-year medical record and a session cookie the same.

## Consequences

- Easier: explaining priorities to management; tuning per system.
- Harder: results change with configuration, so reports must carry it.
- Revisit: add data classification labels as an alternative to path globs.

## Action Items

1. [x] Config schema and per-path overrides.
2. [ ] Print the policy in SARIF run properties and in the dashboard.
