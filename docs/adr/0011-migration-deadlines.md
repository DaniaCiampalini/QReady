# ADR-0011: Migration deadlines from published transition plans

**Status:** Accepted
**Date:** 2027-01-02
**Deciders:** Dania Ciampalini

## Context

Severity tells a team what to fix first, and Mosca's inequality (ADR-0005) explains why. It does not answer the question a compliance officer or a programme manager asks: by when does each asset have to be migrated? Several documents now give dates that organisations are measured against. NIST published the final IR 8547 in October 2026: quantum-vulnerable signatures and key establishment deprecated after 2030 and disallowed after 2035, at every key size. Two months later, on 30 December 2026, after a joint US government statement, NIST replaced those dates with its crypto transition timelines, which supersede SP 800-131A and IR 8547: elliptic curves under 384 bits (P-256, Ed25519 and the like) are deprecated now and disallowed after 2027, RSA of 2048 bits or more, larger curves and safe-prime finite-field DH are deprecated from 2029 and disallowed after 2032, and DSA is disallowed. NSA's CNSA 2.0 (advisory of September 2022, FAQ v2.1 of December 2024) mandates its algorithms from 31 December 2031, with web servers and cloud services on CNSA 2.0 only by 2033, and it asks for ML-KEM-1024, ML-DSA-87 and AES-256. The NIS Cooperation Group roadmap of June 2025 asks EU member states to migrate high-risk use cases by the end of 2030 and the rest by the end of 2035. The dates differ, and which one binds depends on who the organisation is.

## Decision

A finding carries an optional `deadline`: migrate-by date, whether it has passed, the plan's stage for it today, the profile and the source document. `core/deadlines.py` computes it from the finding alone (category, algorithm, scanner and rule), for one profile: `nist` (default, the December 2026 timelines), `nist-ir8547` (the superseded October 2026 dates, for plans that were agreed against them), `cnsa2`, `eu`, `eu-high-risk` or `none`. The profile is `policy.deadlines` in `qready.toml` and `--deadlines` on `scan`, `probe` and `report`.

Scans compute the deadline when they finish, so JSON, SARIF, CBOM (as `qready:` properties), the text report and the dashboard show it. `qready report` recomputes it for every finding with its own profile, so one plan has one timeline even when its input reports were made with different settings.

Broken algorithms (QR001) and private keys in the tree (QR006) are due now under every profile. Severity is unchanged: a deadline is information for planning, not a second rating.

## Options Considered

### Option A: deadline computed per profile and stored on the finding (chosen)

| Dimension | Assessment |
|---|---|
| Complexity | Low: one pure function, one optional field |
| Cost | none at run time |
| Scalability | a new plan is one more branch and a new enum value |
| Team familiarity | same pattern as the Mosca policy |

Pros: every output carries the date, the source travels with it, the plan can switch profile without rescanning.
Cons: a stored report shows the date for the profile and the day it was made.

### Option B: deadlines only in the migration plan

Pros: nothing to store. Cons: CI, SARIF and CBOM consumers, which are where most teams read results, would never see a date.

### Option C: deadlines raise severity as they approach

Pros: one number to sort by. Cons: mixes a regulatory calendar into a risk rating that is meant to follow the organisation's own threat model, and makes severity change with the wall clock, so a baseline would start failing on a date with no change to the code.

## Trade-off Analysis

Option A keeps the risk model and the calendar apart, which is what lets a team in the EU and a US defence supplier read the same scan differently. The cost is that the dates are this project's reading of three documents. To keep that honest, each deadline names its source, the module docstring quotes the rule it implements, and the user guide says the dates are not legal advice.

## Consequences

- Plans can be dated for the audience: `--deadlines eu-high-risk` for critical infrastructure, `cnsa2` for suppliers to US national security systems.
- Under `cnsa2` some quantum-resistant assets (ML-KEM-768, X25519MLKEM768, SLH-DSA) get a date, because they fall short of the CNSA 2.0 parameters; the plan lists them under review.
- When a document changes, `core/deadlines.py`, its tests and the tables in the user guide and the README change together.
- The NIST curve dates depend on knowing the curve. A finding whose curve could not be read from the code gets the earlier 2027 date, and its stage says so.
- The CNSA 2.0 categories other than web and cloud (networking equipment, operating systems, firmware signing) cannot be told apart from a scan, so they use the general 2031 date.

## Action Items

1. [x] `core/deadlines.py`, `Finding.deadline`, `policy.deadlines`, `--deadlines`.
2. [x] Deadlines in text, JSON, SARIF, CBOM, the dashboard and the plan.
3. [x] Follow NIST's December 2026 timelines, which superseded IR 8547 before this release; an independent review caught that the first draft still used IR 8547.
4. [ ] Revisit when the NIS Cooperation Group publishes its second deliverable, or when NIST or NSA change their dates again.
