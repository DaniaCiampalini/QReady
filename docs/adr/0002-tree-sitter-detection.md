# ADR-0002: tree-sitter parsing with data-driven rules

**Status:** Accepted
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

Code detection must work across five languages, read arguments such as key sizes and curve names, and avoid flagging comments, strings in logs or variable names that happen to contain "md5".

## Decision

Parse every file with the tree-sitter grammar for its language, extract calls with literal arguments and match them against rules written in TOML and validated by Pydantic. Expand import aliases before matching.

## Options Considered

### Option A: tree-sitter plus TOML rules

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | None; grammars are on PyPI as wheels |
| Scalability | New language = grammar plus a small adapter |
| Team familiarity | New API, small surface |

**Pros:** structural matches, real line and column, arguments as values; rules readable and extendable by users.
**Cons:** C grammars in the process; no data flow.

### Option B: regular expressions with YAML rules

**Pros:** trivial to write.
**Cons:** many false positives (comments, strings, identifiers) and no reliable argument extraction.

### Option C: Semgrep as engine

**Pros:** mature rule language, data flow in the paid tier.
**Cons:** heavy dependency, licence change history, and the interesting work moves out of this project.

## Trade-off Analysis

Option A gives most of Semgrep's precision for this narrow job with a fraction of the dependency weight, and keeps the matching logic in code that is tested here.

## Consequences

- Easier: per-language fixtures with exact expected findings; user rules for internal wrappers.
- Harder: each grammar version can rename node types; tests pin the expected output.
- Revisit: TypeScript and C++ grammars; light intra-file data flow for Java key sizes.

## Action Items

1. [x] Grammars for Python, Java, Go, C, JavaScript with fixtures.
2. [ ] TypeScript and C++.
