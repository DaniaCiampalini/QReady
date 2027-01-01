# ADR-0004: Local read-only dashboard

**Status:** Accepted (implemented in 0.2.0)
**Date:** 2026-12-30
**Deciders:** Dania Ciampalini

## Context

Security leads want to see migration progress over time and filter thousands of findings. A CLI report does not show trends. A dashboard adds an attack surface: a local web server can be reached by any page open in the user's browser.

## Decision

`qready dashboard` runs a FastAPI application bound to 127.0.0.1 that reads scans stored as JSON (`qready scan --store`) and renders HTML on the server with Jinja2. No write routes, no authentication needed on loopback, Host header pinned to `127.0.0.1`, `localhost` and `[::1]` against DNS rebinding (by an own middleware, since Starlette's `TrustedHostMiddleware` mishandles bracketed IPv6), strict Content Security Policy, charts drawn as inline SVG on the server, no third-party scripts.

## Options Considered

### Option A: server-rendered FastAPI, read-only, loopback

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | None |
| Scalability | Fine for one team; organisation-wide needs M5 |
| Team familiarity | Python only |

**Pros:** small attack surface, same models as the CLI, no JavaScript build chain.
**Cons:** less interactive than a single page app.

### Option B: React single page app plus REST API

**Pros:** rich interaction.
**Cons:** npm supply chain, CORS and token handling, much more code to secure.

### Option C: static HTML report generated per scan

**Pros:** no server at all; can be a CI artifact.
**Cons:** no history across scans.

## Trade-off Analysis

Option A gives history and filtering with the smallest surface. Option C is cheap and complements it, so the HTML report from the same templates is produced as a CI artifact too.

## Consequences

- Easier: demoing progress; sharing a static report from CI.
- Harder: templates must escape every field from scanned files (paths and snippets are attacker controlled).
- Revisit: multi-user hosting belongs to M5 with real authentication.

## Action Items

1. [x] `--store` option writing scans to `.qready/scans/`.
2. [x] Dashboard with Host check, CSP and template autoescape tests (with `<script>` injected through scanned code).
3. [ ] Static HTML report from the same templates as a CI artifact.
