# Threat model

Scope: QuantumReady as software that reads untrusted repositories, certificates and container images, and (from M3) serves a local dashboard.

## Assets

- Secrets that may sit in the scanned tree: private keys, tokens. The scanner sees them and must not spread them.
- Integrity of the inventory. A missed or downgraded finding leaves vulnerable cryptography in place.
- The host: a developer laptop or a CI runner with repository write tokens.

## Actors

- Author of a malicious repository or image that a CI job scans automatically, for example a pull request from a fork.
- Someone who reads published reports (SARIF in code scanning, CBOM artifacts).
- A compromised dependency or GitHub Action.
- In M3, a web page in the user's browser trying to reach the local dashboard.

## Trust boundaries

1. Files under the scan root, including names, links and archive members.
2. Parsers: tree-sitter (C), OpenSSL behind `cryptography`, TOML.
3. Outputs leaving the machine: SARIF, CBOM, JSON.
4. The dashboard socket (M3).
5. CI and the package registries.

## STRIDE analysis

| Threat | Where | Mitigation | Status |
|---|---|---|---|
| Information disclosure: private key copied into a report | outputs | only the SHA-256 of the public key and a fixed description are stored; a test checks that key bytes never appear in the serialised finding | done |
| Information disclosure: secrets in evidence snippets | outputs | evidence is the matched call or a generated description, clipped to 200 characters | done; a call with a hard-coded key literal can still show part of it, documented |
| Tampering: symlink to files outside the root (`/etc`, `~/.ssh`) | file input | walker never follows links; reader opens with `O_NOFOLLOW` and rechecks with `fstat` after the walk | done, tested |
| Tampering: file replaced between walk and read | file input | reader rejects anything that is no longer a regular file or has grown past the limit | done, tested |
| Denial of service: huge files, millions of files, endless findings | file input | limits on file size, file count and findings; source files over 2 MB skipped by the code scanner | done, tested |
| Denial of service: deeply nested code | parser | iterative tree walk with a depth cap | done, tested |
| Denial of service: pathological PEM or SSH content | parser | PEM markers found in one pass and paired by binary search (a 5 MB file of unmatched BEGIN lines took 123 s with a backtracking regex, now well under a second), blocks capped at 64 KB and 1000 per file | done, tested |
| Elevation of privilege: code execution from scanned files | parser | nothing is imported, evaluated or executed; tree-sitter only builds syntax trees | done by design |
| Tampering: one malformed file hides the rest of the inventory | app | scanner exceptions are caught per file and listed in the report; SARIF marks the run as not fully successful | done, tested |
| Tampering: malicious config or rules file | config | size limits, strict schemas with unknown keys rejected, algorithms checked against the catalogue | done, tested |
| Tampering: path traversal and link members in image layers | OCI (M3) | members normalised and confined to a virtual root, links and devices skipped, decompression ratio and total size capped, nothing written to disk | planned M3 |
| Spoofing and CSRF against the dashboard | dashboard (M3) | loopback bind, Host header check, no state-changing routes, strict CSP | planned M3 |
| Tampering: compromised dependency or action | build | `uv.lock` with hashes, `pip-audit`, Bandit, CodeQL, actions pinned by SHA, Dependabot, Scorecard | done in CI config |

## Residual risks

- tree-sitter grammars and OpenSSL are C code. A crafted file could trigger a bug there. Running scans of untrusted input inside a container without network is recommended. GitHub-hosted runners start each job in a fresh VM, which limits but does not remove the impact.
- Static analysis has false negatives. A clean report means no rule matched, not that the code has no weak cryptography.
- Mosca parameters are assumptions. Severity changes when they change, and reports print them for that reason.
