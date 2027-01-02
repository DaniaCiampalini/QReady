# Security policy

## Supported versions

| Version | Security fixes |
|---|---|
| 0.4.x | yes |
| 0.3.x and older | no, please upgrade |

Before 1.0 only the latest minor release receives fixes.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting (Security tab, "Report a vulnerability"). Please do not open public issues for security problems. Include the version (`qready version`), a minimal input that reproduces the problem and what you expected. You should get an answer within 7 days.

## In scope

- A scanned file, archive, configuration or rules file that makes qready read outside the scan root, write anywhere, execute code, crash in native code or hang.
- Key material or secrets appearing in any report.
- A way to make a finding disappear or lose severity without the change showing in the report.
- A TLS or SSH server that makes `qready probe` crash, hang past its timeout or report support it does not have.
- A released wheel, sdist or image that does not match the tagged source, or whose attestation does not verify.
- The GitHub Action exposing the repository token or running input as code.

## Out of scope

Missed detections caused by missing rules. Please open a normal issue with a code sample so a rule can be added.
