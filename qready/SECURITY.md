# Security policy

## Reporting a vulnerability

Use GitHub's private vulnerability reporting (Security tab, "Report a vulnerability"). Please do not open public issues for security problems. Include the version (`qready version`), a minimal input that reproduces the problem and what you expected. You should get an answer within 7 days.

## In scope

- A scanned file, archive, configuration or rules file that makes qready read outside the scan root, write anywhere, execute code, crash in native code or hang.
- Key material or secrets appearing in any report.
- A way to make a finding disappear or lose severity without the change showing in the report.

## Out of scope

Missed detections caused by missing rules. Please open a normal issue with a code sample so a rule can be added.
