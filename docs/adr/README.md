# Architecture decision records

Each record states the context, the options considered, the decision and its consequences.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-architecture.md) | Layered core with pluggable scanners and reporters | Accepted |
| [0002](0002-tree-sitter-detection.md) | tree-sitter parsing with data-driven TOML rules | Accepted |
| [0003](0003-cbom-and-sarif.md) | CycloneDX 1.6 CBOM and SARIF 2.1.0 as primary outputs | Accepted |
| [0004](0004-dashboard.md) | Local read-only dashboard | Accepted |
| [0005](0005-risk-model.md) | Mosca's inequality for prioritisation | Accepted |
| [0006](0006-supply-chain.md) | Supply chain controls | Accepted |
| [0007](0007-oci-image-scanning.md) | Scan OCI image layouts in memory with digest verification | Accepted |
| [0008](0008-github-action.md) | Composite GitHub Action that installs from the lock file | Accepted |
| [0009](0009-network-probes.md) | Network probes that read the first server message only | Accepted |
| [0010](0010-releases-and-distribution.md) | Releases on PyPI and GHCR, built and attested by GitHub Actions | Accepted |
| [0011](0011-migration-deadlines.md) | Migration deadlines from published transition plans | Accepted |
| [0012](0012-starttls-and-ssh-host-keys.md) | STARTTLS probes and one ECDH step to read SSH host keys | Accepted |

New decisions get the next number and follow the same template.
