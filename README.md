# QuantumReady

[![ci](https://github.com/DaniaCiampalini/QReady/actions/workflows/ci.yml/badge.svg)](https://github.com/DaniaCiampalini/QReady/actions/workflows/ci.yml)
[![security](https://github.com/DaniaCiampalini/QReady/actions/workflows/security.yml/badge.svg)](https://github.com/DaniaCiampalini/QReady/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DaniaCiampalini/QReady/badge)](https://scorecard.dev/viewer/?uri=github.com/DaniaCiampalini/QReady)
[![PyPI](https://img.shields.io/pypi/v/qready)](https://pypi.org/project/qready/)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/DaniaCiampalini/QReady/blob/main/LICENSE)

**Find the cryptography that quantum computers will break, in your code, certificates, keystores, server configuration, Kubernetes secrets, container images and live TLS, SSH, mail, LDAP and PostgreSQL servers, and get a migration plan dated against NIST's December 2026 timelines, CNSA 2.0 or the EU roadmap.**

`qready` builds a cryptographic inventory as a CycloneDX 1.6 CBOM, flags what is broken today and what Shor's algorithm will break, ranks the work with Mosca's inequality and reports it to the terminal, to GitHub code scanning (SARIF) and to a local dashboard that tracks migration over time.

## Contents

- [Why](#why)
- [Install](#install)
- [Quick start](#quick-start)
- [What it scans](#what-it-scans)
- [How risk is rated](#how-risk-is-rated)
- [Outputs](#outputs)
- [In CI: the GitHub Action](#in-ci-the-github-action)
- [Dashboard](#dashboard)
- [Security of the tool itself](#security-of-the-tool-itself)
- [Status and roadmap](#status-and-roadmap)
- [Documentation](#documentation)

## Why

The EU coordinated roadmap for the transition to post-quantum cryptography (June 2025) asks every organisation to start with an inventory of where cryptography is used. Traffic encrypted today can be recorded and decrypted once a cryptographically relevant quantum computer (CRQC) exists, so systems whose data must stay confidential for years are already late.

Most teams cannot answer "where do we use RSA?" without days of manual search. `qready` answers it in seconds, keeps answering it on every pull request and records the answer in a standard format.

## Install

```console
$ pipx install qready                       # or: uv tool install qready
$ pipx install "qready[dashboard]"          # with the local dashboard
$ docker run --rm -v "$PWD:/src:ro" ghcr.io/daniaciampalini/qready scan /src
```

Python 3.12 or later on Linux, macOS or Windows. Every release on PyPI and GHCR is built by GitHub Actions from a tagged commit and carries a signed provenance attestation; [docs/adopting.md](https://github.com/DaniaCiampalini/QReady/blob/main/docs/adopting.md) shows how to verify one, how to install offline and what the tool sends over the network (nothing, unless you run `qready probe`).

## Quick start

```console
$ qready scan path/to/repo
```

```text
qready 0.6.0: 7 files scanned in fixtures
  critical 13  high 13  medium 2  low 1  info 6
[CRITICAL] QR001 certs/legacy-sha1.crt:1
           certificate CN=legacy-sha1.example.test: RSA with SHA-1 is insecure today;
           replace with ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots and firmware
[CRITICAL] QR001 code/Sample.java:8
           AES-ECB is insecure today; replace with AES-256-GCM or ChaCha20-Poly1305
...
```

More commands:

```console
$ qready scan . --format cbom -o cbom.json                  # CycloneDX 1.6 inventory
$ qready scan . --format sarif -o qready.sarif              # for GitHub code scanning
$ qready scan app-image.tar                                  # OCI image (podman save --format oci-archive)
$ qready probe example.com ssh://git.example.com            # does the server offer ML-KEM?
$ qready probe smtp://mx.example.com ldap://dir.example.com # through STARTTLS
$ qready scan . --baseline last.json                         # fail only on new findings
$ qready scan ~/src/api --name org/api --store inventory     # one inventory for many repos
$ qready report --store inventory -f html -o plan.html       # the migration plan
$ qready report --store inventory --deadlines eu-high-risk   # dated for the EU 2030 milestone
$ qready scan . --store .qready/scans && qready dashboard    # history and trends
$ qready explain "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"     # how a name is interpreted
```

The exit code is `0` when nothing reaches the `fail_on` threshold (default `high`), `1` when something does and `2` for invalid input. Full reference: [docs/user-guide.md](https://github.com/DaniaCiampalini/QReady/blob/main/docs/user-guide.md).

## What it scans

| Source | What is read | Notes |
|---|---|---|
| Source code | Python, Java, Go, C, JavaScript | parsed with tree-sitter, import aliases resolved, key sizes, curves and modes read from literal arguments |
| Certificates and keys | X.509 (PEM, DER), public and private keys, OpenSSH keys, `authorized_keys`, `known_hosts` | rated on key and signature; ML-DSA and ML-KEM keys recognised as quantum-resistant |
| Server configuration | nginx, Apache httpd, HAProxy, `openssl.cnf`, `sshd_config` and `ssh_config` | protocol versions, cipher suites, key exchange groups and SSH algorithms; cipher strings expanded with OpenSSL |
| Kubernetes | `Secret` manifests | certificates and keys in `data` decoded and rated |
| Keystores | JKS, JCEKS, PKCS#12 | certificates in Java keystores read without the store password, private key entries reported |
| Container images | OCI image layout, as a directory or an uncompressed tar | every layer digest verified, layers read in memory, files deleted in later layers still reported |
| TLS servers | the group chosen for a ClientHello offering X25519MLKEM768, TLS version, certificate | only the first server message is read, so no session is set up |
| Mail, LDAP and PostgreSQL | the same, after SMTP, IMAP or POP3 STARTTLS, LDAP StartTLS or the PostgreSQL `SSLRequest`, and on the implicit TLS ports | each protocol's plaintext step follows its RFC or the PostgreSQL protocol docs |
| SSH servers | key exchange and host key algorithms from `SSH_MSG_KEXINIT`, and the size and fingerprint of an RSA or DSA host key | `mlkem768x25519-sha256` and `sntrup761x25519-sha512` count as post-quantum; the connection closes before any authentication |

Libraries covered by the 64 built-in rules:

| Language | Libraries |
|---|---|
| Python | `hashlib`, `hmac`, `cryptography`, PyCryptodome |
| Java | JCA: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`, `KEM`, `MessageDigest`, `Mac`, key specs |
| Go | `crypto/*`, including `crypto/ecdh` and `crypto/mlkem` |
| C | OpenSSL 1.1 and 3.x, including `EVP_PKEY_Q_keygen` and ML-KEM by name |
| JavaScript | Node `crypto`, WebCrypto `subtle` |

Rules are TOML and validated on load, so a team can cover its own wrappers with `--rules` ([docs/rules.md](https://github.com/DaniaCiampalini/QReady/blob/main/docs/rules.md)). Private keys found anywhere are reported as exposed; reports store only the SHA-256 of the public key.

## How risk is rated

| Status | Examples | Severity |
|---|---|---|
| broken today | MD5, SHA-1, DES, 3DES, RC4, ECB, RSA below 2048 bits, SHA-1 signatures | critical |
| Shor, key establishment | RSA encryption, ECDH, X25519, DH | high if shelf life + migration time > years to a CRQC, else medium |
| Shor, signatures | RSA, ECDSA, Ed25519 | high if migration is too slow or a certificate outlives the CRQC date, else medium |
| Grover | AES-128, AES of unknown size | low |
| quantum-resistant | AES-256, SHA-2, SHA-3, ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, `mlkem768x25519-sha256` | info (inventory) |

The three numbers come from a `qready.toml` policy and can differ per path:

```toml
[policy]
shelf_life_years = 10     # how long data must stay confidential
migration_years = 5       # how long your migration takes
crqc_years = 10           # your assumption, not a prediction made by this tool
fail_on = "high"

[[policy.override]]
paths = ["services/payments/**"]
shelf_life_years = 25
```

Each finding names the replacement: ML-KEM-768 (FIPS 203) for key establishment, ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures, AES-256-GCM for weak ciphers, SHA-256 or SHA3-256 for weak hashes.

Each finding also gets a migrate-by date from a published timeline, chosen with `deadlines` in the policy or `--deadlines`:

| Profile | Quantum-vulnerable algorithms are due | Source |
|---|---|---|
| `nist` (default) | 2027-12-31 for curves under 384 bits (P-256, X25519, Ed25519); 2032-12-31 for RSA, larger curves and finite-field DH; DSA now | NIST crypto transition timelines, 30 December 2026, which supersede IR 8547 |
| `nist-ir8547` | 2035-12-31 | NIST IR 8547, October 2026 |
| `cnsa2` | 2031-12-31, or 2033 for HTTPS endpoints; ML-KEM-768, ML-DSA-65, SLH-DSA, AES-128 and SHA-256 also fall short | NSA CNSA 2.0, with FAQ v2.1 of December 2024 |
| `eu`, `eu-high-risk` | 2035-12-31, or 2030-12-31 for high-risk use cases | NIS Cooperation Group roadmap, June 2025 |

Algorithms broken today and private keys in the tree are due now under every profile.

## Outputs

| Format | For | Validated against |
|---|---|---|
| `cbom` | asset inventories, Dependency-Track, auditors | official CycloneDX 1.6 schema |
| `sarif` | GitHub code scanning and other SAST consumers, with `baselineState` when a baseline is used | OASIS SARIF 2.1.0 schema |
| `json` | scripts, baselines, the dashboard | Pydantic models |
| `text` | people | |

Extra copies can be written in the same run with `--sarif-output` and `--json-output`.

## In CI: the GitHub Action

```yaml
permissions:
  contents: read

jobs:
  qready:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: DaniaCiampalini/QReady@<release-commit-sha> # v0.4.0
        with:
          path: .
          fail-on: high
          baseline: qready-baseline.json   # optional: block only new findings
```

The action installs `qready` from its own locked dependencies, passes inputs to the shell only through environment variables, uploads SARIF and fails the job on findings at or above `fail-on`. Inputs and outputs: [docs/user-guide.md#github-action](https://github.com/DaniaCiampalini/QReady/blob/main/docs/user-guide.md#github-action). A full workflow is in [examples/qready-workflow.yml](https://github.com/DaniaCiampalini/QReady/blob/main/examples/qready-workflow.yml).

## Dashboard

```console
$ qready scan . --store .qready/scans
$ qready dashboard            # http://127.0.0.1:8765/
```

The dashboard shows the latest inventory by severity and status, the share of quantum-resistant algorithms over time and every finding with its reason, evidence and replacement, filterable by severity, category and path. It is read-only, binds to loopback only, rejects foreign `Host` headers, serves no JavaScript and sends a strict Content Security Policy ([ADR-0004](https://github.com/DaniaCiampalini/QReady/blob/main/docs/adr/0004-dashboard.md)).

## Security of the tool itself

A scanner runs on untrusted input with access to source code and CI tokens, so it is built like security software:

- Input handling: symlinks are never followed, files are reopened with `O_NOFOLLOW`, sizes and counts are capped, syntax trees are walked iteratively, PEM is parsed in linear time and a crash in one file does not stop the scan.
- Images: blobs are hashed while read; a layer that cannot be fully read and verified (digest mismatch, broken compression, missing blob, a size cap reached) contributes nothing and makes the run exit with code 2, so a tampered or padded image cannot pass a gate; every index and manifest is read once and checked against its declared size; layer members with absolute paths, `..`, links or device types are skipped; unpacked size, layer count and descriptor count are capped; nothing is written to disk.
- Network: probes contact only endpoints named on the command line (no ranges or patterns, at most 64), every read is bounded and under a deadline, the ML-KEM and X25519 keys in each hello are thrown away and no handshake is completed; an endpoint that cannot be checked makes the run exit with code 2.
- Secrets: key material never enters a report.
- Supply chain: dependencies locked with hashes and audited, every action pinned to a commit, Dependabot with a 7-day cooldown, CodeQL, Bandit, zizmor and actionlint in CI, OpenSSF Scorecard, and `qready` scans its own repository. Releases are published with PyPI trusted publishing (no stored token) and GitHub artifact attestations; the container image runs as an unprivileged user and installs only hash-checked dependencies ([ADR-0010](https://github.com/DaniaCiampalini/QReady/blob/main/docs/adr/0010-releases-and-distribution.md)).
- Tests: 529 tests, 94% branch coverage, mypy strict; fixtures for every language with exact expected findings; tests for hostile archives, index fan-out, digest tampering, XSS through scanned content, DNS rebinding and malformed TLS and SSH replies; the probes are also tested against real OpenSSL servers, including OpenSSL 3.5 accepting the X25519MLKEM768 share.
- Review: M3 and M4 went through independent code review. For M3 it found an index fan-out denial of service, ways to make a damaged image pass the gate and defects in the dashboard, the store and the action. For M4 it found two ways for an unreadable endpoint to pass with exit code 0 and a timeout that grew with the number of DNS addresses. Each was fixed with a regression test.

The [threat model](https://github.com/DaniaCiampalini/QReady/blob/main/docs/threat-model.md) lists every threat and its status.

## Status and roadmap

| | Milestone |
|---|---|
| ✅ M0 | repository, CI, audits |
| ✅ M1 | catalogue, risk model, certificate and key scanner, CycloneDX CBOM |
| ✅ M2 | tree-sitter scanner for five languages, TOML rules, SARIF |
| ✅ M3 | OCI image scanner, baselines, GitHub Action, local dashboard |
| ✅ M4 | network probes: TLS ClientHello offering X25519MLKEM768, SSH KEXINIT |
| ✅ 0.4 | releases on PyPI and GHCR with provenance, adoption guide |
| ✅ 0.5 | server configuration, Kubernetes secrets, keystores, migration plan (`qready report`), multi-target inventory in the dashboard |
| ✅ 0.6 | migration deadlines (NIST December 2026 timelines, IR 8547, CNSA 2.0, EU roadmap), STARTTLS probes, SSH host key sizes, SHA-3 and DSA-SHA-2 certificate signatures, Python 3.14 |

Known limits: static detection sees what its rules describe; algorithm names built at runtime and key sizes set far from the algorithm are missed or reported without a size; zstd-compressed layers need Python 3.14; probes do not speak XMPP, FTP or MySQL STARTTLS, and read SSH host key sizes only through an ECDH key exchange. A clean report means no rule matched.

## Documentation

| Document | Content |
|---|---|
| [Adopting qready](https://github.com/DaniaCiampalini/QReady/blob/main/docs/adopting.md) | installing, verifying releases, data handling, permissions, support policy |
| [User guide](https://github.com/DaniaCiampalini/QReady/blob/main/docs/user-guide.md) | installation, every command and option, configuration, images, probes, baselines, action, dashboard |
| [Rules and categories](https://github.com/DaniaCiampalini/QReady/blob/main/docs/rules.md) | finding categories QR001 to QR100 and how to write rules |
| [Design](https://github.com/DaniaCiampalini/QReady/blob/main/docs/design.md) | architecture, data model, algorithms, milestones |
| [Threat model](https://github.com/DaniaCiampalini/QReady/blob/main/docs/threat-model.md) | assets, trust boundaries, STRIDE table, residual risks |
| [Decision records](https://github.com/DaniaCiampalini/QReady/blob/main/docs/adr/README.md) | why each major choice was made |
| [Contributing](https://github.com/DaniaCiampalini/QReady/blob/main/CONTRIBUTING.md) and [Security policy](https://github.com/DaniaCiampalini/QReady/blob/main/SECURITY.md) | how to help and how to report a vulnerability |

## License

Apache 2.0. See [LICENSE](https://github.com/DaniaCiampalini/QReady/blob/main/LICENSE).
