# QuantumReady design

Status: accepted for M0 to M2, proposed for M3 onwards.
Owner: Dania Ciampalini.
Last update: 2026-12-30.

## 1. Intent

Organisations have to move their public key cryptography to post-quantum algorithms. The EU coordinated roadmap of June 2025 asks for a cryptographic inventory as the first step, and most teams cannot produce one: they do not know where RSA, ECDH or ECDSA sit in their code, their certificates and their container images.

QuantumReady (`qready`) builds that inventory. It scans source code, certificates, keys and (from M3) container images, records every cryptographic asset in a CycloneDX 1.6 CBOM, rates each one with Mosca's inequality and tells the team what to migrate first and to what.

It runs in three places: on a laptop as a CLI, in every pull request as a GitHub Action that uploads SARIF to code scanning, and as a local dashboard that shows how the inventory changes over time.

## 2. Goals

1. Find cryptography in Python, Java, Go, C and JavaScript code with a real parser, not text search, and record file, line and column.
2. Read X.509 certificates, public and private keys and SSH keys without ever storing key material.
3. Classify every asset: classically broken, quantum-vulnerable (Shor), weakened (Grover), quantum-resistant or unknown, with NIST security categories.
4. Rate urgency per asset with configurable Mosca parameters, per path where needed.
5. Produce standard outputs that other tools already read: CycloneDX 1.6 CBOM and SARIF 2.1.0, both validated against the official schemas in the test suite.
6. Be safe to run on untrusted input: hostile archives, symlinks, huge files and malformed certificates.

## 3. Non-goals

- Proving that code is free of weak cryptography. Static detection misses dynamic algorithm names and wrappers it has no rule for.
- Data flow analysis. `KeyPairGenerator.getInstance("RSA")` followed by `initialize(1024)` is reported as RSA without a size.
- Rewriting code. The tool recommends replacements; it does not apply them.
- Network scanning in v1. The TLS and SSH probes are planned for M4.

## 4. Anti-goals

The project fails, even with every test green, if:

- a report contains private key material or enough of it to reconstruct a key;
- a high severity verdict appears without a reason a reviewer can check;
- the tool executes, imports or evaluates scanned code;
- default thresholds are presented as facts about when quantum computers will arrive.

## 5. Constraints

- Free software only, runs offline. The only network access in v1 is the dependency install.
- Python 3.12+, typed with mypy strict, so contributors from security teams can read it.
- Rules must be data, so a team can add detection for an internal wrapper without a code change.

## 6. Architecture

```
src/qready/
  core/        catalog (algorithm names to families, status, NIST levels),
               models (Finding and friends), policy (TOML config), risk (Mosca),
               fs (walker and reader that never follow links)
  scanners/    base protocol; certs; code/ (tree-sitter extraction, TOML rules, scanner);
               oci (M3)
  reporters/   cbom (CycloneDX 1.6), sarif (2.1.0), text and JSON
  app/         scan use case: walk, dispatch to scanners, collect, sort, deduplicate
  cli.py       Typer entry point
  dashboard/   (M3) local read-only web UI over stored scans
```

Dependencies point inward: scanners and reporters import `core`, `app` imports scanners, the CLI and the dashboard import `app` and reporters. `core` imports nothing from the outer layers.

### 6.1 The catalogue

`core/catalog.py` maps a name as it appears in code or in a certificate (`"SHA256withRSA"`, `"aes-128-cbc"`, `NID_X9_62_prime256v1`, `"ML-KEM-768"`) to an `Algorithm` value: family, key size, curve, mode, padding and hash. From that value it derives:

- status: classically broken if the family is broken (MD5, SHA-1, DES, 3DES, RC4, Blowfish), if the key is below the minimum (RSA, DH and DSA under 2048 bits), if the mode is ECB or if a signature uses SHA-1 or MD5; quantum-vulnerable for every Shor target; weakened for symmetric keys under 192 bits; resistant otherwise;
- classical strength from NIST SP 800-57 Part 1;
- NIST quantum category (0 for anything Shor breaks);
- a replacement that depends on use: ML-KEM-768 (FIPS 203) for key establishment, ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures, AES-256-GCM for weak ciphers, SHA-256 or SHA3-256 for weak hashes.

### 6.2 Code scanning

Each language has a tree-sitter grammar from PyPI. The extractor walks the syntax tree iteratively (no recursion, depth capped) and emits `Call` values: callee as written, positional and keyword arguments, string and integer literals, line and column. JavaScript object literals become keyword arguments, so `{ modulusLength: 2048 }` is read like a Python keyword.

Import aliases are expanded before matching. For Python the extractor reads `import` and `from ... import` statements; for JavaScript it reads `require('crypto')` and `import` forms, including destructuring and renames.

Rules live in `scanners/code/rules.toml` and are validated by Pydantic when loaded: every fixed algorithm must exist in the catalogue, every rule needs exactly one source for the algorithm name and ids must be unique. A rule names callees (exact, dotted suffix or glob) and says where to read the algorithm, key size, curve and mode. Users can load extra rules with `--rules`.

Python calls with `usedforsecurity=False` are downgraded to low severity with a note, because Python defines that flag for non-security hashing.

### 6.3 Certificate and key scanning

PEM blocks are found with a bounded regular expression and parsed with `cryptography`. DER is tried for `.der`, `.cer` and `.crt` files without PEM. SSH public keys are read from `authorized_keys`, `known_hosts` and `.pub` style lines, including option prefixes.

A certificate produces one finding whose severity is the worse of its public key and its signature algorithm. A certificate still valid after the assumed CRQC date is rated high. Private keys are reported as exposed (critical if unencrypted, high if encrypted); only the SHA-256 of the public key is stored. ML-DSA and ML-KEM keys are recognised when the installed `cryptography` supports them.

### 6.4 Risk model

For an asset that Shor's algorithm breaks, with shelf life x, migration time y and time to a cryptographically relevant quantum computer z (all in years, configurable globally and per path glob):

- key establishment and encryption: high if x + y > z, medium otherwise, because recorded traffic can be decrypted later;
- signatures: high if y ≥ z or if the certificate stays valid beyond now + z, medium otherwise, because forgery only matters once a CRQC exists;
- public key algorithms of unknown use: treated as key establishment, the cautious choice.

The defaults (x = 10, y = 5, z = 10) are pessimistic on purpose. The documentation states that z belongs to the organisation's own threat assessment.

### 6.5 Findings and identity

A finding carries category (QR001 to QR006, QR100), severity, reason, algorithm record, location, short evidence and, for certificates and keys, structured details. Its id is a hash of rule, path, algorithm and normalised snippet, without the line number, so moving code does not create a new alert. Identical snippets in one file get an ordinal suffix.

### 6.6 Outputs

- CycloneDX 1.6: one component per distinct algorithm, certificate and key, with `evidence.occurrences` for every location. Certificates link to their signature algorithm and to a related-crypto-material component for the public key. Quantum status, replacement and worst severity go in `qready:` properties.
- SARIF 2.1.0: one rule per category, one result per finding, `partialFingerprints` set to the finding id, `security-severity` set so GitHub orders alerts sensibly. Info findings are left out unless asked for.
- JSON and text for people and scripts.

Exit codes: 0 when nothing reaches the threshold, 1 when something does, 2 for bad input or configuration.

## 7. GitHub Action (M3)

A composite action installs qready from the tagged release, scans the checkout, uploads SARIF with `github/codeql-action/upload-sarif` and fails the job on findings at or above `fail-on`. A `baseline` input takes a previous JSON report; only findings whose id is not in the baseline count toward failure, so a team can adopt the tool on a legacy codebase and block only new weak cryptography.

## 8. Dashboard (M3)

See ADR-0004. `qready dashboard` serves a read-only web UI on 127.0.0.1 from scans stored with `qready scan --store`. It shows:

- the current inventory by status and severity, filterable by path and algorithm;
- migration progress over time (share of assets that are quantum-resistant per scan);
- for each finding, the reason, the evidence and the recommended replacement;
- the Mosca parameters in force, so nobody mistakes them for facts.

Security choices: bound to loopback by default, no write endpoints, server-rendered HTML with a strict Content Security Policy and no third-party scripts, scan files validated with the same Pydantic models as the CLI output.

## 9. Milestones

| Milestone | Content | Exit criterion |
|---|---|---|
| M0 | repository, CI, lint, types, audits | CI green on a clean clone |
| M1 | catalogue, risk model, certificate and key scanner, CBOM | CBOM validates against CycloneDX 1.6; no key material in any output |
| M2 | tree-sitter scanner for five languages, TOML rules, SARIF | fixtures in every language give the expected findings; SARIF validates against the OASIS schema |
| M3 | OCI image scanner, GitHub Action with baseline, dashboard | action blocks a PR that adds MD5; dashboard shows two scans of the same repo |
| M4 | TLS probe (X25519MLKEM768 in ClientHello), SSH KEXINIT probe | probe correctly reports hybrid support on a test server |
| M5 | REST API for organisation-wide inventories | API passes its own security test suite |

## 10. Open points

- C++ and TypeScript need their own grammars; today `.cpp` and `.ts` are skipped.
- Java key sizes set after `getInstance` are not linked to the algorithm without data flow.
- The OCI scanner must decide how deep to go into language package archives (wheels, jars) inside images.
