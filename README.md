# QuantumReady

Find the cryptography that quantum computers will break, in your code and your certificates, and get a migration plan in a format your other tools already read.

`qready` scans a repository, records every cryptographic asset in a CycloneDX 1.6 CBOM, flags what is broken today and what Shor's algorithm will break, and ranks the work with Mosca's inequality. Results go to the terminal, to GitHub code scanning as SARIF or to any tool that reads CycloneDX.

> Status: **v0.1, M2 complete.** Code scanning in five languages, certificate and key scanning, CBOM and SARIF output. Container images, the GitHub Action and the dashboard are next ([roadmap](#roadmap)).

## Why

The EU coordinated roadmap for post-quantum cryptography (June 2025) starts with one task for every organisation: build an inventory of where cryptography is used. Encrypted traffic recorded today can be decrypted once a large enough quantum computer exists, so systems whose data must stay secret for years are already late. Most teams cannot answer "where do we use RSA?" without a week of grep. This tool answers it in seconds and keeps answering it on every pull request.

## Example

```console
$ qready scan tests/fixtures
qready 0.1.0: 7 files scanned in fixtures
  critical 13  high 13  medium 2  low 1  info 6
[CRITICAL] QR001 certs/legacy-sha1.crt:1
           certificate CN=legacy-sha1.example.test: RSA with SHA-1 is insecure today;
           replace with ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots and firmware
[CRITICAL] QR001 code/Sample.java:8
           AES-ECB is insecure today; replace with AES-256-GCM or ChaCha20-Poly1305
...
```

```console
$ qready scan . --format cbom --output cbom.json        # CycloneDX 1.6 inventory
$ qready scan . --format sarif --output qready.sarif    # for GitHub code scanning
$ qready explain "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
```

The exit code is 1 when a finding reaches the `fail_on` threshold (default `high`), so the scan can gate a merge.

## What it detects

Code, parsed with tree-sitter (not text search), with import aliases resolved:

| Language | Libraries covered |
|---|---|
| Python | `hashlib`, `hmac`, `cryptography`, PyCryptodome |
| Java | JCA: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`, `KEM`, `MessageDigest`, `Mac`, key specs |
| Go | `crypto/*` including `crypto/ecdh` and `crypto/mlkem` |
| C | OpenSSL 1.1 and 3.x, including `EVP_PKEY_Q_keygen` and ML-KEM by name |
| JavaScript | Node `crypto`, WebCrypto `subtle` |

Key sizes, curves and modes are read from the arguments when they are literals: `rsa.generate_private_key(key_size=1024)` is reported as RSA-1024 and rated critical, `AES.new(k, AES.MODE_ECB)` as AES-ECB. Calls marked `usedforsecurity=False` are downgraded rather than ignored.

Certificates and keys: X.509 in PEM and DER, public and private keys, OpenSSH keys, `authorized_keys` and `known_hosts`. Certificates are rated on both the key and the signature, and a certificate still valid after the assumed quantum date is raised to high. ML-DSA and ML-KEM keys are recognised as quantum-resistant, so the inventory also shows migration progress.

Private keys found in the tree are reported as exposed. The report stores the SHA-256 of the public key and nothing else.

## How risk is rated

| Status | Examples | Severity |
|---|---|---|
| broken today | MD5, SHA-1, DES, 3DES, RC4, ECB, RSA under 2048 | critical |
| Shor, key establishment | RSA encryption, ECDH, X25519, DH | high if shelf life + migration > years to a quantum computer, else medium |
| Shor, signatures | RSA, ECDSA, Ed25519 | high if migration is too slow or a certificate outlives the date, else medium |
| Grover | AES-128, unknown AES size | low |
| quantum-resistant | AES-256, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 | info |

The three numbers come from `qready.toml` and can differ per path:

```toml
[policy]
shelf_life_years = 10     # how long data must stay confidential
migration_years = 5       # how long your migration takes
crqc_years = 10           # your own assumption, not a prediction made by this tool
fail_on = "high"

[[policy.override]]
paths = ["services/payments/**"]
shelf_life_years = 25
```

Category reference: [docs/rules.md](docs/rules.md).

## Install

```console
$ git clone https://github.com/DaniaCiampalini/qready && cd qready
$ uv sync --extra dev
$ uv run qready scan path/to/repo
```

## Extending it

Detection rules are TOML, validated on load. A team can cover an internal wrapper without touching the code:

```toml
[[rule]]
id = "py-internal-sign"
language = "python"
callees = ["corp.crypto.legacy_*"]
algorithm = "RSA"
key_size_arg = { keywords = ["bits"] }
```

```console
$ qready scan . --rules our-rules.toml
```

## Quality and security of the tool itself

- 114 tests, 94% branch coverage, mypy strict, Ruff, Bandit.
- The CBOM is validated against the official CycloneDX 1.6 schema and the SARIF against the OASIS 2.1.0 schema in the test suite.
- Each language has fixtures with exact expected findings, line by line.
- The scanner never follows symlinks, reopens files with `O_NOFOLLOW`, caps file size, file count and finding count, walks syntax trees iteratively, parses PEM in linear time (a review found and fixed a regex that a 5 MB file could stall for two minutes) and isolates a crash in one file from the rest of the scan. See the [threat model](docs/threat-model.md).
- Dependencies are locked with hashes and audited; every GitHub Action is pinned by commit; CodeQL and OpenSSF Scorecard run on the repository; the tool scans its own code in CI.
- On the 5,438 files of its own installed dependencies it finishes in about 12 seconds with no parser errors.

Design decisions are recorded in [`docs/adr`](docs/adr), the full design in [`docs/design.md`](docs/design.md).

## Roadmap

| | Milestone |
|---|---|
| ✅ M0 | repository, CI, audits |
| ✅ M1 | catalogue, risk model, certificate and key scanner, CycloneDX CBOM |
| ✅ M2 | tree-sitter scanner for Python, Java, Go, C, JavaScript; SARIF |
| M3 | container image scanner (OCI layers, safe extraction), GitHub Action with baseline, local dashboard with migration trends |
| M4 | network probes: TLS ClientHello offering X25519MLKEM768, SSH KEXINIT |
| M5 | REST API for organisation-wide inventories |

## Limitations

Static detection only sees what rules describe. Algorithm names built at runtime, wrappers without a rule and key sizes set far from the algorithm name are missed or reported without a size. A clean report means no rule matched. The Mosca parameters are assumptions you choose; change them and severities change.

## License

Apache 2.0.
