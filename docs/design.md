# QuantumReady design

| | |
|---|---|
| Status | M0 to M4 and release 0.4 implemented; 0.5 proposed |
| Owner | Dania Ciampalini |
| Last update | 2027-01-02 |
| Version | 0.6.0 |

## 1. Intent

Organisations have to move their public key cryptography to post-quantum algorithms. The EU coordinated roadmap of June 2025 asks for a cryptographic inventory as the first step, and most teams cannot produce one: they do not know where RSA, ECDH or ECDSA sit in their code, their certificates and their container images.

QuantumReady (`qready`) builds that inventory from code, certificates, images and live TLS and SSH endpoints, records it as a CycloneDX 1.6 CBOM, rates every asset with Mosca's inequality and tells the team what to migrate first and to what. It runs as a CLI, as a GitHub Action on every pull request and as a local dashboard that shows progress over time.

## 2. Goals, non-goals, anti-goals

Goals:

1. Find cryptography in Python, Java, Go, C and JavaScript with a real parser, with file, line and column.
2. Read certificates, public and private keys and SSH keys without storing key material.
3. Scan container images layer by layer, verifying every digest.
4. Classify each asset (classically broken, Shor-vulnerable, Grover-weakened, quantum-resistant, unknown) with NIST security categories.
5. Rate urgency with configurable Mosca parameters, per path where needed.
6. Emit CycloneDX 1.6 and SARIF 2.1.0, both validated against the official schemas in the test suite.
7. Tell whether a TLS or SSH endpoint accepts a hybrid post-quantum key exchange, without completing a handshake.
8. Stay safe on hostile input: archives, symlinks, huge files, malformed certificates, crafted file names, malicious servers.

Non-goals:

- Proving that code has no weak cryptography; static rules miss names built at runtime.
- Data flow analysis; a key size set after `getInstance` is not linked to the algorithm.
- Changing code; the tool recommends, it does not rewrite.
- Network discovery: probes contact only endpoints named on the command line, never ranges or patterns.

Anti-goals, which count as failure even with green tests:

- a report that contains key material;
- a high severity without a reason a reviewer can check;
- executing, importing or evaluating scanned content;
- presenting default thresholds as facts about when quantum computers will arrive.

## 3. Constraints

- Free software only; file and image scans work offline, probes contact only the named endpoints.
- Python 3.12 or newer, typed with mypy strict.
- Rules are data, so teams can extend detection without changing code.
- Comments in code are short, lowercase and only where logic is not obvious; `ruff format` is not used because it rewrites them.

## 4. Architecture

```mermaid
flowchart LR
  CLI[cli.py] --> APP[app/scan.py]
  CLI --> PROBE[app/probe.py]
  PROBE --> NET[probes: targets, tls, ssh]
  PROBE --> CERTS
  NET --> CORE
  ACTION[action.yml] --> CLI
  DASH[dashboard/app.py] --> HIST[app/history.py]
  CLI --> HIST
  APP --> FS[core/fs.py]
  APP --> OCI[scanners/oci.py]
  APP --> CERTS[scanners/certs.py]
  APP --> CODE[scanners/code]
  CERTS --> CORE[core: catalog, risk, models, policy]
  CODE --> CORE
  CLI --> REP[reporters: cbom, sarif, text]
  REP --> CORE
  HIST --> REP
```

```
src/qready/
  core/        catalog, models, policy (TOML), risk (Mosca), fs (safe walk and read)
  scanners/    base protocol; certs; code/ (tree-sitter extraction, TOML rules, scanner); oci
  probes/      targets (explicit endpoints), net (bounded socket I/O), tls, ssh
  reporters/   cbom (CycloneDX 1.6), sarif (2.1.0), text and JSON
  app/         scan (directory and image use cases), probe (network use case), history (store, baseline)
  dashboard/   FastAPI app, server-side SVG charts, Jinja2 templates, CSS
  cli.py       Typer entry point
action.yml     composite GitHub Action
```

Dependency rule: `core` imports nothing from the other packages. Scanners and reporters depend on `core`; `app` depends on scanners and reporters; the CLI and the dashboard depend on `app`. Decision: [ADR-0001](adr/0001-architecture.md).

## 5. Data model

A `Finding` has:

| Field | Content |
|---|---|
| `id` | SHA-256 prefix of rule, path, algorithm and normalised snippet, without line number; identical snippets in one file get `-2`, `-3` |
| `category` | `QR001` to `QR006` or `QR100` ([rules.md](rules.md)) |
| `severity`, `reason` | from the risk model, the reason names the parameters used |
| `algorithm` | name, family, primitive, status, key size, curve, mode, padding, hash, classical and NIST quantum levels, replacement |
| `location` | POSIX path relative to the scan root (layer prefixed for images, `tls://host:port` or `ssh://host:port` for probes), line, column |
| `evidence` | the matched call or a generated description, at most 200 characters |
| `certificate`, `key` | subject, issuer, validity, algorithms, fingerprints; never key material |

## 6. Components

### 6.1 Catalogue (`core/catalog.py`)

Maps a name as written (`"SHA256withRSA"`, `"aes-128-cbc"`, `NID_X9_62_prime256v1`, `"ML-KEM-768"`) to an `Algorithm` value and derives:

- status: classically broken for MD5, SHA-1, DES, 3DES, RC4, RC2, Blowfish, ECB mode, SHA-1 or MD5 signatures and RSA, DH or DSA below 2048 bits; Shor-vulnerable for RSA, DH, DSA and elliptic curves; Grover-weakened for symmetric keys below 192 bits; resistant otherwise;
- classical strength from NIST SP 800-57 Part 1;
- NIST quantum category (0 for anything Shor breaks; 1, 3, 5 for AES-128, 192, 256; 2 and 4 for SHA-256 and SHA-384 collisions; the FIPS 203, 204 and 205 levels for ML-KEM, ML-DSA and SLH-DSA);
- a replacement that depends on use: ML-KEM-768 for key establishment, ML-DSA-65 or SLH-DSA for signatures, AES-256-GCM for weak ciphers, SHA-256 or SHA3-256 for weak hashes. An RSA cipher transformation (`RSA/ECB/OAEP...`) counts as encryption.

### 6.2 Code scanner (`scanners/code`)

tree-sitter grammars from PyPI parse each file. The extractor walks the tree iteratively with a depth cap and emits calls with literal arguments; JavaScript object literals become keyword arguments. Python and JavaScript import aliases are expanded before matching ([ADR-0002](adr/0002-tree-sitter-detection.md)).

Rules (`rules.toml`, 64 built in) are validated by Pydantic at load time: every fixed algorithm must exist in the catalogue, each rule has exactly one algorithm source and ids are unique. Calls marked `usedforsecurity=False` are downgraded to low with a note instead of being dropped.

### 6.3 Certificate and key scanner (`scanners/certs.py`)

PEM markers are found in one pass and paired by binary search, which keeps hostile input linear (a backtracking regex took 123 s on a crafted 5 MB file). DER is tried for `.der`, `.cer` and `.crt`. SSH public keys are read with option prefixes. A certificate is rated on the worse of its key and signature and raised to high when it stays valid beyond the assumed CRQC date. Private keys are reported as exposed with the SHA-256 of their public part only. ML-DSA and ML-KEM key classes are detected when the installed `cryptography` has them.

### 6.4 Risk model (`core/risk.py`)

For a Shor-vulnerable asset with shelf life x, migration time y and time to a CRQC z:

| Use | High when | Otherwise |
|---|---|---|
| key establishment, encryption | x + y > z (recorded traffic can be decrypted later) | medium |
| signatures | y ≥ z, or a certificate is valid beyond now + z | medium |
| unknown use | treated as key establishment | medium |

Classically broken assets are always critical, Grover-weakened ones low and resistant ones info. Defaults x = 10, y = 5, z = 10 are pessimistic; per-path overrides use shell globs ([ADR-0005](adr/0005-risk-model.md)).

### 6.5 Image scanner (`scanners/oci.py`, `app/scan.py`)

Follows the [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md): `oci-layout`, `index.json`, blobs at `blobs/<alg>/<encoded>` whose content must match the digest ([ADR-0007](adr/0007-oci-image-scanning.md)).

1. The store is a directory (opened with `O_NOFOLLOW`, no symlinks on the path) or an uncompressed tar whose regular members are indexed once; duplicate member names abort the scan because a second copy could shadow the verified one.
2. Index and manifest blobs are read up to 4 MB, checked against the size in their descriptor, hashed and parsed. Each digest is visited once, so a descriptor repeated thousands of times costs one read; at most 4096 descriptors per index or manifest, 1024 indexes and manifests per image and an index depth of 3 are accepted. Unknown media types are skipped as the spec requires.
3. Each distinct layer is streamed through a hashing reader into `tarfile` stream mode and decompressed in memory. Members are kept only if they are regular files with a safe relative path; whiteouts are skipped; unpacked size and file size are capped.
4. Findings from a layer are buffered (up to the remaining `max_findings`) and kept only if the layer digest matches after the whole blob is read. Files of a discarded layer do not count toward the totals.
5. A layer that is not fully read and verified makes the CLI exit with code 2 after the reports are written. When decompression fails, the rest of the blob is still hashed, so tampering is reported as a digest mismatch. Missing blobs, zstd layers on older Python and layers over a size cap are accepted only with `--allow-unscanned-layers`; a digest mismatch always fails.

Finding ids are computed from the path inside the layer, not from the layer digest, so baselines keep working when an image is rebuilt. The displayed location keeps the digest prefix.

Python's documentation notes that extraction filters do not prevent denial of service, so these limits are explicit, and nothing is ever extracted to disk.

### 6.6 Baselines and history (`app/history.py`)

A baseline is an earlier JSON report. Findings whose id is not in it are new; only new findings count toward `--fail-on`, SARIF results get `baselineState` and the JSON report lists `new_findings`. `--store DIR` writes the JSON report atomically to `DIR/<UTC timestamp>-<random>.json`. A store directory created by `qready` is owner-only (mode 0700); an existing directory keeps its permissions. Reading back validates the file name against a strict pattern, refuses symlinks, caps the size and validates the content with the same Pydantic models.

### 6.7 Dashboard (`dashboard/`)

FastAPI with server-rendered Jinja2 templates and SVG charts computed on the server ([ADR-0004](adr/0004-dashboard.md)):

- `serve` refuses any host other than `127.0.0.1`, `::1` and `localhost`; Uvicorn runs without proxy headers, server header or access log and with a concurrency limit;
- a middleware rejects every request whose `Host` header is not `127.0.0.1`, `localhost` or `[::1]` (with an optional port), which defeats DNS rebinding. Starlette's `TrustedHostMiddleware` is not used because it splits the header on the first colon and rejects `[::1]:8765`;
- stored reports are cached by modification time and size, so a page load does not re-parse unchanged files;
- empty filter values from the form mean "any"; unknown values get a 400 page;
- only `GET` routes exist; OpenAPI and docs endpoints are disabled;
- every response carries `Content-Security-Policy: default-src 'none'; style-src 'self'; ...`, `nosniff`, `no-referrer`, `no-store` and same-origin policies;
- templates end in `.html`, so Starlette's `select_autoescape()` escapes every value; a test injects `<script>` through scanned code and checks it is escaped.

### 6.8 GitHub Action (`action.yml`)

A composite action ([ADR-0008](adr/0008-github-action.md)): `astral-sh/setup-uv` pinned by SHA, `uv sync --locked --project "$GITHUB_ACTION_PATH"` to install exactly the locked dependencies, one scan that writes SARIF and JSON, `upload-sarif` pinned by SHA, and a final step that fails the job when the scan reported findings at or above the threshold. Inputs reach shell scripts only as environment variables, following GitHub's guidance on script injection; a test enforces that no `${{ }}` expression appears inside any `run:` block.

### 6.9 Outputs (`reporters/`)

CycloneDX components per distinct algorithm, certificate and key, with `evidence.occurrences` and cross references; SARIF with one rule per category, fingerprints and `security-severity`; JSON and text ([ADR-0003](adr/0003-cbom-and-sarif.md)).

### 6.10 Network probes (`probes/`, `app/probe.py`)

`qready probe` takes endpoints written as `tls://host[:port]`, `ssh://host[:port]`, one of the STARTTLS or implicit TLS schemes below, or a bare host (TLS on 443). Host names must be plain ASCII labels or IP addresses; ranges, CIDR blocks, wildcards, paths and user names are refused, duplicates are merged and at most 64 endpoints are accepted. Up to four endpoints are probed at once. Each connection has one deadline (5 s by default, 1 to 30 s) that covers connecting to at most four of the addresses the name resolves to and every read; name resolution itself uses the system resolver's timeout. Decision and sources: [ADR-0009](adr/0009-network-probes.md).

TLS, per endpoint:

1. A ClientHello offering only X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 and only TLS 1.3, with one X25519MLKEM768 key share built from a fresh ML-KEM-768 encapsulation key and X25519 key (RFC 10024). A ServerHello or HelloRetryRequest that selects a hybrid group means post-quantum support; an alert means none.
2. A ClientHello offering X25519MLKEM768 first, then X25519, the NIST curves, X448 and FFDHE groups, with TLS 1.3 and TLS 1.2 ECDHE suites. The selected group, or the TLS version when it is 1.2 or older, is what an ordinary client gets.
3. Only when neither hello got a usable answer: a hello without `supported_versions` or `key_share`, offering TLS 1.0 to 1.2 with RSA key transport, DHE and ECDHE suites, so servers that the first two cannot reach are still rated from the suite they pick.
4. An ordinary handshake through Python's `ssl`, certificate checks off and every protocol version and cipher allowed, to read the leaf certificate, which is rated by the same code as certificate files.

Only the first server message is read: records are capped at 2^14 + 256 bytes and the ServerHello at 8 KB, extensions may not repeat, the version, cipher suite and group must be among those offered, a TLS 1.3 reply must echo the session id and use a TLS 1.3 suite, the key share must have the length RFC 10024 or RFC 8446 gives for its group, and a HelloRetryRequest must ask for a group that had no share or carry a cookie. No session keys are ever derived.

| Outcome | Category and severity |
|---|---|
| hybrid group selected in the second hello | QR100, info |
| X25519MLKEM768 accepted in the first hello, classical chosen in the second although X25519MLKEM768 came first with a share | QR002, rated by the policy: clients that prefer the hybrid still do not get it |
| only SecP256r1MLKEM768 or SecP384r1MLKEM1024 accepted, classical chosen in the second hello (where `qready` lists them after the classical groups) | QR002, at most medium: clients that list that group first get the hybrid |
| no hybrid group accepted | QR002, rated by the Mosca policy like any key establishment |
| TLS 1.2 only | QR002, rated on the suite's key exchange (ECDHE, DHE or RSA key transport): hybrid key exchange needs TLS 1.3 |
| TLS 1.0 or 1.1 | QR001, critical (RFC 8996) |

SSH, per endpoint: send an identification line, skip up to 32 preamble lines of at most 255 bytes, parse the server identification (RFC 4253 §4.2), read one binary packet of at most 35000 bytes and parse `SSH_MSG_KEXINIT` (§7.1), whose names must be printable ASCII of at most 64 characters. `mlkem768x25519-sha256` and `sntrup761x25519-sha512` (with or without `@openssh.com`) count as post-quantum. An empty key exchange or host key list is refused (RFC 4253 §7.1 requires at least one). If no post-quantum method is offered, the first classical method the server lists that RFC 9142 does not deprecate is rated as QR002; if none is recognised, a QR004 finding asks for manual review. `rsa1024-sha1` (MUST NOT), `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1` and the GSS-API SHA-1 methods (SHOULD NOT) add a QR001 finding each. Each host key algorithm is rated as a signature; `ssh-rsa` and `ssh-dss` are SHA-1 based and therefore QR001.

Each hello is tried on its own, so a middlebox that drops one still leaves the others. Any endpoint that cannot be reached, times out, answers with something the parser refuses or accepts none of the three hellos is listed under `errors` (and printed in the text report) and makes the CLI exit with code 2 unless `--allow-errors` is given, so an unreadable endpoint never counts as a pass. An unexpected exception while rating one endpoint becomes an error for that endpoint.

STARTTLS schemes (`smtp`, `imap`, `pop3`, `ldap`, `postgres`) run the protocol's plaintext step in `probes/starttls.py` on every TLS connection before the hello: SMTP greeting, `EHLO` and `STARTTLS` (RFC 3207), IMAP `STARTTLS` and POP3 `STLS` (RFC 2595), the LDAP StartTLS extended operation with BER read in definite form only (RFC 4511), and the PostgreSQL `SSLRequest`. Lines are read byte by byte, at most 1024 bytes and 64 lines per reply; LDAP lengths may use up to four octets, as Active Directory sends them, and every element must fit inside its parent. After each protocol's go-ahead the socket is peeked for 0.1 s, and a server with data pending before the client hello is refused (buffer stuffing, CVE-2021-23222). `smtps`, `imaps`, `pop3s` and `ldaps` are implicit TLS on 465, 993, 995 and 636. Decision: [ADR-0012](adr/0012-starttls-and-ssh-host-keys.md).

When an SSH server offers an RSA or DSA host key type and one of `curve25519-sha256`, `curve25519-sha256@libssh.org` or `ecdh-sha2-nistp256/384/521`, the probe sends a `KEXINIT` naming exactly that method and host key type, with the server's own cipher, MAC and compression lists, then `SSH_MSG_KEX_ECDH_INIT` with a fresh ephemeral key (32 bytes for Curve25519, an uncompressed SEC1 point otherwise), skips up to three `IGNORE` or `DEBUG` packets and parses `SSH_MSG_KEX_ECDH_REPLY`. The host key blob (at most 16 KB, integers at most 16384 bits, no trailing bytes) gives the type, the size and the OpenSSH `SHA256:` fingerprint, and the host key finding is rated with that size. `NEWKEYS` is never sent and the signature is not checked. A server that offers an RSA or DSA host key but no ECDH method, a reply with a key of another type than the one agreed, and any other failure leave the size unknown, with the reason written into the evidence. An ECDSA blob whose curve name differs from its type is refused.

SARIF results for probes carry the endpoint URL as `artifactLocation.uri`. That is valid SARIF, but GitHub code scanning expects repository paths, so probe results are meant for the CBOM, the JSON report and the dashboard rather than for code scanning.

### 6.11 Configuration scanners (`scanners/config/`, `scanners/k8s.py`)

Small readers for nginx, Apache httpd, HAProxy, OpenSSL and OpenSSH configuration extract only the settings that decide protocol versions, cipher suites, key exchange groups and SSH algorithms, into one `TlsSettings` record per server block, virtual host, bind line or section (inherited values included). The rating in `config/tls.py` is shared by all TLS servers. Cipher strings are read token by token with OpenSSL's `!` and `-` semantics to find weak suites named explicitly, and go through `ssl.SSLContext.set_ciphers` and `get_ciphers` of the running OpenSSL (strings over 4 KB are not expanded) to find anonymous, NULL and RSA key transport suites behind keywords; suites that this OpenSSL no longer ships are covered by the name check and by a note on `ALL` and `MEDIUM`. Readers cap statements at 20000 and nesting at 32, decode UTF-8 with a BOM, count lines on newlines only and label blocks by server name or certificate so finding ids survive reordering. A setting inherited by several blocks is reported once, at its own line; an `http` block without a server in the same file is reported as `http`. OpenSSH keeps the first value of each keyword per `Host` or `Match` block. `include` is not followed.

Kubernetes `Secret` manifests are parsed with PyYAML's safe loader (at most 1000 documents); `data` values under certificate or key names, or that decode to PEM or an OpenSSH key, are base64-decoded (whitespace removed, then strict, 1 MB cap) and passed to the certificate scanner under the path `file.yaml#namespace/name/key`. Files with `{{` are skipped as unrendered templates.

### 6.12 Keystores, migration plan and inventory

`scanners/keystore.py` reads JKS and JCEKS in the layout of `sun.security.provider.JavaKeyStore` (magic, version 1 or 2, entries with alias, date, protected key and chain, or trusted certificate), with at most 10000 entries and 64 certificates per chain; every read is bounds-checked. Private key entries become encrypted-key findings, and a JCEKS secret key entry ends the reading with a finding that counts what was left. PKCS#12 goes through `cryptography`'s `load_pkcs12`, tried with no password and an empty one, but only for files that start like a PFX and whose iteration counts, read first with a small bounded DER walk, stay under 1,000,000. Certificates from both are rated by `certificate_finding`, which no longer counts the signature of a self-signed certificate: its hash protects nothing, because a trust anchor is trusted as it is.

`app/plan.py` builds a `Plan` from stored reports: findings go into four sections by category (fix now, key exchange, signatures, review), replacements are counted, certificates expiring within a year are listed, and a previous report of the same target marks new and fixed findings. `reporters/plan.py` renders Markdown, with every table cell escaped, and a script-free HTML page with every value escaped. `--name` sets the target name used to match reports. The dashboard groups the last 60 stored scans by target, shows the newest of each in an inventory table and draws the trend per target, so scans of different repositories are no longer mixed in one line.

### 6.13 Migration deadlines (`core/deadlines.py`)

`deadline_for(finding, profile, today)` returns the migrate-by date, whether it has passed, the stage and the source, from the finding's category, algorithm, scanner, rule and location only. QR001 and QR006 are due on the scan date under every profile, and `none` gives no dates.

- `nist` (default) follows NIST's crypto transition timelines of 30 December 2026, which supersede SP 800-131A and IR 8547. Curves are told apart by classical strength: under 192 bits (curves under 384 bits, P-256, X25519, Ed25519) the date is 2027-12-31, and a curve that could not be determined gets that date too; RSA, P-384 and larger, X448, Ed448 and finite-field DH get 2032-12-31; DSA is due now.
- `nist-ir8547` keeps the October 2026 dates (disallowed after 2035) for plans agreed against them.
- `cnsa2` follows the CNSA 2.0 advisory and FAQ v2.1: 2033-01-01 for `tls://` endpoints and web server TLS configuration, 2031-12-31 for everything else, and the same 2031 date for what falls short of the CNSA 2.0 parameters (ML-KEM and ML-DSA below 1024 and 87, hybrids with ML-KEM-768, SLH-DSA, sntrup761, ChaCha20, SHA-3, BLAKE2, AES below 256 bits or of unknown size, SHA-2 and HMAC below SHA-384).
- `eu` gives 2035-12-31 and `eu-high-risk` 2030-12-31 (NIS Cooperation Group roadmap, June 2025).

`app/scan.py` applies the profile from `policy.deadlines` when a result is finished; `qready report` recomputes with its own profile and date. The plan adds a table of items per date, leaving out the due-now set. Decision: [ADR-0011](adr/0011-migration-deadlines.md).

## 7. Quality gates

| Gate | Tool |
|---|---|
| tests on Linux, Windows, macOS, Python 3.12 and 3.13 | pytest, Hypothesis |
| coverage at least 90% | pytest-cov |
| types | mypy strict |
| lint | Ruff (pycodestyle, pyflakes, bugbear, bandit rules, pathlib, pytest style) |
| schemas | CycloneDX 1.6 via `cyclonedx-python-lib`, SARIF 2.1.0 via the OASIS schema pinned by SHA-256 |
| security | Bandit, CodeQL, `pip-audit` on the lock file, zizmor and actionlint on workflows and the action, OpenSSF Scorecard |
| dogfooding | `qready` scans its own repository and uploads SARIF |

## 8. Milestones

| Milestone | Content | Status |
|---|---|---|
| M0 | repository, CI, lint, types, audits | done |
| M1 | catalogue, risk model, certificate and key scanner, CBOM | done |
| M2 | tree-sitter scanner, TOML rules, SARIF | done |
| M3 | OCI image scanner, baselines, store, GitHub Action, dashboard | done |
| M4 | TLS probe (ClientHello offering X25519MLKEM768), SSH KEXINIT probe | done |
| 0.4 | releases on PyPI and GHCR from one build, trusted publishing, provenance attestations, container image, adoption guide ([ADR-0010](adr/0010-releases-and-distribution.md)) | done |
| 0.5 | configuration scanners (nginx, Apache, HAProxy, `openssl.cnf`, OpenSSH) and Kubernetes secrets | done |
| 0.5 | keystores, migration plan, multi-target inventory | done |
| 0.6 | migration deadlines from NIST's December 2026 timelines, IR 8547, CNSA 2.0 and the EU roadmap ([ADR-0011](adr/0011-migration-deadlines.md)), STARTTLS probes and SSH host key sizes ([ADR-0012](adr/0012-starttls-and-ssh-host-keys.md)), SHA-3 and DSA-SHA-2 signatures, Python 3.14 | done |

## 9. Open points

- C++ and TypeScript need their own grammars; `.cpp` and `.ts` files are skipped today.
- Language package archives inside images (wheels, jars) are not opened yet.
- The dashboard reads at most the 60 latest scans for the trend chart; long histories need aggregation.
- The action installs from its own lock file at the pinned commit; it does not yet verify a release attestation before running.
- Probes do not handle XMPP, FTP or MySQL STARTTLS, ALPN-specific endpoints or TLS client certificates; SSH host key sizes need a server that offers an ECDH method.
- Deadlines reflect the three documents as read on 2 January 2027 and must be updated when they change.
