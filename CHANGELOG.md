# Changelog

All notable changes are listed here. Versions follow semantic versioning.

## 0.6.0 (2027-01-02)

### Added
- Migration deadlines: every finding that a published transition plan dates gets a `deadline` with the migrate-by date, whether it has passed, the stage and the source. Profiles `nist` (NIST's crypto transition timelines of 30 December 2026, which supersede SP 800-131A and IR 8547: curves under 384 bits by 2027-12-31, RSA, larger curves and finite-field DH by 2032-12-31, DSA now), `nist-ir8547` (the superseded October 2026 dates: disallowed after 2035), `cnsa2` (NSA CNSA 2.0 with FAQ v2.1: 2031, or 2033 for HTTPS endpoints, and dates for what falls short of its parameters, such as ML-KEM-768, ML-DSA-65, SLH-DSA, AES-128 and SHA-256), `eu` and `eu-high-risk` (NIS Cooperation Group roadmap, June 2025: 2035, or 2030 for high-risk use cases) and `none`. Set with `policy.deadlines` or `--deadlines` on `scan`, `probe` and `report`; shown in the text report, JSON, SARIF, CBOM properties, the dashboard and the migration plan, which recomputes them with its own profile and adds a table of items per date (ADR-0011).
- STARTTLS probes: `smtp://`, `imap://`, `pop3://`, `ldap://` and `postgres://` run the protocol's plaintext step before each hello, and `smtps://`, `imaps://`, `pop3s://` and `ldaps://` are implicit TLS on their default ports. Any server that sends data after its go-ahead and before the client hello is refused (buffer stuffing, CVE-2021-23222 for PostgreSQL). LDAP replies with four-octet BER lengths, as Active Directory sends them, are read.
- SSH host key sizes: when a server offers an RSA or DSA host key and an ECDH key exchange, the probe runs the exchange up to `SSH_MSG_KEX_ECDH_REPLY` and rates the host key with its real size and OpenSSH fingerprint; an RSA host key below 2048 bits is now QR001. When the size cannot be read, the finding says why. The connection closes before `NEWKEYS` (ADR-0012).
- Broken algorithms and private keys in the tree are due now under every profile. `qready report` reads the profile from `-c qready.toml` as well as `--deadlines`.
- Certificate signatures with DSA and SHA-384 or SHA-512, and RSA or ECDSA with SHA-3, are now rated; `cryptography` has no name for their OIDs, so they used to be skipped. RSASSA-PSS signatures now carry their hash, and PSS parameters that leave the hash out are read as SHA-1, as RFC 4055 defines, so such certificates are QR001.
- Python 3.14 in the CI test matrix and in the package classifiers.

- An independent review before release found that the first draft used the IR 8547 dates, which NIST had superseded three days earlier, and several smaller issues (private keys dated like migrations, STARTTLS endpoints filed as web servers under `cnsa2`, hashes missing from `cnsa2`, Active Directory lengths, SHA-1 PSS, stuffing after SMTP, IMAP and LDAP replies); all were fixed with tests.

### Changed
- The dashboard scan page has a migrate-by column.
- Rating a DSA certificate no longer prints a `CryptographyDeprecationWarning`.

## 0.5.0 (2027-01-02)

### Added
- Configuration scanner: TLS settings in nginx, Apache httpd, HAProxy and `openssl.cnf`, and SSH algorithms in `sshd_config` and `ssh_config`. It reports legacy protocols, missing TLS 1.3, key exchange groups without a hybrid post-quantum group, weak and RSA key transport cipher suites, deprecated SSH methods, weak SSH ciphers and MACs, and settings left to library defaults. Cipher strings are expanded with the running OpenSSL.
- Kubernetes scanner: certificates and keys in the base64 `data` of `Secret` manifests (also inside `kind: List`) are decoded and rated.
- `--only config`, `--only k8s` and `--only keystore`.
- Keystore scanner: certificates in JKS and JCEKS stores are read without the store password and their private key entries are reported; PKCS#12 files, including the JDK's extensionless `cacerts`, are read when they have no password, with their private keys reported as unencrypted, and reported as not read otherwise.
- `qready report`: a migration plan in Markdown or HTML from JSON reports or from a store, with fix-now items, key exchange before signatures, replacements counted, certificates expiring within a year, and new and fixed findings since the previous scan.
- `--name` on `scan` and `probe` sets the target name, so several repositories and servers can share one store.
- The dashboard shows an inventory of all targets in the store and draws the trend per target.
- An independent review of the keystore scanner, the plan and the inventory led to these fixes, each with a test: PKCS#12 files with a huge iteration count are refused before the key derivation runs (they held a scan for minutes), one odd self-issued certificate no longer drops every finding of its file or endpoint, JCEKS entries after a secret key are counted instead of lost silently, private keys in keystores are reported, non-PKCS#12 files with keystore extensions are skipped, control characters in aliases are replaced, a CA repeated in several chains is reported once, naive timestamps in reports no longer stop `qready report`, expired certificates are marked, and an unwritable `-o` path is a usage error.
- The configuration and Kubernetes scanners went through an independent review before release; its findings (missed `http`-level settings in the Debian layout, false SSLv3 reports from a lone `MaxProtocol`, cipher exclusions read out of order, anonymous and NULL suites behind keywords, unstable ids for name-based virtual hosts, line-wrapped base64 in secrets, OpenSSH's first-value rule) were fixed with tests.

### Changed
- The signature of a self-signed certificate is no longer rated: trust anchors and pinned certificates are rated by their key, so old roots signed with SHA-1 are not reported as broken.
- PyYAML is now a runtime dependency (safe loader only).
- Dependabot proposes only digest updates for the Python base image; moving to a new Python version follows the test matrix.

## 0.4.0 (2027-01-02)

### Added
- Releases: a `vX.Y.Z` tag builds the sdist and wheel once, publishes them to PyPI with trusted publishing and PEP 740 attestations, pushes `ghcr.io/daniaciampalini/qready` with a SLSA provenance attestation and creates the GitHub release with attested files (ADR-0010).
- Container image: installs the released wheel and hash-checked, locked dependencies, runs as uid 10001 and is built and smoke-tested in CI on every push.
- `tools/release.py` stops a release when the tag does not match the project version or the changelog has no entry for it, and marks PEP 440 pre-releases. The workflow also refuses tags on commits that are not on `main`, builds with a pinned uv and a hash-locked build backend, and pushes the image only after the PyPI upload.
- Each GitHub release carries `requirements.txt` with the locked, hashed runtime dependencies, for reproducible and offline installs.
- `docs/adopting.md`: installing, verifying releases, what runs where, data handling, CI permissions, offline installs and support policy.
- Supported versions and release scope in `SECURITY.md`; the release checklist in `CONTRIBUTING.md`.
- Dependabot keeps the pinned base image digest current.

### Changed
- PyPI metadata: classifiers, project links and absolute links in the README so it renders on PyPI.

## 0.3.0 (2027-01-01)

### Added
- `qready probe`: checks TLS and SSH servers named on the command line. For TLS it sends a ClientHello with a real X25519MLKEM768 key share (RFC 10024) and one with classical fallbacks, reads only the first server message and rates the chosen group, the TLS version and the certificate. For SSH it reads the identification line and `SSH_MSG_KEXINIT` and rates the key exchange and host key algorithms.
- Catalogue entries for SecP256r1MLKEM768, SecP384r1MLKEM1024 and sntrup761x25519; `qready explain` accepts OpenSSH names with `@openssh.com`.
- `endpoints` in the JSON report; the text summary counts probed endpoints.
- ADR-0009 on the probe design; user guide, design, threat model and categories updated.

### Security
- Fixes from the independent M4 review:
  - a TLS server that refused both hellos, and an SSH server with empty or unknown key exchange lists, produced no finding and exit code 0; a third hello in the style of TLS 1.2 clients now rates legacy servers (RSA key transport, DHE, TLS 1.0 and 1.1), anything still unrated is an error, empty SSH lists are refused and unknown ones give QR004;
  - the connect timeout applied to each resolved address; one deadline now covers at most four;
  - `rsa1024-sha1` (MUST NOT) and GSS-API SHA-1 methods (SHOULD NOT) are flagged;
  - the ServerHello is checked against the offered versions and suites and the session id, and cookie-only HelloRetryRequests are accepted;
  - each hello is tried on its own and any unexpected exception becomes an error for that endpoint.

### Changed
- A server that accepts X25519MLKEM768 but picks a classical group when it is offered first is rated by the policy instead of being capped at medium.
- Probe errors are printed in the text report.
- The certificate rating used by file scans is now a function shared with the TLS probe.
- The self-scan policy gives the TLS probe's throwaway keys a shelf life of 0 years.

## 0.2.0

### Added
- Container image scanning: OCI image layouts as a directory or uncompressed tar, every blob digest verified while read, layers read in memory, hostile members skipped, size and count limits.
- Baselines: `--baseline` marks new findings, gates only on them and sets SARIF `baselineState`.
- `--store` to keep scan history, and `qready dashboard`: a read-only local dashboard with migration trend, status breakdown and filterable findings.
- `--sarif-output` and `--json-output` to write extra reports in the same run.
- Composite GitHub Action (`action.yml`) that installs from the lock file and uploads SARIF, with an example workflow.
- CI: zizmor and actionlint on workflows and the action; tests that require SHA-pinned actions and forbid expressions in `run:` blocks.
- `.gitattributes` to keep LF line endings on every platform.
- Documentation: user guide, documentation index, ADR index, ADR-0007 (image scanning) and ADR-0008 (action).

### Changed
- Dependabot waits 7 days before proposing a new version.
- Workflow permissions narrowed and documented per job.
- zstd-compressed layers are opened with an explicit mode and need Python 3.14.

### Security
- PEM parsing is linear time; a crafted 5 MB file previously stalled the scanner for about two minutes.
- Fixes from the independent M3 review:
  - image indexes and manifests are visited once per digest, with caps on descriptors and manifests and a size check against each descriptor; a repeated descriptor previously multiplied the work;
  - any image layer that is not fully read and verified (digest mismatch, broken compression, missing blob, size cap) makes the run exit with code 2; broken streams are hashed to the end and reported as digest mismatches; `--allow-unscanned-layers` relaxes only the non-tampering cases;
  - the action sets `UV_NO_CONFIG=1` so a `uv.toml` in the scanned workspace cannot steer its install, uploads SARIF only when the scan wrote it and deletes any SARIF already in the workspace first.

### Fixed
- Dashboard filter form returned 422 when "any" was selected.
- Dashboard rejected `[::1]` as a host; the Host check is now done by an own middleware.
- `--store` no longer changes the permissions of an existing directory.
- Finding ids in images no longer depend on the layer digest, so baselines survive image rebuilds.
- Files from discarded layers no longer count toward totals; the findings cap applies while a layer is read.
- The dashboard cache is guarded by a lock and bounded.

## 0.1.0

### Added
- Algorithm catalogue with quantum status, NIST categories and use-dependent replacements.
- Mosca-based risk model with per-path overrides, configured in TOML.
- Certificate and key scanner: X.509 PEM and DER, public and private keys, OpenSSH keys, ML-DSA and ML-KEM keys.
- tree-sitter code scanner for Python, Java, Go, C and JavaScript with 64 built-in TOML rules and custom rules.
- CycloneDX 1.6 CBOM, SARIF 2.1.0, JSON and text output.
- CLI: `scan`, `explain`, `version`.
