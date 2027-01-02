# Threat model

| | |
|---|---|
| Scope | `qready` CLI, image scanner, network probes, dashboard and GitHub Action, version 0.6.0 |
| Method | assets, actors, trust boundaries, STRIDE per boundary |
| Last review | 2027-01-02 |

## Assets

- Secrets that may sit in scanned content: private keys and tokens. The scanner sees them and must not spread them.
- Integrity of the inventory. A missed or downgraded finding leaves vulnerable cryptography in place.
- The host: a developer laptop or a CI runner that holds repository tokens.
- The operator's standing: probing a system without permission can be unlawful, and probe traffic comes from the operator's address.

## Actors

- Author of a malicious repository, pull request or container image that a CI job scans automatically.
- Readers of published reports (SARIF in code scanning, CBOM and JSON artifacts).
- A web page open in the user's browser while the dashboard runs.
- A compromised dependency or GitHub Action.
- A malicious or broken TLS or SSH server that a probe connects to.

## Trust boundaries

| # | Boundary | Untrusted side |
|---|---|---|
| 1 | files under the scan root | names, links, sizes, content |
| 2 | image archives and layers | layout JSON, digests, tar members, compression |
| 3 | parsers in native code | tree-sitter (C), OpenSSL behind `cryptography`, zlib |
| 4 | configuration, rules, baselines, stored reports | every value |
| 5 | outputs leaving the machine | must not carry secrets |
| 6 | dashboard socket | any process or web page that can reach loopback |
| 7 | CI and registries | dependencies, actions, workflow inputs |
| 8 | sockets opened by `qready probe` | every byte the server sends, timing, DNS answers |

## STRIDE analysis

| Threat | Boundary | Mitigation | Status |
|---|---|---|---|
| Information disclosure: private key copied into a report | 5 | only the SHA-256 of the public key and a fixed description are stored; a test checks key bytes never appear in the serialised finding | done, tested |
| Information disclosure: secrets in evidence snippets | 5 | evidence is the matched call or a generated description, at most 200 characters | done; a hard-coded key literal in a call can still show partly |
| Tampering: symlink to files outside the root | 1 | walker never follows links; reader reopens with `O_NOFOLLOW` and rechecks with `fstat` | done, tested |
| Tampering: file swapped between walk and read | 1 | reader refuses anything that is no longer a regular file or exceeds the size limit | done, tested |
| Denial of service: huge or numerous files, endless findings | 1 | limits on file size, file count, findings; code scanner skips sources over 2 MB | done, tested |
| Denial of service: deeply nested code | 3 | iterative tree walk with a depth cap | done, tested |
| Denial of service: crafted PEM content | 3 | markers paired by binary search in linear time (a regex took 123 s on 5 MB before the fix); 64 KB and 1000 blocks per file | done, tested |
| Elevation of privilege: execution of scanned content | 1, 2 | nothing is imported, evaluated or executed | by design |
| Tampering: one malformed file hides the rest | 3 | exceptions caught per file and listed; SARIF marks the run as not fully successful | done, tested |
| Tampering: modified layer content | 2 | every blob hashed while read; a mismatching layer contributes no findings and is reported | done, tested |
| Tampering: path traversal, absolute paths, links and devices in layers | 2 | member names normalised, unsafe ones skipped, only regular files read, nothing written to disk | done, tested |
| Tampering: duplicate members shadowing verified blobs in an archive | 2 | duplicate names abort the scan | done, tested |
| Spoofing: invalid digests used to build blob paths | 2 | digests must match `sha256:` or `sha512:` hex patterns before any path is built | done, tested |
| Denial of service: decompression bombs, many layers, deep indexes | 2 | caps on compressed and unpacked layer size, layer count, JSON size and index depth | done, tested |
| Denial of service: index fan-out (one manifest referenced thousands of times, nested) | 2 | each index and manifest digest visited once; at most 4096 descriptors per index or manifest and 1024 manifests per image; blob size checked against the descriptor (found in the M3 review) | done, tested |
| Tampering: a modified, truncated or padded layer hides a finding and the gate still passes | 2 | any layer not fully read and verified exits with code 2 after writing reports; broken streams are hashed to the end and reported as digest mismatches; `--allow-unscanned-layers` relaxes only missing, unsupported or oversized layers, never a mismatch (found in the second M3 review round) | done, tested |
| Tampering: a SARIF file committed in a pull request is uploaded as if it were the scan result | 7 | the action deletes the SARIF path before scanning and uploads only what the scan wrote | done |
| Tampering: malicious configuration, rules or baseline | 4 | size caps, strict schemas with unknown keys rejected, algorithm names checked, finding ids checked against a pattern | done, tested |
| Tampering: path traversal through dashboard scan ids | 4, 6 | ids must match a fixed timestamp pattern; symlinked report files refused | done, tested |
| Spoofing: DNS rebinding against the dashboard | 6 | own Host check allows only loopback names, IPv6 in brackets included | done, tested |
| Tampering: cross-site request forgery | 6 | no state-changing routes; only `GET` | done, tested |
| Elevation of privilege: XSS through scanned paths or code | 6 | autoescaped templates, CSP `default-src 'none'`, no scripts served | done, tested |
| Information disclosure: dashboard reachable from the network | 6 | `serve` refuses non-loopback addresses | done, tested |
| Elevation of privilege: script injection through action inputs | 7 | inputs passed only as environment variables; a test forbids expressions inside `run:` blocks; zizmor in CI | done, tested |
| Tampering: a `uv.toml` in the scanned workspace redirects the action's install | 7 | the action sets `UV_NO_CONFIG=1`, so uv ignores configuration files and installs from the action's own lock file | done |
| Tampering: compromised dependency or action | 7 | `uv.lock` with hashes installed with `--locked`, `pip-audit`, actions pinned by SHA, Dependabot with a 7-day cooldown, Scorecard | done |
| Spoofing: fake release of the action | 7 | pin the action by commit SHA; the action installs from the lock file at that commit (the action itself carries no attestation) | done |
| Tampering: a wheel or image that does not come from the tagged source | 7 | one build per tag in GitHub Actions, only for commits on `main`, with the build backend and uv pinned, the same files uploaded everywhere, PyPI trusted publishing with PEP 740 attestations, SLSA provenance for the wheel, sdist and image, verification steps in `docs/adopting.md` | done (0.4) |
| Spoofing: a stolen PyPI token used to upload a release | 7 | no token exists: trusted publishing through OIDC from the `pypi` environment, which can require a manual approval | done (0.4) |
| Elevation of privilege: a compromised dependency in the image | 7 | dependencies installed from the lock file with `--require-hashes` and binary wheels only, base image pinned by digest, process runs as uid 10001 | done (0.4) |
| Denial of service: a server that drips bytes, never answers or claims huge lengths, or a name with many addresses | 8 | one deadline per connection covers connecting to at most four addresses and every read; records capped at 2^14 + 256 bytes, ServerHello at 8 KB, SSH lines at 255 bytes and 32 lines, SSH packets at 35000 bytes | done, tested |
| Tampering: a malformed reply crashes the run or is read as post-quantum support | 8 | every read goes through a bounds-checked reader; duplicate extensions, unknown versions, groups that were not offered and key shares of the wrong length are refused; anything refused is reported as an error, never as a finding | done, tested |
| Tampering: an endpoint that cannot be checked is counted as a pass | 8 | errors make the CLI exit with code 2 unless `--allow-errors` is given; a server that accepts no hello, an SSH list that is empty or unrecognised, and an unexpected exception all end as errors or findings, never as silence (two such gaps were found in the M4 review) | done, tested |
| Information disclosure: private keys or session secrets from probing | 8 | the hybrid and X25519 keys are generated per hello and discarded; no handshake is completed, so no session key exists | by design |
| Elevation of privilege: server text injected into reports | 5, 8 | SSH names must be printable ASCII of at most 64 characters; evidence is clipped; text, SARIF and CBOM are serialised, and the dashboard escapes every value | done, tested |
| Denial of service: a configuration file with deep nesting or millions of statements | 1 | readers cap statements at 20000 and nesting at 32, and raise an error that is reported for that file only | done, tested |
| Denial of service or code execution through YAML | 1 | PyYAML safe loader only (no object construction); aliases are not expanded by the scanner, which reads only `kind`, `metadata`, `data` and `stringData`; base64 values are decoded strictly and capped at 1 MB | done, tested |
| Denial of service: a crafted keystore with huge counts or lengths | 1 | at most 10000 entries and 64 certificates per chain, every length checked against the remaining bytes; a malformed store is an error for that file | done, tested |
| Denial of service: a PKCS#12 file that declares a huge key derivation iteration count | 1 | the iteration counts are read from the DER before `load_pkcs12` runs, and a file above 1,000,000 is reported as not read | done, tested |
| Terminal or report injection through keystore aliases and PKCS#12 friendly names | 2 | non-printable characters are replaced and names are cut at 200 characters before they reach any report | done, tested |
| Elevation of privilege: scanned text injected into the migration plan | 1, 5 | Markdown cells escape pipes, brackets, backticks, `<`, `>`, `#` and newlines; the HTML plan escapes every value and contains no scripts | done, tested |
| Denial of service: a STARTTLS server that sends endless or huge reply lines | 8 | replies read one byte at a time under the connection deadline, at most 1024 bytes a line and 64 lines; LDAP replies capped at 4 KB with lengths of at most four octets, every element inside its parent | done, tested |
| Tampering: bytes injected before the TLS handshake (buffer stuffing) | 8 | the plaintext step reads exactly to the end of each reply; after the go-ahead the socket is peeked for 0.1 s and a server with data pending is refused (CVE-2021-23222); bytes that arrive later go to the TLS parser, which refuses anything that is not a ServerHello; a reply that does not say yes is an error, never a downgrade to plaintext | done, tested |
| Tampering: a hostile SSH host key blob or key exchange reply | 8 | the blob is capped at 16 KB, integers at 16384 bits and must be positive, trailing bytes are refused, at most three `IGNORE` or `DEBUG` packets are skipped; the ephemeral key is discarded and `NEWKEYS` is never sent, so no session exists | done, tested |
| Misuse: the tool used to sweep networks | 8 | only named endpoints, no ranges, CIDR blocks or patterns, at most 64 per run and 4 in parallel; the command help says to probe only authorised systems | by design |

## Residual risks

- tree-sitter grammars, OpenSSL and zlib are native code. A crafted file could trigger a bug there. Scan untrusted input in a container without network; GitHub-hosted runners start each job in a fresh VM, which limits but does not remove the impact.
- Static analysis has false negatives. A clean report means no rule matched.
- Mosca parameters are assumptions. Severities change when they change, and every reason prints them.
- The dashboard trusts the local user. Anyone with access to the machine can read the stored reports. A store directory created by `qready` is owner-only on POSIX; an existing directory keeps the permissions its owner chose, so pointing `--store` at a shared folder shares the reports.
- Probes trust DNS. A name that resolves to an unexpected address is probed at that address; give an IP address when that matters. The certificate is read without validation because the goal is an inventory, not a trust decision.
