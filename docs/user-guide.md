# User guide

This guide covers everything needed to run QuantumReady (`qready`): installation, commands, configuration, image scanning, probing servers, baselines, the GitHub Action and the dashboard.

- [Installation](#installation)
- [Commands](#commands)
- [Configuration](#configuration)
- [Scanning container images](#scanning-container-images)
- [Scanning server configuration](#scanning-server-configuration)
- [Scanning keystores](#scanning-keystores)
- [Probing TLS and SSH servers](#probing-tls-ssh-mail-directory-and-database-servers)
- [Migration plan](#migration-plan)
- [Migration deadlines](#migration-deadlines)
- [Baselines](#baselines)
- [GitHub Action](#github-action)
- [Dashboard](#dashboard)
- [Output formats](#output-formats)
- [Exit codes](#exit-codes)
- [Troubleshooting](#troubleshooting)

## Installation

Requirements: Python 3.12 or newer on Linux, macOS or Windows, or a container runtime.

```console
$ pipx install qready                  # or: uv tool install qready
$ pipx install "qready[dashboard]"     # with the dashboard
$ qready version
```

With a container, mount the directory to scan read-only at `/src`:

```console
$ docker run --rm -v "$PWD:/src:ro" ghcr.io/daniaciampalini/qready:0.4.0 scan /src
$ docker run --rm ghcr.io/daniaciampalini/qready:0.4.0 probe example.com
```

To verify a release before installing it, to install offline or to review what `qready` reads, writes and sends, see [Adopting qready](adopting.md).

From source, with [uv](https://docs.astral.sh/uv/):

```console
$ git clone https://github.com/DaniaCiampalini/QReady && cd QReady
$ uv sync                     # scanner only
$ uv sync --extra dashboard   # scanner and dashboard
$ uv run qready version
```

`uv sync` installs exactly the versions in `uv.lock`, with hashes. Development tools are in the `dev` extra (`uv sync --extra dev`).

## Commands

### `qready scan TARGET`

Scans a directory, a single file or an OCI image layout (see [images](#scanning-container-images)).

| Option | Default | Meaning |
|---|---|---|
| `-f, --format` | `text` | `text`, `json`, `cbom` (CycloneDX 1.6) or `sarif` (2.1.0) |
| `-o, --output FILE` | stdout | where to write the main report |
| `-c, --config FILE` | built-in policy | `qready.toml` with policy and scan limits |
| `--rules FILE` | none | extra detection rules in TOML, added to the built-in ones |
| `--fail-on LEVEL` | `fail_on` in config, else `high` | `critical`, `high`, `medium`, `low`, `info` or `none` |
| `--include-info` | off | include quantum-resistant assets in text and SARIF output |
| `--only LIST` | all | comma separated scanners: `certs`, `code`, `config`, `k8s`, `keystore` |
| `--name NAME` | the directory or image name | name of this asset in reports, the plan and the dashboard inventory, such as `org/repo` (letters, digits, single spaces and `. : @ / + - _`, up to 200, no space at either end) |
| `--deadlines PROFILE` | `policy.deadlines` | migrate-by dates from `nist`, `nist-ir8547`, `cnsa2`, `eu`, `eu-high-risk` or `none` (see [migration deadlines](#migration-deadlines)) |
| `--baseline FILE` | none | JSON report from an earlier scan; only findings not in it can fail the run |
| `--store DIR` | none | also save the JSON report in `DIR` for the dashboard |
| `--sarif-output FILE` | none | also write SARIF |
| `--json-output FILE` | none | also write the JSON report |
| `--allow-unscanned-layers` | off | do not fail when image layers are missing, unsupported or over a limit; a digest mismatch still fails |

Examples:

```console
$ qready scan src --format sarif -o qready.sarif
$ qready scan . -c qready.toml --json-output report.json --fail-on critical
$ qready scan certs/ --only certs --include-info
```

### `qready probe TARGET...`

Connects to TLS and SSH servers and reports which key exchange and signature algorithms they offer (see [probing](#probing-tls-ssh-mail-directory-and-database-servers)). Probe only systems you own or are authorised to test.

| Option | Default | Meaning |
|---|---|---|
| `TARGET` | required | `tls://host[:port]` (default port 443), `ssh://host[:port]` (22), the STARTTLS schemes `smtp://` (25), `imap://` (143), `pop3://` (110), `ldap://` (389) and `postgres://` (5432), the implicit TLS schemes `smtps://` (465), `imaps://` (993), `pop3s://` (995) and `ldaps://` (636), or a bare `host[:port]` for TLS; IPv6 in brackets; at most 64 |
| `--timeout SECONDS` | `5` | deadline for each connection, 1 to 30 |
| `--certificate / --no-certificate` | on | also read the TLS server certificate |
| `--allow-errors` | off | do not fail when an endpoint cannot be reached or answers with something invalid |
| `-f`, `-o`, `-c`, `--fail-on`, `--include-info`, `--baseline`, `--store`, `--sarif-output`, `--json-output`, `--name`, `--deadlines` | | as for `scan` |

```console
$ qready probe example.com ssh://git.example.com
$ qready probe tls://[2001:db8::10]:8443 --format cbom -o endpoints.cbom.json
$ qready probe smtp://mx.example.com:587 ldap://dir.example.com postgres://db.example.com
```

### `qready report [REPORT...]`

Writes a migration plan in Markdown or HTML from JSON reports of `scan` or `probe`, or from the newest scan of each target in a store (see [migration plan](#migration-plan)).

| Option | Default | Meaning |
|---|---|---|
| `REPORT...` | | JSON reports, one per target (give distinct `--name` values when scanning) |
| `--store DIR` | | use the newest scan of each target in `DIR` instead, compared with the scan before it |
| `--previous FILE` | none | earlier JSON reports to compare with, matched by target name; repeat for several |
| `-f, --format` | `markdown` | `markdown` or `html` (a single page with no scripts) |
| `-o, --output FILE` | stdout | where to write the plan |
| `-c, --config FILE` | none | read `policy.deadlines` from this file |
| `--deadlines PROFILE` | `policy.deadlines`, else `nist` | timeline for the migrate-by dates, recomputed for every report |

```console
$ qready report --store .qready/scans -o plan.md
$ qready report api.json web.json --previous last-month/api.json -f html -o plan.html
```

### `qready explain NAME`

Prints how an algorithm name found in code or configuration is interpreted: family, primitive, status, security levels and recommended replacement.

```console
$ qready explain SHA1withRSA
$ qready explain NID_X9_62_prime256v1
```

### `qready dashboard`

Serves the dashboard over scans stored with `--store`. Options: `--store DIR` (default `.qready/scans`), `--host` (loopback only, default `127.0.0.1`), `--port` (default `8765`).

### `qready version`

Prints the version.

## Configuration

`qready.toml` has two tables. Unknown keys are rejected, so typos fail loudly.

```toml
[policy]
shelf_life_years = 10    # years data must stay confidential (0 to 200)
migration_years = 5      # years your migration will take (0 to 100)
crqc_years = 10          # your assumption of years until a CRQC (above 0, up to 100)
fail_on = "high"         # critical | high | medium | low | info | none
deadlines = "nist"       # nist | nist-ir8547 | cnsa2 | eu | eu-high-risk | none

[[policy.override]]      # optional, any number, matched with shell globs on the path
paths = ["services/payments/**", "archive/**"]
shelf_life_years = 25
migration_years = 8

[scan]
exclude = [".git/**", "**/.git/**", "vendor/**"]
max_file_bytes = 5242880              # larger files are skipped and listed in the report
max_files = 200000
max_findings = 100000
max_layers = 256                      # image layers
max_layer_bytes = 4294967296          # compressed size of one layer
max_layer_unpacked_bytes = 8589934592 # total unpacked size of one layer
```

How the policy changes severity is described in [design.md §6.4](design.md#64-risk-model-coreriskpy). The defaults are pessimistic on purpose; `crqc_years` belongs to your own threat assessment.

## Scanning container images

`qready scan` recognises an OCI image layout automatically, either as a directory containing `oci-layout` and `index.json` or as an uncompressed tar of such a directory. Ways to produce one:

```console
$ podman save --format oci-archive -o app.tar registry.example/app:1.4
$ skopeo copy docker://registry.example/app:1.4 oci-archive:app.tar
$ docker buildx build -o type=oci,dest=app.tar .
$ docker save -o app.tar registry.example/app:1.4   # Docker Engine 25 and later write an OCI layout
$ qready scan app.tar
```

What happens:

1. `oci-layout` and `index.json` are read and validated.
2. Every manifest reachable from the index is followed, including multi-platform indexes; layers shared between platforms are scanned once.
3. Each layer is streamed from the archive, hashed while read and decompressed in memory. Regular files go through the same scanners as a directory scan; links, devices, absolute paths and `..` are skipped.
4. A layer that cannot be fully read and verified has its findings discarded, is listed under `errors` and `unscanned_layers`, and makes the run exit with code 2 after the reports are written. This covers a digest mismatch, broken compression, a missing blob, a zstd layer on Python older than 3.14 and a layer over a size cap. `--allow-unscanned-layers` accepts the last three; a digest mismatch always fails.

When the target is an image, `qready` says so on stderr. A source directory that contains an `oci-layout` file at its root is scanned as an image; the notice makes that visible.

Findings are reported as `<first 12 hex of the layer digest>:/<path>`. Layers are scanned separately, so a private key deleted in a later layer is still reported: it can still be extracted from the image.

Compressed outer archives (`.tar.gz`) are not supported; decompress them first. Layers compressed with zstd need Python 3.14.

## Scanning server configuration

`qready scan` also reads the TLS and SSH settings of server configuration files in the tree, with no extra option:

| File | Recognised by | Settings read |
|---|---|---|
| nginx | `nginx.conf`, a `.conf` file or an extensionless file in `sites-available/`, `sites-enabled/` or `conf.d/` with `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve` or `ssl_certificate` | `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_conf_command Groups/Curves/CipherString/MinProtocol/MaxProtocol`, per `server` block with `http`- and `stream`-level values inherited; an `http` block with TLS settings and no server in the same file is reported on its own |
| Apache httpd | a `.conf` file with `SSLProtocol`, `SSLCipherSuite`, `SSLEngine` or `SSLOpenSSLConfCmd` | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd Curves/Groups/CipherString/MinProtocol/MaxProtocol`, per `VirtualHost` (named by `ServerName`) and for the server config |
| HAProxy | `haproxy.cfg`, or a `.cfg` file with `ssl-default-bind-*` or an `ssl` bind | `ssl-default-bind-ciphers/curves/options`, and `ciphers`, `curves`, `ssl-min-ver`, `ssl-max-ver`, `no-tlsv1x`, `force-tlsv1x` on `bind` lines |
| OpenSSL | `openssl.cnf`, or a `.cnf` file with `CipherString`, `MinProtocol` or `Groups` | `Groups`, `Curves`, `CipherString`, `MinProtocol`, `MaxProtocol`, per section |
| OpenSSH | `sshd_config`, `ssh_config` and `.conf` files in `sshd_config.d/` or `ssh_config.d/` | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (and the older `PubkeyAcceptedKeyTypes`), `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms`, `Ciphers`, `MACs`; the first value of each keyword wins, per `Host` or `Match` block, as in OpenSSH |
| Kubernetes | `.yaml` or `.yml` files with `kind: Secret` (also inside `kind: List`) | certificates and keys in `data` (base64, line-wrapped or not) under keys ending in `.crt`, `.pem`, `.cer`, `.key` or `.pub`, the names `ssh-privatekey`, `ssh-publickey`, `certificate`, `cert`, `ca` and `key`, or any value that decodes to PEM or an OpenSSH key; `stringData` is plain text, which the certificate scanner already reads |

What is reported:

| Setting | Finding |
|---|---|
| TLS 1.0, 1.1 or SSL enabled | QR001, critical |
| TLS 1.3 not enabled | QR002: hybrid post-quantum key exchange needs TLS 1.3 |
| groups offer X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 or ML-KEM | QR100, with a note if a classical group comes first |
| groups set, but only classical ones | QR002 |
| groups not set | QR004, low: the default depends on the TLS library (OpenSSL 3.5 and later offer X25519MLKEM768 first) |
| RC4, DES, 3DES, NULL, export or anonymous suites enabled | QR001, critical |
| `ALL` or `MEDIUM` without `!3DES` | QR001, medium: OpenSSL 1.1.x and older still include 3DES there |
| suites with RSA key transport enabled | QR002: no forward secrecy |
| SSH key exchange without `mlkem768x25519-sha256` or `sntrup761x25519-sha512` | QR002; methods RFC 9142 deprecates also get QR001 |
| SSH `3des-cbc`, `blowfish-cbc`, `cast128-cbc`, `arcfour*` ciphers or `hmac-md5*` MACs | QR001 |
| SSH host key and public key algorithms | rated as signatures; `ssh-rsa` and `ssh-dss` are QR001 |
| `sshd_config` without `KexAlgorithms` | QR004, low: the OpenSSH default depends on the version |
| certificate or key in a Kubernetes Secret | as for a certificate or key file, reported at `file.yaml#namespace/name/key` |

Cipher strings are read in order, as OpenSSL reads them: a suite removed with `!` stays removed, one removed with `-` can be added back. Suites named explicitly are checked by name; keywords such as `HIGH`, `ALL` or `DEFAULT` are expanded with the OpenSSL that the running Python links against (`python -c "import ssl; print(ssl.OPENSSL_VERSION)"`), which finds anonymous, NULL and RSA key transport suites but not suites that this OpenSSL no longer ships (RC4, DES and 3DES in OpenSSL 3), hence the separate note about `ALL` and `MEDIUM`. A server with only TLS 1.3 enabled gets no cipher list findings, because the list applies to TLS 1.2 and older. A `MinProtocol` or `MaxProtocol` without a usable value (`None`, a DTLS version) is ignored, and a lone `MaxProtocol` narrows the versions already enabled. `include` directives are not followed: included files are scanned on their own when they are inside the scanned tree. Kubernetes files containing `{{` are skipped, because Helm and other templates are not YAML until rendered. A `KexAlgorithms` value that starts with `+`, `-` or `^` edits the OpenSSH default, so only the names it adds are rated.

Known limits: every `openssl.cnf` section with TLS settings is rated, whether or not `ssl_conf` points at it; pre-standard hybrid names such as `X25519Kyber768Draft00` and the OpenSSL 3.5 `DEFAULT` keyword inside a group list are not interpreted; nginx `ssl_preread` passthrough servers are treated as terminating TLS.

Use `--only config` or `--only k8s` to run just these scanners.

## Scanning keystores

Java keystores (`.jks`, `.jceks`, `.keystore`, `.truststore`, `.ks`, files named `cacerts` or `jssecacerts`, or any file that starts with the JKS or JCEKS magic number) keep their certificates unencrypted, so `qready` reads and rates every certificate in them without the store password. Findings are reported at `store.jks#alias` (`#alias/1` and on for the rest of a chain), and a certificate that appears in several entries is reported once. Each private key entry is a high QR006 finding: the key is encrypted, but with the store's own password-based scheme, and it sits in the tree. A JCEKS secret key entry is a serialized Java object, so reading stops there and a low QR004 finding says how many entries were left unread; `keytool -list` shows them.

PKCS#12 files (`.p12`, `.pfx`, and the extensionless `cacerts` of JDK 18 and later) usually encrypt their certificates, so they are opened only when they have no password or an empty one. An open file with a private key gives a critical QR006 finding, as an unencrypted PEM key does. A protected file gets a low QR004 finding saying that it was not read. Before opening a file, `qready` reads the iteration counts of its key derivation and MAC and stops above 1,000,000 (OpenSSL writes 2048 and the JDK 10000), because a crafted count would keep the scan busy for minutes; such a file is also reported as not read. Files with these extensions that are not PKCS#12 at all, such as kickstart `.ks` files, are skipped.

The signature of a self-signed certificate (a trust anchor or a pinned certificate) is not rated, because nothing checks it: a root signed with SHA-1 is rated by its key, not reported as broken. This applies to certificate files too.

## Probing TLS, SSH, mail, directory and database servers

```console
$ qready probe tls://www.example.com ssh://bastion.example.com --include-info
```

For TLS, `qready` sends two ClientHellos and reads only the first message of each reply, so no session is ever set up:

1. one that offers only the hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 over TLS 1.3, to learn whether the server supports post-quantum key exchange at all;
2. one that offers X25519MLKEM768 first and classical groups and TLS 1.2 after it, to learn what an ordinary client gets;
3. only if neither got an answer, one in the style of an older client (TLS 1.0 to 1.2, RSA, DHE and ECDHE suites), so legacy servers are still rated.

Then an ordinary handshake reads the server certificate, which is rated like a certificate file. The certificate is not validated: the aim is an inventory.

| Result | Finding |
|---|---|
| a hybrid group is chosen | QR100 (info, shown with `--include-info`) |
| X25519MLKEM768 is supported but the server picks a classical group when both are offered | QR002, severity from the policy |
| only SecP256r1MLKEM768 or SecP384r1MLKEM1024 is supported and a classical group wins | QR002, at most medium |
| no hybrid group is accepted, or only TLS 1.2 is spoken (rated on ECDHE, DHE or RSA key transport) | QR002, severity from the policy |
| TLS 1.0 or 1.1 | QR001, critical |

On the STARTTLS schemes the plaintext step of each protocol comes first, on every connection: `EHLO` and `STARTTLS` for SMTP (RFC 3207), `STARTTLS` for IMAP and `STLS` for POP3 (RFC 2595), the StartTLS extended operation for LDAP (RFC 4511) and the `SSLRequest` for PostgreSQL. A server that does not offer TLS there is listed under `errors`, with its reason. Replies are read one byte at a time, at most 1024 bytes a line and 64 lines, so the probe takes nothing that belongs to the TLS handshake. A server that sends anything after its go-ahead, within a tenth of a second and before the client hello, is refused, because that is how buffer stuffing starts (CVE-2021-23222 for PostgreSQL).

For SSH, `qready` reads the server's identification line and its list of algorithms (`SSH_MSG_KEXINIT`). When the server offers an RSA or DSA host key, whose size the name does not give, it goes one step further on the same connection: it answers with its own `KEXINIT` that names one ECDH method (`curve25519-sha256` or `ecdh-sha2-nistp256/384/521`) and that host key type, sends an ephemeral key and reads `SSH_MSG_KEX_ECDH_REPLY`, which carries the host key. It closes before `NEWKEYS`, so nothing is authenticated. The finding then shows the key size and the OpenSSH-style `SHA256:` fingerprint, and an RSA key under 2048 bits is QR001. If that step cannot run, because the server offers no ECDH method, or it fails, the finding says that the size was not read and why; the run does not fail for it. `mlkem768x25519-sha256` (OpenSSH 9.9 and later, the default since 10.0) and `sntrup761x25519-sha512` count as post-quantum. A server without either gets a QR002 finding, or QR004 when none of its methods is recognised; `rsa1024-sha1`, `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1` and the GSS-API SHA-1 methods get QR001 (RFC 9142). Each host key type is rated as a signature. SSH chooses the first method in the client's list that the server supports, so a server offering ML-KEM protects only clients that ask for it.

Findings are reported at `tls://host:port` or `ssh://host:port`, so baselines, `--store` and the dashboard work as for file scans. An endpoint that is unreachable, times out, sends something invalid or accepts none of the hellos is listed under `errors`, printed in the text report and makes the run exit with code 2; `--allow-errors` turns that off. The timeout applies to each connection, so a TLS endpoint can take up to four times the timeout (three hellos and the certificate). SARIF works, but GitHub code scanning expects file paths, so keep probe results as JSON or CBOM instead.

Only endpoints named on the command line are contacted. Ranges, CIDR blocks, wildcards and host names with non-ASCII characters are refused; at most 64 endpoints per run and 4 at a time.

## Baselines

A baseline lets a team adopt `qready` on a large codebase and block only new problems.

```console
$ qready scan . --json-output qready-baseline.json --fail-on none   # once, commit the file
$ qready scan . --baseline qready-baseline.json                      # in CI
```

With a baseline, the text report marks new findings with `NEW`, the JSON report lists their ids under `new_findings`, SARIF results carry `baselineState` (`new` or `unchanged`) and only new findings count toward `--fail-on`. Finding ids do not include line numbers or image layer digests, so moving code or rebuilding an image does not create new findings; editing the flagged line does.

## GitHub Action

The repository root contains a composite action. Pin it to a release commit:

```yaml
- uses: DaniaCiampalini/QReady@<release-commit-sha> # v0.4.0
  with:
    path: .
```

Inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | directory, file or image layout to scan, relative to the workspace |
| `config` | none | path to `qready.toml` |
| `fail-on` | `high` | lowest severity that fails the job, or `none` |
| `baseline` | none | earlier JSON report; only new findings fail |
| `sarif-file` | `qready.sarif` | SARIF output path |
| `json-file` | `qready.json` | JSON output path, usable as the next baseline |
| `upload-sarif` | `true` | upload SARIF to code scanning |

Outputs: `exit-code` (0, 1 or 2, see [exit codes](#exit-codes)), `sarif-file`, `json-file`. SARIF is uploaded whenever the scan wrote it, including when the job fails; a SARIF file already present at that path is deleted first, so a report committed in a pull request is never uploaded. `baseline` must differ from `sarif-file` and `json-file`.

Permissions: the job needs `contents: read`, plus `security-events: write` when `upload-sarif` is on. For pull requests from forks GitHub does not grant `security-events: write`; set `upload-sarif: false` there and keep the SARIF as an artifact.

How the action stays safe: it installs `qready` with `uv sync --locked` from the lock file shipped with the action and sets `UV_NO_CONFIG=1` so a `uv.toml` in the scanned workspace cannot change that install, passes every input to the script through environment variables rather than expression interpolation, and pins its own actions to commit SHAs. CI runs zizmor and actionlint on it.

## Migration plan

`qready report` turns scan reports into the document a team works from. It lists:

- the targets with open findings, the share of quantum-resistant assets and what changed since the previous scan;
- what to migrate to, counted by replacement (for example how many items move to ML-KEM-768);
- fix now: cryptography broken without a quantum computer and private keys in the tree;
- migrate key exchange and encryption: harvest-now-decrypt-later exposure, which comes first;
- migrate signatures;
- review: algorithms or settings that could not be pinned down;
- certificates that have expired or expire within a year, which are the cheapest ones to replace with post-quantum or hybrid certificates;
- findings fixed since the previous scan.

New findings are marked and listed first in each section. With `--store`, the plan uses the newest scan of each target among the last 500 stored scans and compares it with the one before. With `--previous`, each earlier report is matched to a report by target name; a report with no match gets a warning, and two for one target are an error. Scan each repository or server group with its own `--name` and `--store` into one directory to get one plan, and one dashboard, for all of them. Without `--name` the target is the directory name, so two repositories that are both called `app` would be counted as one:

```console
$ qready scan ~/src/api --name org/api --store inventory
$ qready scan ~/src/web --name org/web --store inventory
$ qready probe tls://shop.example.com ssh://bastion.example.com --name edge --store inventory
$ qready report --store inventory -f html -o plan.html
```

## Migration deadlines

Every finding whose algorithm a published transition plan dates gets a `deadline`: the date by which that plan expects the asset to be migrated, whether that date has passed, the plan's stage for it today and the document it comes from. The text report prints it under the finding, JSON and SARIF carry it, CBOM components get `qready:migrate-by`, `qready:deadline-profile` and `qready:deadline-source` properties with the earliest date seen for that asset, the dashboard shows it on each scan page and the migration plan adds a column and a table of items per date.

| Profile | Applies to | Migrate by |
|---|---|---|
| `nist` (default) | elliptic curves under 384 bits (P-224, P-256, X25519, Ed25519, secp256k1), and curves that could not be determined | 2027-12-31: deprecated now, disallowed after 2027 |
| `nist` | RSA of 2048 bits or more, P-384, P-521, X448, Ed448, finite-field DH | 2032-12-31: acceptable through 2028, deprecated from 2029, disallowed after 2032 |
| `nist` | DSA | now: disallowed |
| `nist-ir8547` | quantum-vulnerable signatures and key establishment | 2035-12-31: deprecated after 2030, disallowed after 2035 |
| `cnsa2` | quantum-vulnerable algorithms on `tls://` endpoints and in web server TLS configuration | 2033-01-01: CNSA 2.0 only by 2033 for web servers and cloud services |
| `cnsa2` | every other quantum-vulnerable algorithm (mail, LDAP and database endpoints included); ML-KEM and ML-DSA below ML-KEM-1024 and ML-DSA-87; SLH-DSA, sntrup761, ChaCha20, SHA-3 and BLAKE2; AES below 256 bits or of unknown size; SHA-2 and HMAC below SHA-384 | 2031-12-31: CNSA 2.0 mandated |
| `eu` | quantum-vulnerable algorithms | 2035-12-31, high-risk use cases 2030-12-31 |
| `eu-high-risk` | quantum-vulnerable algorithms | 2030-12-31, for critical infrastructure and other high-risk use cases |
| `none` | | no dates |

The sources are NIST's crypto transition timelines of 30 December 2026 (csrc.nist.gov/projects/crypto-transitions/timelines), which supersede the transition guidance in SP 800-131A and IR 8547; NIST IR 8547 (final, October 2026), kept as `nist-ir8547` for plans that were agreed against it; NSA's CNSA 2.0 advisory (September 2022) and FAQ v2.1 (December 2024); and the NIS Cooperation Group roadmap (June 2025). NSA's advisory of 2 December 2026 asks national security systems to move faster but sets no new dates.

Broken algorithms (QR001) and private keys in the tree (QR006) are due now in every profile and are listed under fix now, not in the deadline table. NIST keeps AES and SHA-2, so symmetric findings get no date under `nist`. Under `cnsa2` the plan also lists quantum-resistant assets that fall short of CNSA 2.0, such as X25519MLKEM768 and ML-KEM-768, under review.

Choose the profile in the configuration, or per run with `--deadlines` on `scan`, `probe` and `report`; `report` also reads `-c qready.toml`. The plan recomputes every date for the day it is written and with its own profile, so reports made with different settings still give one timeline. A stored report and the dashboard show the deadline as it was on the day of the scan: whether it is overdue is not updated afterwards.

```toml
[policy]
deadlines = "eu-high-risk"
```

```console
$ qready scan . --deadlines cnsa2
$ qready report --store inventory --deadlines eu -f html -o plan.html
```

The dates are those of the documents named in the source field, read on 2 January 2027. They are not legal advice: which plan binds an organisation, and whether a system counts as high risk, is for its own compliance team to decide.

## Dashboard

```console
$ uv sync --extra dashboard
$ qready scan . --store .qready/scans      # repeat after changes, e.g. nightly
$ qready dashboard --store .qready/scans
```

Open http://127.0.0.1:8765/. When the store holds more than one target, the overview starts with an inventory: the newest scan of each target among the last 60 stored scans, with its counts and quantum-resistant share. Choosing a target shows its latest scan by severity and by quantum status and a chart of its quantum-resistant share over its own scans. Each scan page lists findings with reason, evidence and replacement and can be filtered by severity, category and text.

The server only binds to loopback addresses, answers only `GET`, rejects requests whose `Host` header is not `127.0.0.1`, `localhost` or `::1`, and sends `Content-Security-Policy: default-src 'none'` with styles from its own origin only. Stored reports are validated before they are shown and every value from scanned files is escaped.

## Output formats

- **CycloneDX 1.6 CBOM** (`--format cbom`): one `cryptographic-asset` component per distinct algorithm, certificate and key. Every location is an `evidence.occurrences` entry. Certificates link to their signature algorithm and to a related-crypto-material component for the public key. Quantum status, replacement and worst severity are `qready:*` properties.
- **SARIF 2.1.0** (`--format sarif`): one rule per category, one result per finding, `partialFingerprints.qready/v1` set to the finding id and `security-severity` set for GitHub's ordering. Quantum-resistant findings are left out unless `--include-info` is given.
- **JSON** (`--format json`): summary, skipped files, errors, image details, probed `endpoints`, `new_findings` and every finding with full detail. This is the format for baselines and the dashboard.
- **Text**: a summary followed by one block per finding.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no finding (or no new finding with a baseline) at or above the threshold |
| 1 | at least one such finding |
| 2 | invalid input (bad configuration, rules, baseline, image or target, a limit exceeded), an image layer that was not fully scanned and verified, or an endpoint that could not be checked |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `invalid configuration in qready.toml` | an unknown key or a value out of range; the message names it |
| `invalid rules in ...` | a rule without exactly one algorithm source, an unknown algorithm or a duplicate id |
| `is not an uncompressed tar archive` | decompress `.tar.gz` images before scanning |
| exit code 2 and a layer listed under `errors` with `does not match its digest` | the image is corrupted or was modified; its findings were discarded and the run is not a pass |
| exit code 2 and `could not be fully scanned` | a layer is missing, zstd on old Python or over a cap; raise the cap in `[scan]` or pass `--allow-unscanned-layers` if that is acceptable |
| layer error mentioning a missing blob | the layout references a blob it does not contain, which the spec allows; export the image again with all layers |
| `the dashboard needs extra packages` | run `uv sync --extra dashboard` |
| probe exits with code 2 and `check(s) failed` | an endpoint is unreachable, timed out or sent an invalid reply; the JSON report lists each under `errors`; pass `--allow-errors` to accept that |
| probe reports TLS 1.2 on a server you expected to speak TLS 1.3 | a load balancer or proxy in front of the server terminates TLS; probe the backend directly to see its own setting |
| fewer findings than expected | the call is not covered by a rule or the algorithm name is built at runtime; add a rule with `--rules` |
