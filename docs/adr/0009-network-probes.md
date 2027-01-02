# ADR-0009: Network probes that read the first server message only

**Status:** Accepted, extended by [ADR-0012](0012-starttls-and-ssh-host-keys.md) for STARTTLS and SSH host key sizes
**Date:** 2027-01-01
**Deciders:** Dania Ciampalini

## Context

An inventory built from code and files misses what servers actually negotiate: a service can link a library that supports ML-KEM and still never use it because of its configuration. The question an operator asks is short: does this endpoint accept a hybrid post-quantum key exchange, and what does an ordinary client get?

Neither Python's `ssl` module before 3.15 nor the `cryptography` package exposes the negotiated TLS group, and no SSH library is a dependency of `qready`. Whatever answers the question also talks to servers that may be hostile or simply broken, so it is attack surface.

Facts the design rests on, checked against the sources:

- RFC 10024 (formerly draft-ietf-tls-ecdhe-mlkem) assigns X25519MLKEM768 = 0x11EC, SecP256r1MLKEM768 = 0x11EB and SecP384r1MLKEM1024 = 0x11ED. The X25519MLKEM768 client share is the ML-KEM-768 encapsulation key (1184 bytes) followed by the X25519 share; the server share is the ciphertext (1088 bytes) followed by X25519. The server must run the FIPS 203 section 7.2 encapsulation key check, so a random blob is refused with `illegal_parameter`.
- RFC 8446: a HelloRetryRequest is a ServerHello whose random is the SHA-256 of "HelloRetryRequest" and whose `key_share` carries only the selected group.
- RFC 4253: after the identification lines, each side sends its own `SSH_MSG_KEXINIT`, so the server's list can be read without starting a key exchange. The algorithm used is the first entry of the client's list that the server also supports, so the server's order does not decide.
- OpenSSH added `mlkem768x25519-sha256` in 9.9 and made it the default in 10.0. RFC 9142 says `diffie-hellman-group1-sha1` and `diffie-hellman-group-exchange-sha1` SHOULD NOT be used.

## Decision

Write both probes by hand, on plain sockets, and stop after the first message the server sends.

For TLS, send two ClientHellos with real, freshly generated ML-KEM-768 and X25519 keys that are discarded straight after. The first offers only the three hybrid groups and TLS 1.3, which answers "is post-quantum supported at all". The second offers X25519MLKEM768 first, then classical groups and TLS 1.2 ECDHE suites, which answers "what does a normal client get". The reply is parsed as a ServerHello, a HelloRetryRequest or an alert, and the key share length is checked against the selected group. Only when neither gets a usable answer, a third hello shaped like a TLS 1.2 client (no `supported_versions`, RSA, DHE and ECDHE suites, versions down to TLS 1.0) rates servers the first two cannot reach. Each hello is tried on its own. A last, ordinary handshake through `ssl` with certificate checks turned off reads the leaf certificate, which is rated by the existing certificate code.

For SSH, send an identification line, read the server's, read one binary packet and parse the KEXINIT name lists. Host key algorithms are rated as signatures; the host key itself is never received.

Only explicitly named endpoints are accepted (no ranges, CIDR blocks or name patterns), at most 64 per run, with a per-connection deadline and at most four in parallel. A target that cannot be checked makes the run exit with code 2 unless `--allow-errors` is given.

## Options Considered

### Option A: hand-built first flight on raw sockets (chosen)

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium: about 650 lines of protocol code, every read bounds-checked |
| Cost | No new dependency |
| Scalability | Three or four short connections per TLS target, one per SSH target |
| Team familiarity | Byte layouts taken straight from the RFCs |

**Pros:** works on every supported Python; reports the exact group the server picked, including HelloRetryRequest; no session is ever keyed, so nothing sensitive is exchanged; the parser only has to handle one message.
**Cons:** the protocol code is ours to maintain and test; middleboxes that expect a complete handshake may log an aborted one.

### Option B: `ssl.SSLContext.set_groups` and `SSLSocket.group()`

**Pros:** the real TLS stack does the work.
**Cons:** both arrived in Python 3.15; the result depends on which OpenSSL the interpreter links; a HelloRetryRequest is invisible.

### Option C: drive `openssl s_client` and `ssh -vv`

**Pros:** mature implementations.
**Cons:** depends on installed binary versions (OpenSSL 3.0 cannot offer ML-KEM), output parsing is brittle and spawning processes with host names taken from user input invites injection bugs.

### Option D: an SSH library such as Paramiko or AsyncSSH

**Pros:** complete protocol support.
**Cons:** a large dependency for reading one packet; a full key exchange is not needed.

## Consequences

- Easier: `qready probe tls://host ssh://host` gives a post-quantum answer per endpoint in the same finding model, CBOM and SARIF as the file scans, and baselines work unchanged.
- Harder: protocol parsing is security-sensitive code. It is tested against fake servers that send malformed, truncated and oversized messages, and against real OpenSSL servers (3.5 or later for the hybrid case) through Python's `ssl`.
- Limits: SSH host key sizes are unknown because the key is not received; a TLS server that answers the PQ-only hello but not the default one is rated from the first reply; client certificates, ALPN-dependent endpoints and STARTTLS are out of scope.
- Revisit: ML-DSA signature schemes in the TLS hello and `mlkem` SSH variants over NIST curves once their codepoints are final.

## Action Items

1. [x] `probes/targets.py`, `probes/tls.py`, `probes/ssh.py`, `app/probe.py` and the `probe` command.
2. [x] Tests with fake servers and real OpenSSL servers; reports validated against the CycloneDX and SARIF schemas.
3. [x] Threat model rows for the network boundary.
4. [x] Fixes from the independent review: a server that refused both hellos passed with exit code 0 (now the legacy hello and an error), an SSH KEXINIT with empty or unknown lists passed (now refused or QR004), the timeout grew with the number of addresses (now one deadline across at most four), RFC 9142 MUST NOT and GSS SHA-1 methods were missed, one failed hello discarded the target, and the ServerHello checks now cover version, suite, session id and cookie-only retries. The reviewer also listed `ecmqv-sha2` as MUST NOT; RFC 9142 table 12 says MAY, so it stays unflagged.
