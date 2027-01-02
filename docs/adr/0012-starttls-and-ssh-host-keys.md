# ADR-0012: STARTTLS probes and one ECDH step to read SSH host keys

**Status:** Accepted
**Date:** 2027-01-02
**Deciders:** Dania Ciampalini

## Context

ADR-0009 limited the probes to the first message a server sends. Two gaps followed from it, both listed as known limits in 0.5. Mail, directory and database servers speak plaintext first and switch to TLS only when asked, so `tls://mx:25` got nothing useful. And an SSH server's `KEXINIT` names its host key types but not their sizes, so an RSA host key of 1024 bits looked the same as one of 4096 bits.

Facts checked against the sources for this change:

- SMTP (RFC 3207): the server advertises `STARTTLS` in its `EHLO` reply and answers the command with 220, 501 or 454; after 220 the client must start TLS before anything else.
- POP3 `STLS` and IMAP `STARTTLS` (RFC 2595): `+OK` or a tagged `OK` means start TLS now.
- LDAP (RFC 4511 section 4.14): an ExtendedRequest named `1.3.6.1.4.1.1466.20037`; result code 0 means go ahead; BER uses definite lengths only.
- PostgreSQL: an 8-byte `SSLRequest` (length 8, code 80877103) answered with one byte, `S` or `N`; a client should treat more bytes after `S` as a protocol violation (CVE-2021-23222).
- SSH: the client's `KEXINIT` decides both the key exchange and the host key type, as the first entry the server also supports (RFC 4253 section 7.1). With ECDH (RFC 5656, and RFC 8731 for Curve25519) the client sends `SSH_MSG_KEX_ECDH_INIT` (30) with its ephemeral key and the server replies with `SSH_MSG_KEX_ECDH_REPLY` (31): host key blob, ephemeral key and signature.

## Decision

For the STARTTLS schemes (`smtp`, `imap`, `pop3`, `ldap`, `postgres`) each TLS connection first runs that protocol's plaintext step in `probes/starttls.py`, then goes on exactly as a `tls://` target. Replies are read one byte at a time with caps on line length and line count, so no byte of the handshake is consumed, and a server that sends anything after its go-ahead, before the client hello, is refused. LDAP lengths may use up to four octets, as Active Directory sends them. `smtps`, `imaps`, `pop3s` and `ldaps` are aliases for implicit TLS on their default ports.

For SSH, when the server offers `rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa` or `ssh-dss` and an ECDH method the probe supports, the probe continues on the same connection: it sends a `KEXINIT` with exactly one key exchange method and that host key type, copies the server's own cipher, MAC and compression lists so that every direction has a match, sends a fresh ephemeral key and reads the reply. The host key blob gives the size and the OpenSSH `SHA256:` fingerprint. The connection is closed before `NEWKEYS`; the signature is not verified, because nothing is trusted on the strength of it. A server with no ECDH method, a reply with a key of another type and any other failure leave the size unknown; the reason is noted in the finding, not counted as an endpoint error.

## Options Considered

### Option A: protocol steps on the existing raw-socket probes (chosen)

| Dimension | Assessment |
|---|---|
| Complexity | Medium: about 200 lines for STARTTLS, 150 for the SSH step |
| Cost | No new dependency |
| Scalability | no extra connection for SSH; the STARTTLS step runs on each of the three or four TLS connections |
| Team familiarity | the same bounded reader and the same tests as the TLS probe |

Pros: one code path for every TLS-speaking service; host key sizes without a full handshake; the new parsers are small and fuzzable.
Cons: more protocol code to maintain; a server sees an aborted key exchange in its logs.

### Option B: `smtplib`, `imaplib`, `poplib` for the plaintext step

Pros: standard library. Cons: they buffer reads, so bytes after the STARTTLS reply could be swallowed; no LDAP or PostgreSQL; the probe needs the raw socket back to send its own ClientHello.

### Option C: Paramiko for the SSH host key

Pros: complete SSH. Cons: a large dependency for one message; it would verify and continue the handshake, which is more than an inventory needs. It was used once, outside the test suite, to check interoperability: the fingerprint qready reads matches the one Paramiko reports for its own 3072-bit RSA host key.

### Option D: DH group exchange and MODP groups for SSH

Pros: covers the rare server without any ECDH method. Cons: the group primes would have to be copied into the code and checked; ECDH is offered by every OpenSSH since 6.5. Deferred.

## Consequences

- Mail, LDAP and PostgreSQL endpoints are rated like HTTPS ones, and their certificates enter the inventory.
- RSA and DSA SSH host keys are sized, so a 1024-bit host key is QR001.
- ADR-0009's "first server message only" now holds for TLS; SSH may go one message further, and the threat model lists the new parsers.
- XMPP, FTP, MySQL and other STARTTLS dialects are not supported yet.
