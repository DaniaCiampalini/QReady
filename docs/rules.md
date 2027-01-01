# Finding categories

SARIF results link here. Each category lists what triggers it and what to do.

## QR001

Cryptography broken without a quantum computer: MD5, SHA-1, DES, 3DES, RC4, RC2, Blowfish, ECB mode, signatures over SHA-1 or MD5, RSA, DH and DSA keys under 2048 bits. From probes: TLS 1.0 and 1.1, the SSH host key types `ssh-rsa` and `ssh-dss`, and the SSH key exchanges RFC 9142 deprecates (`rsa1024-sha1`, `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1`, GSS-API SHA-1 methods). Always critical. Replace now; the recommendation in the finding names the target algorithm.

## QR002

Key establishment or public key encryption that Shor's algorithm breaks: RSA encryption, DH, ECDH, X25519, X448. Data encrypted today can be recorded and decrypted once a cryptographically relevant quantum computer exists. High when shelf life plus migration time exceeds the configured time to such a computer, medium otherwise. From probes: a TLS server that accepts no hybrid group, speaks only TLS 1.2 or picks a classical group when a hybrid one is offered (the last case is at most medium), and an SSH server that offers no post-quantum key exchange. Migrate to ML-KEM-768, in hybrid mode (X25519MLKEM768) during the transition.

## QR003

Digital signatures that Shor's algorithm breaks: RSA, ECDSA, EdDSA, DSA, including certificates, SSH keys and the host key types an SSH server offers. Forgery becomes possible once a quantum computer exists, so the risk is about when, not about recorded data. High when migration takes longer than the time to a quantum computer or when a certificate stays valid past that date. Migrate to ML-DSA-65; use SLH-DSA for long-lived roots and firmware signing.

## QR004

A public key algorithm broken by Shor's algorithm whose use cannot be told from the code, for example a generic EC key generation. Rated like QR002 to stay on the safe side. Check how the key is used and migrate accordingly. Probes also use it, at medium, for an SSH server whose key exchange methods are all unknown to `qready`.

## QR005

Symmetric cipher with a key under 192 bits (Grover's algorithm halves the effective strength) or a key size that could not be determined. Low. Prefer AES-256.

## QR006

Private key stored in the scanned tree. Critical if unencrypted, high if encrypted. Rotate the key, remove it from the history and keep keys in a secret manager. The report never contains the key, only the SHA-256 of its public part.

## QR100

Quantum-resistant cryptography: AES-256, SHA-2 and SHA-3, HMAC, ML-KEM, ML-DSA, SLH-DSA, the hybrid TLS groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the SSH key exchanges `mlkem768x25519-sha256` and `sntrup761x25519-sha512`. Inventory only, shown with `--include-info` and always present in the CBOM.

# Writing your own rules

```toml
[[rule]]
id = "py-internal-sign"
language = "python"
callees = ["corp.crypto.legacy_*"]
algorithm = "RSA"
key_size_arg = { keywords = ["bits"] }
functions = ["sign"]
```

Fields:

| Field | Meaning |
|---|---|
| `callees` | exact name, dotted suffix (`rsa.generate_private_key` matches the fully qualified call) or glob |
| `algorithm` | fixed algorithm name from the catalogue |
| `algorithm_arg` | read the name from an argument: `{ position = 0 }` or `{ keywords = ["name"] }` |
| `algorithm_from_callee` | read the name from a callee segment, `-1` is the last one |
| `prefix` | prepended before lookup, for example `hmac-` |
| `family`, `primitive` | override what the catalogue would infer |
| `key_size_arg`, `curve_arg`, `mode_arg` | where to read parameters |
| `non_security_flag` | argument that, when `False`, marks the call as not used for security |
| `ignore_primitives` | drop the match when the resolved algorithm has this primitive |

Exactly one of `algorithm`, `algorithm_arg` and `algorithm_from_callee` must be set. Load the file with `qready scan --rules my-rules.toml`. Use `qready explain NAME` to see how a name is interpreted.
