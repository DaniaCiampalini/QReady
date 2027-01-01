`legacy-sha1.crt` is a self-signed certificate with a SHA-1 signature, generated with
`openssl req -x509 -sha1` because the `cryptography` library no longer signs with SHA-1.
Only the certificate is stored; its private key was discarded after generation.
