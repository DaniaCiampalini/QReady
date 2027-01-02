"""Certificates, public keys, private keys and SSH keys in PEM, DER and OpenSSH formats."""

from __future__ import annotations

import bisect
import re
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import replace
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, x448, x25519
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import SignatureAlgorithmOID

from qready.core.catalog import FAMILIES, Algorithm, Primitive, resolve
from qready.core.fs import SourceFile
from qready.core.models import (
    AlgorithmRecord,
    AssetType,
    Category,
    CertificateInfo,
    Finding,
    KeyInfo,
    Location,
    Severity,
    clip,
    fingerprint,
)
from qready.core.risk import assess
from qready.scanners.base import ScanContext

_PEM_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----")
_PEM_END = re.compile(rb"-----END ([A-Z0-9 ]{1,40})-----")
_MAX_PEM_BYTES = 65536
_SSH_LINE = re.compile(
    rb"(?:^|\s)((?:ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)"
    rb"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    rb"\s+[A-Za-z0-9+/]{16,}={0,3})",
    re.M,
)
_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".p7b"}
_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "known_hosts"}
_CERT_LABELS = {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}
_PUBLIC_LABELS = {"PUBLIC KEY", "RSA PUBLIC KEY"}
_PRIVATE_LABELS = {
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
}
_LABEL_FAMILY = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA"}
_MAX_BLOCKS = 1000


def _legacy_types(module: str, *names: str) -> tuple[type, ...]:
    #dsa and ffdh are deprecated in cryptography; touching them must not warn or break later
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        try:
            mod = __import__(f"cryptography.hazmat.primitives.asymmetric.{module}", fromlist=["_"])
        except ImportError:
            return ()
        return tuple(t for n in names if isinstance(t := getattr(mod, n, None), type))


_DSA = _legacy_types("dsa", "DSAPublicKey", "DSAPrivateKey")
_DH = _legacy_types("dh", "DHPublicKey", "DHPrivateKey")
#post-quantum key classes exist only in recent cryptography releases
_PQC: list[tuple[tuple[type, ...], str]] = [
    (_legacy_types("mldsa", f"MLDSA{n}PublicKey", f"MLDSA{n}PrivateKey"), f"ML-DSA-{n}")
    for n in (44, 65, 87)
] + [
    (_legacy_types("mlkem", f"MLKEM{n}PublicKey", f"MLKEM{n}PrivateKey"), f"ML-KEM-{n}")
    for n in (768, 1024)
]
_PUBLIC_TYPES: tuple[type, ...] = (
    rsa.RSAPublicKey,
    ec.EllipticCurvePublicKey,
    ed25519.Ed25519PublicKey,
    ed448.Ed448PublicKey,
    x25519.X25519PublicKey,
    x448.X448PublicKey,
    *_DSA,
    *_DH,
    *(t for types, _ in _PQC for t in types),
)


def key_algorithm(key: object, *, signing: bool = False) -> Algorithm | None:
    algo: Algorithm | None = None
    if isinstance(key, rsa.RSAPublicKey | rsa.RSAPrivateKey):
        algo = Algorithm(FAMILIES["RSA"], key_size=key.key_size)
    elif isinstance(key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey):
        base = resolve(key.curve.name) or Algorithm(FAMILIES["EC"], curve=key.curve.name)
        algo = replace(base, family=FAMILIES["ECDSA"]) if signing else base
    elif _DSA and isinstance(key, _DSA):
        algo = Algorithm(FAMILIES["DSA"], key_size=getattr(key, "key_size", None))
    elif _DH and isinstance(key, _DH):
        algo = Algorithm(FAMILIES["DH"], key_size=getattr(key, "key_size", None))
    elif isinstance(key, ed25519.Ed25519PublicKey | ed25519.Ed25519PrivateKey):
        algo = resolve("ed25519")
    elif isinstance(key, ed448.Ed448PublicKey | ed448.Ed448PrivateKey):
        algo = resolve("ed448")
    elif isinstance(key, x25519.X25519PublicKey | x25519.X25519PrivateKey):
        algo = resolve("x25519")
    elif isinstance(key, x448.X448PublicKey | x448.X448PrivateKey):
        algo = resolve("x448")
    else:
        for types, name in _PQC:
            if types and isinstance(key, types):
                algo = resolve(name)
                break
    if algo is not None and signing and algo.primitive is not Primitive.SIGNATURE:
        algo = replace(algo, primitive_override=Primitive.SIGNATURE)
    return algo


def _spki_fingerprint(public_key: object) -> str | None:
    if not isinstance(public_key, _PUBLIC_TYPES):
        return None
    der = public_key.public_bytes(  # type: ignore[attr-defined]
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def pem_blocks(data: bytes) -> Iterator[tuple[str, bytes, int]]:
    """Yields (label, block, offset). Markers are found in one pass and paired by binary
    search, so input full of unmatched BEGIN lines costs linear time, not quadratic."""
    ends = [(m.start(), m.end(), m.group(1)) for m in _PEM_END.finditer(data)]
    starts = [e[0] for e in ends]
    resume = 0
    for begin in _PEM_BEGIN.finditer(data):
        if begin.start() < resume:
            continue
        i = bisect.bisect_left(starts, begin.end())
        if i == len(ends):
            return
        _, end_stop, label = ends[i]
        if label != begin.group(1) or end_stop - begin.start() > _MAX_PEM_BYTES:
            continue
        resume = end_stop
        yield label.decode("ascii"), data[begin.start() : end_stop], begin.start()


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


#oids that cryptography knows but has no name for
_SIGNATURE_NAMES = {
    SignatureAlgorithmOID.DSA_WITH_SHA384: "sha384withdsa",
    SignatureAlgorithmOID.DSA_WITH_SHA512: "sha512withdsa",
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_224: "sha3-224withecdsa",
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_256: "sha3-256withecdsa",
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_384: "sha3-384withecdsa",
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_512: "sha3-512withecdsa",
    SignatureAlgorithmOID.RSA_WITH_SHA3_224: "sha3-224withrsa",
    SignatureAlgorithmOID.RSA_WITH_SHA3_256: "sha3-256withrsa",
    SignatureAlgorithmOID.RSA_WITH_SHA3_384: "sha3-384withrsa",
    SignatureAlgorithmOID.RSA_WITH_SHA3_512: "sha3-512withrsa",
}
_PSS_HASHES = {"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
               "sha512": "SHA-512"}


def _der(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at pos."""
    if pos + 2 > end:
        raise ValueError("truncated DER")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first & 0x80:
        size = first & 0x7F
        if not 1 <= size <= 4 or pos + size > end:
            raise ValueError("bad DER length")
        length, pos = int.from_bytes(data[pos : pos + size], "big"), pos + size
    else:
        length = first
    if pos + length > end:
        raise ValueError("truncated DER")
    return tag, pos, pos + length


def _pss_hash_is_default(cert: x509.Certificate) -> bool:
    """RFC 4055: RSASSA-PSS parameters that leave out hashAlgorithm mean SHA-1, and DER has
    to leave it out, so SHA-1 PSS always looks like "no hash given"."""
    der = cert.public_bytes(serialization.Encoding.DER)
    try:
        _, lo, hi = _der(der, 0, len(der))
        _, _, tbs_end = _der(der, lo, hi)
        _, alo, ahi = _der(der, tbs_end, hi)
        _, _, oid_end = _der(der, alo, ahi)
        if oid_end == ahi:
            return True
        tag, plo, phi = _der(der, oid_end, ahi)
    except ValueError:
        return False
    return tag == 0x30 and (plo == phi or der[plo] != 0xA0)


def _signature_algorithm(cert: x509.Certificate) -> Algorithm | None:
    oid = cert.signature_algorithm_oid
    name = _SIGNATURE_NAMES.get(oid) or getattr(oid, "_name", "")
    algo = resolve(name) if name and name != "Unknown OID" else None
    if algo is not None and algo.primitive is not Primitive.SIGNATURE:
        algo = replace(algo, primitive_override=Primitive.SIGNATURE)
    if algo is not None and oid == SignatureAlgorithmOID.RSASSA_PSS and algo.hash is None:
        #the pss hash sits in the parameters; a broken parameter block leaves it unknown
        try:
            digest = cert.signature_hash_algorithm
        except (ValueError, UnsupportedAlgorithm):
            digest = None
        hashed = _PSS_HASHES.get(digest.name) if digest is not None else None
        if hashed is None and _pss_hash_is_default(cert):
            hashed = "SHA-1"
        if hashed is not None:
            algo = replace(algo, hash=hashed)
    return algo


def _self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        #cryptography refuses sha-1 and md5 here, which old roots use; check those by hand
        return _legacy_self_signature(cert)
    return True


def _legacy_self_signature(cert: x509.Certificate) -> bool:
    try:
        key = cert.public_key()
        digest = cert.signature_hash_algorithm
        if digest is None:
            return False
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), digest)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(digest))
        elif _DSA and isinstance(key, _DSA):
            legacy: Any = key
            legacy.verify(cert.signature, cert.tbs_certificate_bytes, digest)
        else:
            return False
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False
    return True


def certificate_finding(
    cert: x509.Certificate,
    *,
    rel: str,
    path: str,
    line: int | None,
    ctx: ScanContext,
    scanner: str,
) -> Finding:
    """One finding for an X.509 certificate, rated by the weaker of its key and signature. The
    signature of a self-signed certificate does not count: a root or a pinned certificate is
    trusted as it is, and nobody checks its self-signature, so its hash cannot be attacked."""
    with warnings.catch_warnings():
        #cryptography warns on every dsa key; a dsa certificate is still worth reporting
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        pub = key_algorithm(cert.public_key(), signing=True)
    sig = _signature_algorithm(cert)
    not_after = cert.not_valid_after_utc
    verdicts = []
    if pub is not None:
        verdicts.append(assess(pub, path, ctx.policy, valid_until=not_after, now=ctx.now))
    if sig is not None and not _self_signed(cert):
        verdicts.append(assess(sig, path, ctx.policy, valid_until=not_after, now=ctx.now))
    if verdicts:
        category, severity, reason = min(verdicts, key=lambda v: v[1].rank)
    else:
        category, severity, reason = (
            Category.QUANTUM_UNSPECIFIED,
            Severity.MEDIUM,
            "certificate key algorithm not recognised; review manually",
        )
    subject = clip(cert.subject.rfc4514_string(), 200)
    info = CertificateInfo(
        subject=subject,
        issuer=clip(cert.issuer.rfc4514_string(), 200),
        serial=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=not_after,
        signature_algorithm=AlgorithmRecord.of(sig) if sig else None,
        public_key_algorithm=AlgorithmRecord.of(pub) if pub else None,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
    )
    return Finding(
        id=fingerprint("cert", rel, info.fingerprint_sha256),
        rule_id="cert-x509",
        scanner=scanner,
        category=category,
        severity=severity,
        reason=f"certificate {subject}: {reason}",
        asset_type=AssetType.CERTIFICATE,
        algorithm=AlgorithmRecord.of(pub) if pub else None,
        location=Location(path=path, line=line),
        evidence=clip(f"X.509 certificate, subject {subject}, expires {not_after.date()}"),
        crypto_functions=["verify"],
        certificate=info,
    )


class CertificateScanner:
    name = "certs"

    def wants(self, source: SourceFile, data: bytes) -> bool:
        lower = source.rel.lower()
        filename = lower.rsplit("/", 1)[-1]
        return (
            any(lower.endswith(ext) for ext in _EXTENSIONS)
            or filename in _NAMES
            or b"-----BEGIN " in data
            or data.startswith((b"ssh-", b"ecdsa-sha2-"))
        )

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        found = 0
        for label, block, offset in pem_blocks(data):
            found += 1
            if found > _MAX_BLOCKS:
                break
            yield from self._pem_block(label, block, source, _line_of(data, offset), ctx)
        if found == 0 and source.rel.lower().endswith((".der", ".cer", ".crt")):
            yield from self._der(data, source, ctx)
        yield from self._ssh_keys(data, source, ctx)

    def _pem_block(
        self, label: str, block: bytes, source: SourceFile, line: int, ctx: ScanContext
    ) -> Iterator[Finding]:
        try:
            if label in _CERT_LABELS:
                cert = x509.load_pem_x509_certificate(block)
                yield self._certificate(cert, source, line, ctx)
            elif label in _PUBLIC_LABELS:
                pub = serialization.load_pem_public_key(block)
                yield self._public_key(pub, source, line, ctx, label)
            elif label in _PRIVATE_LABELS:
                yield self._private_key(label, block, source, line, ctx)
        except (ValueError, TypeError):
            return

    def _der(self, data: bytes, source: SourceFile, ctx: ScanContext) -> Iterator[Finding]:
        try:
            cert = x509.load_der_x509_certificate(data)
        except ValueError:
            return
        yield self._certificate(cert, source, None, ctx)

    def _ssh_keys(self, data: bytes, source: SourceFile, ctx: ScanContext) -> Iterator[Finding]:
        for count, match in enumerate(_SSH_LINE.finditer(data)):
            if count >= _MAX_BLOCKS:
                break
            try:
                pub = serialization.load_ssh_public_key(match.group(1))
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            line = _line_of(data, match.start(1))
            label = match.group(1).split(b" ", 1)[0].decode("ascii")
            yield self._public_key(pub, source, line, ctx, f"SSH {label}", signing=True)

    def _certificate(
        self, cert: x509.Certificate, source: SourceFile, line: int | None, ctx: ScanContext
    ) -> Finding:
        path = ctx.display_path(source.rel)
        return certificate_finding(
            cert, rel=source.rel, path=path, line=line, ctx=ctx, scanner=self.name
        )

    def _public_key(
        self,
        pub: object,
        source: SourceFile,
        line: int,
        ctx: ScanContext,
        label: str,
        *,
        signing: bool = False,
    ) -> Finding:
        path = ctx.display_path(source.rel)
        algo = key_algorithm(pub, signing=signing)
        if algo is None:
            category, severity, reason = (
                Category.QUANTUM_UNSPECIFIED,
                Severity.MEDIUM,
                "public key algorithm not recognised; review manually",
            )
        else:
            category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
        fp = _spki_fingerprint(pub)
        return Finding(
            id=fingerprint("pubkey", source.rel, fp or label),
            rule_id="key-public",
            scanner=self.name,
            category=category,
            severity=severity,
            reason=reason,
            asset_type=AssetType.KEY,
            algorithm=AlgorithmRecord.of(algo) if algo else None,
            location=Location(path=path, line=line),
            evidence=clip(f"{label} ({algo.name if algo else 'unknown algorithm'})"),
            key=KeyInfo(kind="public", fingerprint_sha256=fp),
        )

    def _private_key(
        self, label: str, block: bytes, source: SourceFile, line: int, ctx: ScanContext
    ) -> Finding:
        path = ctx.display_path(source.rel)
        encrypted = label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block
        algo: Algorithm | None = None
        fp: str | None = None
        if not encrypted:
            try:
                key = (
                    serialization.load_ssh_private_key(block, password=None)
                    if label == "OPENSSH PRIVATE KEY"
                    else serialization.load_pem_private_key(block, password=None)
                )
            except TypeError:
                encrypted = True
            except (ValueError, UnsupportedAlgorithm):
                pass
            else:
                algo = key_algorithm(key)
                fp = _spki_fingerprint(key.public_key())
        if algo is None and label in _LABEL_FAMILY:
            algo = Algorithm(FAMILIES[_LABEL_FAMILY[label]])
        state = "encrypted" if encrypted else "unencrypted"
        name = algo.name if algo else "unknown algorithm"
        return Finding(
            id=fingerprint("privkey", source.rel, fp or label),
            rule_id="key-private",
            scanner=self.name,
            category=Category.EXPOSED_PRIVATE_KEY,
            severity=Severity.CRITICAL if not encrypted else Severity.HIGH,
            reason=(
                f"{state} {name} private key in the scanned tree; rotate it and move it to a "
                "secret store"
            ),
            asset_type=AssetType.KEY,
            algorithm=AlgorithmRecord.of(algo) if algo else None,
            location=Location(path=path, line=line),
            evidence=clip(f"{label} ({state}, {name}); key material not recorded"),
            key=KeyInfo(kind="private", encrypted=encrypted, fingerprint_sha256=fp),
        )
