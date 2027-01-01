from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from qready.core.fs import SourceFile
from qready.core.models import AssetType, Category, Severity
from qready.core.policy import Policy
from qready.scanners.base import ScanContext
from qready.scanners.certs import CertificateScanner
from tests.conftest import FIXTURES, NOW, make_cert, pem

CTX = ScanContext(Policy(), now=NOW)


def _scan(name: str, data: bytes) -> list:  # type: ignore[type-arg]
    src = SourceFile(name, Path(name), len(data))
    scanner = CertificateScanner()
    assert scanner.wants(src, data)
    return list(scanner.scan(src, data, CTX))


def test_rsa_certificate(rsa_key: rsa.RSAPrivateKey) -> None:
    data = b"junk\n" + pem(make_cert(rsa_key, days=365))
    (f,) = _scan("tls/server.pem", data)
    assert f.asset_type is AssetType.CERTIFICATE
    assert f.category is Category.QUANTUM_SIGNATURE
    assert f.severity is Severity.MEDIUM
    assert f.location.line == 2
    assert f.certificate is not None
    assert f.certificate.public_key_algorithm is not None
    assert f.certificate.public_key_algorithm.name == "RSA-2048"
    assert f.certificate.signature_algorithm is not None
    assert f.certificate.signature_algorithm.name == "RSA with SHA-256"
    assert "ML-DSA" in f.reason


def test_long_lived_and_sha1_certificates(rsa_key: rsa.RSAPrivateKey) -> None:
    (long_lived,) = _scan("a.crt", pem(make_cert(rsa_key, days=365 * 20)))
    assert long_lived.severity is Severity.HIGH
    legacy = (FIXTURES / "certs" / "legacy-sha1.crt").read_bytes()
    (sha1,) = _scan("b.crt", legacy)
    assert sha1.severity is Severity.CRITICAL
    assert sha1.category is Category.CLASSICALLY_BROKEN


def test_ec_and_ed25519_certificates(ec_key: ec.EllipticCurvePrivateKey) -> None:
    (f,) = _scan("ec.pem", pem(make_cert(ec_key)))
    assert f.algorithm is not None
    assert f.algorithm.name == "ECDSA-P-384"
    (g,) = _scan("ed.pem", pem(make_cert(ed25519.Ed25519PrivateKey.generate())))
    assert g.algorithm is not None
    assert g.algorithm.family == "EdDSA"


def test_der_certificate(rsa_key: rsa.RSAPrivateKey) -> None:
    der = make_cert(rsa_key).public_bytes(serialization.Encoding.DER)
    (f,) = _scan("cert.der", der)
    assert f.location.line is None
    assert f.certificate is not None


def test_public_and_ssh_keys(
    rsa_key: rsa.RSAPrivateKey, ec_key: ec.EllipticCurvePrivateKey
) -> None:
    spki = rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (f,) = _scan("pub.pem", spki)
    assert f.asset_type is AssetType.KEY
    assert f.key is not None
    assert f.key.kind == "public"
    assert f.key.fingerprint_sha256
    assert len(f.key.fingerprint_sha256) == 64

    ssh_rsa = rsa_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    ssh_ec = ec_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    data = b'command="x",no-pty ' + ssh_rsa + b" user@host\n# comment\n" + ssh_ec + b"\n"
    found = _scan("authorized_keys", data)
    assert [x.algorithm.name for x in found] == ["RSA-2048", "ECDSA-P-384"]
    assert [x.location.line for x in found] == [1, 3]
    assert all(x.algorithm.primitive == "signature" for x in found)


def test_private_keys_are_reported_without_material(rsa_key: rsa.RSAPrivateKey) -> None:
    plain = rsa_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    (f,) = _scan("deploy/key.pem", plain)
    assert f.category is Category.EXPOSED_PRIVATE_KEY
    assert f.severity is Severity.CRITICAL
    assert f.key is not None
    assert not f.key.encrypted
    dumped = f.model_dump_json()
    body = b"".join(plain.splitlines()[1:-1]).decode()
    assert body[:40] not in dumped

    locked = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    )
    (g,) = _scan("locked.pem", locked)
    assert g.key is not None
    assert g.key.encrypted
    assert g.severity is Severity.HIGH

    openssh = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    (h,) = _scan("id_ed25519", openssh)
    assert h.algorithm is not None
    assert h.algorithm.family == "EdDSA"


def test_malformed_blocks_are_ignored() -> None:
    data = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    assert _scan("bad.pem", data) == []
    src = SourceFile("notes.txt", Path("notes.txt"), 5)
    assert not CertificateScanner().wants(src, b"hello")


def test_post_quantum_certificate_is_inventory_only() -> None:
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = mldsa.MLDSA65PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=30))
        .sign(key, None)
    )
    (f,) = _scan("pq.pem", pem(cert))
    assert f.severity is Severity.INFO
    assert f.certificate is not None
    assert f.certificate.signature_algorithm is not None
    assert f.certificate.signature_algorithm.name == "ML-DSA-65"


def test_unmatched_pem_markers_cost_linear_time() -> None:
    import time

    data = b"-----BEGIN CERTIFICATE-----\n" * 180_000
    start = time.perf_counter()
    assert _scan("evil.pem", data) == []
    assert time.perf_counter() - start < 5


def test_pem_pairing_skips_mismatched_labels(rsa_key: rsa.RSAPrivateKey) -> None:
    from qready.scanners.certs import pem_blocks

    good = pem(make_cert(rsa_key))
    data = b"-----BEGIN PUBLIC KEY-----\nAAAA\n" + good + b"-----END PRIVATE KEY-----\n"
    blocks = list(pem_blocks(data))
    assert [label for label, _, _ in blocks] == ["CERTIFICATE"]
    assert blocks[0][1] == good.strip()
