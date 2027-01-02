from __future__ import annotations

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12

from qready.core.fs import SourceFile
from qready.core.models import Category, Finding, Severity
from qready.core.policy import Config
from qready.scanners.base import ScanContext
from qready.scanners.certs import CertificateScanner
from qready.scanners.keystore import (
    JCEKS_MAGIC,
    JKS_MAGIC,
    MAX_ITERATIONS,
    KeystoreError,
    KeystoreScanner,
    max_iterations,
    open_pkcs12,
    parse_jks,
)
from tests.conftest import NOW, make_cert

FIXTURES = Path(__file__).parent / "fixtures"
CTX = ScanContext(policy=Config().policy, now=NOW)


def scan(rel: str, data: bytes) -> list[Finding]:
    scanner = KeystoreScanner()
    source = SourceFile(rel=rel, path=Path(rel), size=len(data))
    assert scanner.wants(source, data)
    return list(scanner.scan(source, data, CTX))


def _utf(text: str) -> bytes:
    raw = text.encode()
    return len(raw).to_bytes(2, "big") + raw


def _cert_entry(der: bytes, version: int = 2) -> bytes:
    kind = _utf("X.509") if version == 2 else b""
    return kind + len(der).to_bytes(4, "big") + der


def jks(entries: list[bytes], magic: int = JKS_MAGIC, version: int = 2) -> bytes:
    head = magic.to_bytes(4, "big") + version.to_bytes(4, "big")
    body = len(entries).to_bytes(4, "big") + b"".join(entries)
    return head + body + b"\x00" * 20


def private_entry(alias: str, chain: list[bytes]) -> bytes:
    key = b"\x01" * 48
    certs = b"".join(_cert_entry(der) for der in chain)
    return (
        (1).to_bytes(4, "big")
        + _utf(alias)
        + b"\x00" * 8
        + len(key).to_bytes(4, "big")
        + key
        + len(chain).to_bytes(4, "big")
        + certs
    )


def trusted_entry(alias: str, der: bytes, version: int = 2) -> bytes:
    return (2).to_bytes(4, "big") + _utf(alias) + b"\x00" * 8 + _cert_entry(der, version)


HEAD = JKS_MAGIC.to_bytes(4, "big") + (2).to_bytes(4, "big")
TAG2 = (2).to_bytes(4, "big")


def _der(cn: str) -> bytes:
    cert = make_cert(ec.generate_private_key(ec.SECP256R1()), cn=cn, days=30)
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("name", ["truststore.jks", "truststore.jceks"])
def test_keytool_stores(name: str) -> None:
    (finding,) = scan(name, (FIXTURES / "keystores" / name).read_bytes())
    assert finding.location.path == f"{name}#legacy-ca"
    assert finding.scanner == "keystore"
    assert finding.category is Category.CLASSICALLY_BROKEN


def test_private_key_chain_and_version_one() -> None:
    data = jks([private_entry("web", [_der("leaf.test"), _der("ca.test")])])
    found = scan("app.keystore", data)
    assert [f.location.path for f in found] == [
        "app.keystore#web",
        "app.keystore#web/1",
        "app.keystore#web",
    ]
    key = found[-1]
    assert key.rule_id == "key-private"
    assert key.severity is Severity.HIGH
    assert key.key is not None
    assert key.key.encrypted
    v1 = jks([trusted_entry("old", _der("old.test"), version=1)], version=1)
    assert [e.alias for e in parse_jks(v1).entries] == ["old"]


def test_jceks_secret_key_stops_reading() -> None:
    secret = (3).to_bytes(4, "big") + _utf("aes") + b"\x00" * 8 + b"\xac\xed serialized"
    after = trusted_entry("late", _der("late.test"))
    data = jks([trusted_entry("ca", _der("ca.test")), secret, after], magic=JCEKS_MAGIC)
    store = parse_jks(data)
    kinds = [(e.alias, e.kind) for e in store.entries]
    assert kinds == [("ca", "trusted certificate"), ("aes", "secret key")]
    assert store.unread == 1
    found = scan("app.jceks", data)
    assert [f.rule_id for f in found][-1] == "keystore-partial"
    assert "1 entry after the secret key" in found[-1].reason


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\x00\x01\x02\x03" + b"\x00" * 8, "not a JKS"),
        (JKS_MAGIC.to_bytes(4, "big") + (7).to_bytes(4, "big") + b"\x00" * 4, "version"),
        (HEAD + (10**6).to_bytes(4, "big"), "too many"),
        (jks([trusted_entry("ca", b"")])[:-30], "truncated"),
        (jks([(9).to_bytes(4, "big") + _utf("x") + b"\x00" * 8]), "unknown"),
        (jks([TAG2 + _utf("x") + b"\x00" * 8 + _utf("PGP") + b"\x00" * 4]), "type"),
    ],
)
def test_malformed_stores(data: bytes, message: str) -> None:
    with pytest.raises(KeystoreError, match=message):
        parse_jks(data)


def test_long_chain_is_refused() -> None:
    entry = (1).to_bytes(4, "big") + _utf("k") + b"\x00" * 8 + b"\x00" * 4 + (65).to_bytes(4, "big")
    with pytest.raises(KeystoreError, match="chain"):
        parse_jks(jks([entry]))


def test_unparseable_certificate_is_skipped() -> None:
    assert scan("x.jks", jks([trusted_entry("junk", b"not a certificate")])) == []


def test_open_pkcs12_without_password() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(key, cn="p12.test", days=30)
    extra = x509.load_der_x509_certificate(_der("extra.test"))
    data = pkcs12.serialize_key_and_certificates(
        b"a", key, cert, [extra], serialization.NoEncryption()
    )
    found = scan("bundle.p12", data)
    paths = [f.location.path for f in found]
    assert paths == ["bundle.p12#a", "bundle.p12#cert1", "bundle.p12#key"]
    key = found[-1]
    assert key.category is Category.EXPOSED_PRIVATE_KEY
    assert key.severity is Severity.CRITICAL
    assert key.algorithm is not None
    assert key.algorithm.name == "EC-P-256"


def test_locked_pkcs12() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(key, cn="locked.test", days=30)
    data = pkcs12.serialize_key_and_certificates(
        b"a", key, cert, None, serialization.BestAvailableEncryption(b"secret")
    )
    (finding,) = scan("server.pfx", data)
    assert finding.rule_id == "keystore-locked"
    assert finding.category is Category.QUANTUM_UNSPECIFIED


def test_wants() -> None:
    scanner = KeystoreScanner()
    assert scanner.wants(SourceFile(rel="cacerts", path=Path("cacerts"), size=4), jks([]))
    assert not scanner.wants(SourceFile(rel="a.txt", path=Path("a.txt"), size=3), b"abc")


def test_self_signed_root_signature_is_not_rated() -> None:
    data = (FIXTURES / "certs" / "sha1-root.crt").read_bytes()
    source = SourceFile(rel="root.crt", path=Path("root.crt"), size=len(data))
    (finding,) = CertificateScanner().scan(source, data, CTX)
    assert finding.category is Category.QUANTUM_SIGNATURE
    assert finding.certificate is not None
    assert finding.certificate.signature_algorithm is not None
    assert finding.certificate.signature_algorithm.name == "RSA with SHA-1"


def test_pkcs12_iteration_bomb_is_refused_quickly() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(key, cn="bomb.test", days=30)
    fmt = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
        .build(b"x")
    )
    data = pkcs12.serialize_key_and_certificates(b"b", key, cert, None, fmt)
    assert max_iterations(data) == 50000
    #same length integer, so the DER stays valid
    bomb = data.replace(b"\x02\x03\x00\xc3\x50", b"\x02\x03\x7f\xff\xff")
    assert max_iterations(bomb) > MAX_ITERATIONS
    with pytest.raises(KeystoreError, match="iteration count 8388607"):
        open_pkcs12(bomb)
    (note,) = scan("bomb.p12", bomb)
    assert note.rule_id == "keystore-unread"
    assert "8,388,607 iterations" in note.reason


def test_files_that_are_not_pkcs12_are_skipped() -> None:
    kickstart = b"lang en_US\nkeyboard us\nrootpw --lock\n"
    assert scan("centos.ks", kickstart) == []
    assert scan("bundle.truststore", b"-----BEGIN CERTIFICATE-----\nMIIB\n") == []


def test_alias_control_characters_are_replaced() -> None:
    alias = "x\x1b[2J\n[CRITICAL] fake" + "a" * 400
    (entry,) = parse_jks(jks([trusted_entry(alias, _der("ca.test"))])).entries
    assert entry.alias.startswith("x?[2J?[CRITICAL] fake")
    assert len(entry.alias) == 200
    assert all(c.isprintable() for c in entry.alias)


def test_repeated_ca_is_reported_once() -> None:
    ca = _der("ca.test")
    data = jks(
        [
            private_entry("leaf", [_der("leaf.test"), ca]),
            trusted_entry("trusted-ca", ca),
        ]
    )
    paths = [f.location.path for f in scan("a.jks", data) if f.rule_id != "key-private"]
    assert paths == ["a.jks#leaf", "a.jks#leaf/1"]


def test_jdk_cacerts_without_extension_is_claimed() -> None:
    scanner = KeystoreScanner()
    for name in ("jdk/lib/security/cacerts", "jre/lib/security/jssecacerts"):
        assert scanner.wants(SourceFile(rel=name, path=Path(name), size=4), b"0\x82")


def test_odd_self_issued_certificate_does_not_abort_the_store() -> None:
    odd = (FIXTURES / "certs" / "pss-no-params.der").read_bytes()
    data = jks([trusted_entry("odd", odd), trusted_entry("ca", _der("ca.test"))])
    found = scan("mixed.jks", data)
    assert "mixed.jks#ca" in [f.location.path for f in found]
