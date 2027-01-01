from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from qready.core.catalog import QuantumStatus, normalize_mode, resolve

BROKEN = QuantumStatus.CLASSICALLY_BROKEN
VULN = QuantumStatus.QUANTUM_VULNERABLE
WEAK = QuantumStatus.QUANTUM_WEAKENED
SAFE = QuantumStatus.QUANTUM_RESISTANT
UNKNOWN = QuantumStatus.UNKNOWN


@pytest.mark.parametrize(
    ("text", "name", "primitive", "status", "classical", "nist"),
    [
        ("RSA", "RSA", "pke", VULN, None, 0),
        ("rsa-2048", "RSA-2048", "pke", VULN, 112, 0),
        ("RSA-1024", "RSA-1024", "pke", BROKEN, 80, 0),
        ("SHA256withRSA", "RSA with SHA-256", "signature", VULN, None, 0),
        ("SHA1withRSA", "RSA with SHA-1", "signature", BROKEN, None, 0),
        ("sha256WithRSAEncryption", "RSA with SHA-256", "signature", VULN, None, 0),
        ("ecdsa-with-SHA384", "ECDSA with SHA-384", "signature", VULN, None, 0),
        ("RSASSA-PKCS1-v1_5", "RSA", "signature", VULN, None, 0),
        ("AES/ECB/PKCS5Padding", "AES-ECB", "block-cipher", BROKEN, None, 0),
        ("aes-128-cbc", "AES-128-CBC", "block-cipher", WEAK, 128, 1),
        ("AES_256/GCM/NoPadding", "AES-256-GCM", "block-cipher", SAFE, 256, 5),
        ("aes", "AES", "block-cipher", UNKNOWN, None, None),
        ("DESede/CBC/PKCS5Padding", "3DES-CBC", "block-cipher", BROKEN, 112, 0),
        ("des-cbc", "DES-CBC", "block-cipher", BROKEN, 56, 0),
        ("rc4", "RC4", "stream-cipher", BROKEN, None, 0),
        ("md5", "MD5", "hash", BROKEN, None, 0),
        ("SHA-1", "SHA-1", "hash", BROKEN, None, 0),
        ("sha-256", "SHA-256", "hash", SAFE, 128, 2),
        ("SHA-512/256", "SHA-512/256", "hash", SAFE, 128, 2),
        ("sha3-384", "SHA3-384", "hash", SAFE, 192, 4),
        ("HmacSHA256", "HMAC-SHA-256", "mac", SAFE, None, None),
        ("HmacMD5", "MD5", "hash", BROKEN, None, 0),
        ("prime256v1", "EC-P-256", "other", VULN, 128, 0),
        ("elliptic.P384()", "EC-P-384", "other", VULN, 192, 0),
        ("NID_X9_62_prime256v1", "EC-P-256", "other", VULN, 128, 0),
        ("EVP_PKEY_RSA", "RSA", "pke", VULN, None, 0),
        ("x25519", "ECDH-X25519", "key-agree", VULN, 128, 0),
        ("Ed25519", "EdDSA-Ed25519", "signature", VULN, 128, 0),
        ("DiffieHellman", "DH", "key-agree", VULN, None, 0),
        ("ffdhe3072", "DH-3072", "key-agree", VULN, 128, 0),
        ("ML-KEM-768", "ML-KEM-768", "kem", SAFE, None, 3),
        ("kyber1024", "ML-KEM-1024", "kem", SAFE, None, 5),
        ("ML-DSA-87", "ML-DSA-87", "signature", SAFE, None, 5),
        ("dilithium2", "ML-DSA-44", "signature", SAFE, None, 2),
        ("SLH-DSA-SHA2-192s", "SLH-DSA-sha2-192s", "signature", SAFE, None, 3),
        ("X25519MLKEM768", "X25519MLKEM768", "kem", SAFE, None, 3),
        ("mlkem768x25519-sha256", "X25519MLKEM768", "kem", SAFE, None, 3),
        ("SecP256r1MLKEM768", "SecP256r1MLKEM768", "kem", SAFE, None, 3),
        ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "kem", SAFE, None, 5),
        ("sntrup761x25519-sha512@openssh.com", "sntrup761x25519", "kem", SAFE, None, None),
        ("chacha20-poly1305", "ChaCha20-Poly1305", "ae", SAFE, 256, 5),
        ("PBKDF2WithHmacSHA256", "PBKDF2", "kdf", SAFE, None, None),
    ],
)
def test_resolve(
    text: str,
    name: str,
    primitive: str,
    status: QuantumStatus,
    classical: int | None,
    nist: int | None,
) -> None:
    algo = resolve(text)
    assert algo is not None, text
    assert algo.name == name
    assert algo.primitive.value == primitive
    assert algo.status is status
    assert algo.classical_security == classical
    assert algo.nist_quantum_level == nist


@pytest.mark.parametrize("text", ["", "banana", "x" * 81, "1.2.840.113549", "aes-999"])
def test_unknown_names(text: str) -> None:
    assert resolve(text) is None


def test_replacement_depends_on_use() -> None:
    sig = resolve("SHA256withECDSA")
    kex = resolve("ECDH")
    generic = resolve("RSA")
    ecb = resolve("AES/ECB/NoPadding")
    assert sig is not None
    assert "ML-DSA" in sig.replacement
    assert kex is not None
    assert kex.replacement.startswith("ML-KEM")
    assert generic is not None
    assert "ML-KEM" in generic.replacement
    assert "ML-DSA" in generic.replacement
    assert ecb is not None
    assert "GCM" in ecb.replacement
    oaep = resolve("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    assert oaep is not None
    assert oaep.replacement.startswith("ML-KEM")
    assert oaep.padding == "OAEPWithSHA-256AndMGF1Padding"


@pytest.mark.parametrize(
    ("text", "mode"), [("AES.MODE_ECB", "ecb"), ("modes.CBC()", "cbc"), ("GCM", "gcm"), ("x", None)]
)
def test_normalize_mode(text: str, mode: str | None) -> None:
    assert normalize_mode(text) == mode


@given(st.text(max_size=120))
def test_resolve_never_raises(text: str) -> None:
    algo = resolve(text)
    if algo is not None:
        assert algo.name
        assert algo.status in QuantumStatus
