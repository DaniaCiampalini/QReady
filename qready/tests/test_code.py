from __future__ import annotations

from pathlib import Path

import pytest

from qready.core.fs import SourceFile
from qready.core.policy import Policy
from qready.scanners.base import ScanContext
from qready.scanners.code.extract import (
    Lang,
    calls,
    expand,
    javascript_aliases,
    parse,
    python_aliases,
)
from qready.scanners.code.scanner import CodeScanner, language_of
from tests.conftest import FIXTURES, NOW

CTX = ScanContext(Policy(), now=NOW)

EXPECTED = {
    "sample.py": [
        (9, "py-cryptography-rsa-keygen", "RSA-1024", "critical"),
        (10, "py-cryptography-rsa-keygen", "RSA-3072", "high"),
        (11, "py-cryptography-ec-keygen", "EC-P-256", "high"),
        (12, "py-cryptography-edwards", "ECDH-X25519", "high"),
        (13, "py-hashlib-constructor", "SHA-256", "info"),
        (14, "py-hashlib-new", "SHA-1", "critical"),
        (15, "py-hashlib-constructor", "MD5", "critical"),
        (16, "py-pycryptodome-aes", "AES-ECB", "critical"),
        (17, "py-cryptography-hashes", "SHA3-256", "info"),
        (18, "py-cryptography-ciphers", "3DES", "critical"),
    ],
    "Sample.java": [
        (8, "java-getinstance", "AES-ECB", "critical"),
        (9, "java-getinstance", "AES-256-GCM", "info"),
        (10, "java-signature-getinstance", "RSA with SHA-256", "medium"),
        (11, "java-getinstance", "EC", "high"),
        (12, "java-ecgenparameterspec", "EC-P-384", "high"),
        (13, "java-getinstance", "SHA-1", "critical"),
        (14, "java-secretkeyspec", "3DES", "critical"),
        (15, "java-keyagreement-getinstance", "ECDH-X25519", "high"),
    ],
    "main.go": [
        (14, "go-rsa-keygen", "RSA-2048", "high"),
        (15, "go-ecdsa", "ECDSA-P-521", "medium"),
        (16, "go-hash-packages", "MD5", "critical"),
        (17, "go-ecdh", "ECDH-X25519", "high"),
        (18, "go-mlkem768", "ML-KEM-768", "info"),
    ],
    "legacy.c": [
        (5, "c-rsa-keygen", "RSA-2048", "high"),
        (6, "c-pkey-quick-keygen", "RSA-4096", "high"),
        (7, "c-ec-curve", "EC-P-256", "high"),
        (8, "c-evp-algorithms", "3DES", "critical"),
        (9, "c-evp-algorithms", "SHA-1", "critical"),
        (10, "c-pkey-by-name", "ML-KEM-768", "info"),
    ],
    "app.js": [
        (4, "js-create-hash", "MD5", "critical"),
        (5, "js-cipheriv", "AES-128-CBC", "low"),
        (6, "js-generate-keypair", "RSA-2048", "high"),
        (7, "js-generate-keypair", "EC-P-256", "high"),
        (9, "js-webcrypto", "AES-256-GCM", "info"),
    ],
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_findings(name: str) -> None:
    path = FIXTURES / "code" / name
    data = path.read_bytes()
    src = SourceFile(name, path, len(data))
    scanner = CodeScanner()
    assert scanner.wants(src, data)
    got = [
        (f.location.line, f.rule_id, f.algorithm.name, f.severity.value)
        for f in scanner.scan(src, data, CTX)
        if f.algorithm is not None
    ]
    assert got == EXPECTED[name]


def test_findings_carry_columns_and_evidence() -> None:
    data = b"import hashlib\nx =   hashlib.md5(b'a')\n"
    src = SourceFile("x.py", Path("x.py"), len(data))
    (f,) = list(CodeScanner().scan(src, data, CTX))
    assert (f.location.line, f.location.column) == (2, 7)
    assert f.evidence == "hashlib.md5(b'a')"


def test_language_detection() -> None:
    assert language_of("a/b.PY") is Lang.PYTHON
    assert language_of("x.ts") is None
    src = SourceFile("bin.py", Path("bin.py"), 4)
    assert not CodeScanner().wants(src, b"\x00\x01")


def test_python_aliases() -> None:
    root = parse(
        b"import hashlib as h\nimport os.path\nfrom Crypto.Cipher import AES as A, DES\n"
        b"from . import local\n",
        Lang.PYTHON,
    )
    aliases = python_aliases(root)
    assert aliases == {"h": "hashlib", "A": "Crypto.Cipher.AES", "DES": "Crypto.Cipher.DES"}
    assert expand("h.md5", aliases) == "hashlib.md5"
    assert expand("A.new", aliases) == "Crypto.Cipher.AES.new"
    assert expand("other.f", aliases) == "other.f"
    assert expand("new X", aliases) == "new X"


def test_javascript_aliases() -> None:
    src = (
        "const c = require('crypto');\n"
        'const { createHash, createHmac: mac } = require("node:crypto");\n'
        "import * as nc from 'crypto';\n"
        "import { randomBytes as rb } from 'node:crypto';\n"
    )
    assert javascript_aliases(src) == {
        "c": "crypto",
        "nc": "crypto",
        "createHash": "crypto.createHash",
        "mac": "crypto.createHmac",
        "rb": "crypto.randomBytes",
    }


def test_literal_parsing() -> None:
    py = list(calls(parse(b"f('a', 0x10, 1_024, f'{x}', b'raw', k=2)", Lang.PYTHON), Lang.PYTHON))
    (call,) = py
    assert [a.string for a in call.args] == ["a", None, None, None, "raw"]
    assert [a.integer for a in call.args] == [None, 16, 1024, None, None]
    assert call.kwargs["k"].integer == 2
    c = list(calls(parse(b'void f(){ g((size_t)2048, 42UL, "s"); }', Lang.C), Lang.C))
    assert [a.integer for a in c[0].args] == [2048, 42, None]
    assert c[0].args[2].string == "s"


def test_deeply_nested_input_does_not_crash() -> None:
    data = b"x = " + b"(" * 3000 + b"1" + b")" * 3000 + b"\nimport hashlib\nhashlib.md5()\n"
    src = SourceFile("deep.py", Path("deep.py"), len(data))
    found = list(CodeScanner().scan(src, data, CTX))
    assert [f.algorithm.name for f in found if f.algorithm] == ["MD5"]


def test_declared_non_security_use_is_downgraded() -> None:
    data = (
        b"import hashlib\n"
        b"hashlib.md5(b'x', usedforsecurity=False)\n"
        b"hashlib.new('sha1', usedforsecurity=False)\n"
        b"hashlib.md5(b'y', usedforsecurity=True)\n"
    )
    src = SourceFile("c.py", Path("c.py"), len(data))
    found = list(CodeScanner().scan(src, data, CTX))
    assert [f.severity.value for f in found] == ["low", "low", "critical"]
    assert "declared not for security use" in found[0].reason
