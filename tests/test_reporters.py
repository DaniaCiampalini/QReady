from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from qready.app.scan import ScanResult, scan_path
from qready.core.models import Severity
from qready.core.policy import Config
from qready.reporters.cbom import to_cbom
from qready.reporters.sarif import to_sarif
from qready.reporters.text import to_json, to_text
from tests.conftest import FIXTURES, NOW, make_cert, pem


@pytest.fixture
def result(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> ScanResult:
    shutil.copytree(FIXTURES / "code", tmp_path / "src")
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "server.crt").write_bytes(pem(make_cert(rsa_key, days=365 * 15)))
    (tmp_path / "tls" / "legacy.crt").write_bytes(
        (FIXTURES / "certs" / "legacy-sha1.crt").read_bytes()
    )
    (tmp_path / "tls" / "server.key").write_bytes(
        rsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    (tmp_path / "tls" / "id_ed.pub").write_bytes(
        rsa_key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
    )
    return scan_path(tmp_path, Config(), now=NOW)


def test_cbom_is_valid_cyclonedx_1_6(result: ScanResult) -> None:
    bom = to_cbom(result)
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert error is None, error
    kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
    assert kinds == {"algorithm", "certificate", "related-crypto-material"}
    refs = {c["bom-ref"] for c in bom["components"]}
    for comp in bom["components"]:
        props = comp["cryptoProperties"].get("certificateProperties", {})
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            if key in props:
                assert props[key] in refs
        rcm = comp["cryptoProperties"].get("relatedCryptoMaterialProperties", {})
        if "algorithmRef" in rcm:
            assert rcm["algorithmRef"] in refs


def test_cbom_records_occurrences(result: ScanResult) -> None:
    bom = to_cbom(result)
    md5 = next(c for c in bom["components"] if c["name"] == "MD5")
    paths = {o["location"] for o in md5["evidence"]["occurrences"]}
    assert paths == {"src/sample.py", "src/main.go", "src/app.js"}
    alg = md5["cryptoProperties"]["algorithmProperties"]
    assert alg["primitive"] == "hash"
    assert alg["nistQuantumSecurityLevel"] == 0
    assert {"name": "qready:severity", "value": "critical"} in md5["properties"]


def test_sarif_structure(result: ScanResult) -> None:
    log = to_sarif(result)
    run = log["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(rule_ids)
    assert "QR100" not in rule_ids
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert res["partialFingerprints"]["qready/v1"]
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri
        assert not uri.startswith("/")
    info = to_sarif(result, include_info=True)
    assert "QR100" in [r["id"] for r in info["runs"][0]["tool"]["driver"]["rules"]]


@pytest.mark.skipif(
    not os.environ.get("QREADY_SARIF_SCHEMA"), reason="set QREADY_SARIF_SCHEMA to the OASIS schema"
)
def test_sarif_matches_oasis_schema(result: ScanResult) -> None:
    import jsonschema

    schema = json.loads(Path(os.environ["QREADY_SARIF_SCHEMA"]).read_text(encoding="utf-8"))
    jsonschema.Draft4Validator(schema).validate(to_sarif(result, include_info=True))


def test_json_and_text(result: ScanResult) -> None:
    data = to_json(result)
    assert data["summary"]["critical"] == result.counts()[Severity.CRITICAL]
    assert len(data["findings"]) == len(result.findings)
    json.dumps(data)
    text = to_text(result)
    assert text.splitlines()[0].startswith("qready ")
    assert "[CRITICAL] QR006 tls/server.key:1" in text
    assert "QR100" not in text
    assert "QR100" in to_text(result, include_info=True)
