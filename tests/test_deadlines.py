from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from cryptography import x509
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner

from qready.app.history import StoredScan
from qready.app.plan import build_plan
from qready.app.scan import scan_path
from qready.cli import app
from qready.core.catalog import FAMILIES, Algorithm, resolve
from qready.core.deadlines import Profile, deadline_for
from qready.core.models import (
    AlgorithmRecord,
    AssetType,
    Category,
    Finding,
    Location,
    Severity,
)
from qready.core.policy import Config, ConfigError, load_config
from qready.reporters.cbom import to_cbom
from qready.reporters.plan import to_html, to_markdown
from qready.reporters.sarif import to_sarif
from qready.reporters.text import to_json, to_text
from qready.scanners.certs import _signature_algorithm
from tests.conftest import FIXTURES, NOW

runner = CliRunner()
TODAY = NOW.date()


def finding(
    algo: Algorithm | None,
    category: Category,
    *,
    scanner: str = "code",
    rule: str = "code-call",
) -> Finding:
    return Finding(
        id=f"{scanner}-{rule}-{algo.name if algo else 'none'}",
        rule_id=rule,
        scanner=scanner,
        category=category,
        severity=Severity.MEDIUM,
        reason="test",
        asset_type=AssetType.ALGORITHM,
        algorithm=AlgorithmRecord.of(algo) if algo else None,
        location=Location(path="x.py", line=1),
        evidence="x",
    )


def resolve_or_fail(name: str) -> Algorithm:
    algo = resolve(name)
    assert algo is not None, name
    return algo


RSA = Algorithm(FAMILIES["RSA"], key_size=3072)
ECDH = Algorithm(FAMILIES["ECDH"], curve="X25519")
SHA1 = Algorithm(FAMILIES["SHA-1"])
MLKEM768 = Algorithm(FAMILIES["ML-KEM"], variant="768")
MLKEM1024 = Algorithm(FAMILIES["ML-KEM"], variant="1024")
AES128 = Algorithm(FAMILIES["AES"], key_size=128)


def test_nist_dates_and_stages() -> None:
    rsa_due = deadline_for(finding(RSA, Category.QUANTUM_SIGNATURE), Profile.NIST, TODAY)
    assert rsa_due is not None
    assert rsa_due.migrate_by == date(2032, 12, 31)
    assert rsa_due.stage.startswith("acceptable through 2028")
    assert "30 December 2026" in rsa_due.source
    curve = deadline_for(finding(ECDH, Category.QUANTUM_KEY_ESTABLISHMENT), Profile.NIST, TODAY)
    assert curve is not None
    assert curve.migrate_by == date(2027, 12, 31)
    assert curve.stage.startswith("curves under 384 bits are deprecated now")
    p384 = Algorithm(FAMILIES["ECDSA"], curve="P-384", hash="SHA-384")
    big = deadline_for(finding(p384, Category.QUANTUM_SIGNATURE), Profile.NIST, TODAY)
    assert big is not None
    assert big.migrate_by == date(2032, 12, 31)
    unknown = Algorithm(FAMILIES["ECDSA"])
    guess = deadline_for(finding(unknown, Category.QUANTUM_SIGNATURE), Profile.NIST, TODAY)
    assert guess is not None
    assert guess.migrate_by == date(2027, 12, 31)
    assert guess.stage.startswith("curve not determined")
    dsa = Algorithm(FAMILIES["DSA"], key_size=2048, hash="SHA-256")
    gone = deadline_for(finding(dsa, Category.QUANTUM_SIGNATURE), Profile.NIST, TODAY)
    assert gone is not None
    assert gone.migrate_by == TODAY
    assert gone.stage == "DSA is disallowed"
    later = deadline_for(finding(RSA, Category.QUANTUM_SIGNATURE), Profile.NIST, date(2030, 1, 1))
    assert later is not None
    assert later.stage == "deprecated; disallowed after 2032"
    past = deadline_for(finding(ECDH, Category.QUANTUM_KEY_ESTABLISHMENT), Profile.NIST,
                        date(2028, 6, 1))
    assert past is not None
    assert past.overdue
    assert "disallowed since 2028" in past.stage


def test_ir8547_profile_keeps_the_superseded_dates() -> None:
    f = finding(RSA, Category.QUANTUM_SIGNATURE)
    now = deadline_for(f, Profile.NIST_IR8547, TODAY)
    assert now is not None
    assert now.migrate_by == date(2035, 12, 31)
    assert "superseded" in now.source
    gone = deadline_for(f, Profile.NIST_IR8547, date(2036, 1, 1))
    assert gone is not None
    assert gone.overdue
    assert gone.stage == "disallowed since 2036"


def test_private_keys_are_due_now() -> None:
    f = finding(RSA, Category.EXPOSED_PRIVATE_KEY)
    for profile in (Profile.NIST, Profile.CNSA2, Profile.EU):
        d = deadline_for(f, profile, TODAY)
        assert d is not None
        assert d.migrate_by == TODAY
        assert d.stage.startswith("private key in the tree")


def test_broken_is_due_now_in_every_profile() -> None:
    f = finding(SHA1, Category.CLASSICALLY_BROKEN)
    for profile in (Profile.NIST, Profile.CNSA2, Profile.EU, Profile.EU_HIGH_RISK):
        d = deadline_for(f, profile, TODAY)
        assert d is not None
        assert d.migrate_by == TODAY
        assert d.stage == "insecure today"


def test_no_date_for_symmetric_resistant_or_unknown_under_nist() -> None:
    assert deadline_for(finding(AES128, Category.SYMMETRIC_REVIEW), Profile.NIST, TODAY) is None
    assert deadline_for(finding(MLKEM768, Category.INVENTORY), Profile.NIST, TODAY) is None
    assert deadline_for(finding(None, Category.QUANTUM_UNSPECIFIED), Profile.NIST, TODAY) is None
    assert deadline_for(finding(RSA, Category.QUANTUM_SIGNATURE), Profile.NONE, TODAY) is None


def test_cnsa2() -> None:
    web = finding(ECDH, Category.QUANTUM_KEY_ESTABLISHMENT, scanner="tls", rule="tls-kex")
    web = web.model_copy(update={"location": Location(path="tls://www.example.test:443")})
    d = deadline_for(web, Profile.CNSA2, TODAY)
    assert d is not None
    assert d.migrate_by == date(2033, 1, 1)
    mail = web.model_copy(update={"location": Location(path="smtp://mx.example.test:25")})
    general = deadline_for(mail, Profile.CNSA2, TODAY)
    assert general is not None
    assert general.migrate_by == date(2031, 12, 31)
    code = deadline_for(finding(ECDH, Category.QUANTUM_KEY_ESTABLISHMENT), Profile.CNSA2, TODAY)
    assert code is not None
    assert code.migrate_by == date(2031, 12, 31)
    below = deadline_for(finding(MLKEM768, Category.INVENTORY), Profile.CNSA2, TODAY)
    assert below is not None
    assert "below the CNSA 2.0 parameters" in below.stage
    assert deadline_for(finding(MLKEM1024, Category.INVENTORY), Profile.CNSA2, TODAY) is None
    slh = Algorithm(FAMILIES["SLH-DSA"], variant="SHA2-256s")
    slh_due = deadline_for(finding(slh, Category.INVENTORY), Profile.CNSA2, TODAY)
    assert slh_due is not None
    assert "not part of CNSA 2.0" in slh_due.stage
    aes = deadline_for(finding(AES128, Category.SYMMETRIC_REVIEW), Profile.CNSA2, TODAY)
    assert aes is not None
    assert aes.stage == "CNSA 2.0 requires AES-256"
    for algo, words in [
        (Algorithm(FAMILIES["AES"]), "key size not determined"),
        (resolve_or_fail("sha256"), "requires SHA-384 or SHA-512"),
        (resolve_or_fail("hmac-sha256"), "requires SHA-384 or SHA-512"),
        (resolve_or_fail("sha3-256"), "only inside hardware"),
        (resolve_or_fail("blake2b"), "not part of CNSA 2.0"),
        (resolve_or_fail("chacha20-poly1305"), "only AES-256"),
        (resolve_or_fail("sntrup761x25519-sha512"), "not part of CNSA 2.0"),
    ]:
        due = deadline_for(finding(algo, Category.INVENTORY), Profile.CNSA2, TODAY)
        assert due is not None, algo.name
        assert words in due.stage
    for ok in ("sha384", "sha512", "hmac-sha512"):
        assert deadline_for(finding(resolve_or_fail(ok), Category.INVENTORY), Profile.CNSA2,
                            TODAY) is None


def test_eu() -> None:
    f = finding(RSA, Category.QUANTUM_SIGNATURE)
    eu = deadline_for(f, Profile.EU, TODAY)
    high = deadline_for(f, Profile.EU_HIGH_RISK, TODAY)
    assert eu is not None
    assert high is not None
    assert eu.migrate_by == date(2035, 12, 31)
    assert high.migrate_by == date(2030, 12, 31)
    assert "NIS Cooperation Group" in high.source


def test_scan_fills_deadlines_and_reporters_carry_them() -> None:
    result = scan_path(FIXTURES / "certs", Config(), now=NOW)
    dated = [f for f in result.findings if f.deadline is not None]
    assert dated
    assert all(f.deadline is not None and f.deadline.profile == "nist" for f in dated)
    bom = to_cbom(result)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None
    props = [p for c in bom["components"] for p in c.get("properties", [])]
    assert {"name": "qready:migrate-by", "value": "2032-12-31"} in props
    sarif = to_sarif(result)
    assert any(
        r["properties"].get("migrateBy") == "2032-12-31" for r in sarif["runs"][0]["results"]
    )
    assert "migrate by 2032-12-31" in to_text(result)
    stored = StoredScan.model_validate(to_json(result))
    assert any(f.deadline is not None for f in stored.findings)


def test_profile_none_leaves_findings_undated() -> None:
    result = scan_path(
        FIXTURES / "certs",
        Config.model_validate({"policy": {"deadlines": "none"}}),
        now=NOW,
    )
    assert all(f.deadline is None for f in result.findings)


def test_invalid_profile_in_config(tmp_path: Path) -> None:
    cfg = tmp_path / "qready.toml"
    cfg.write_text('[policy]\ndeadlines = "2030"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg)


def test_plan_recomputes_with_its_own_profile() -> None:
    result = scan_path(FIXTURES / "certs", Config(), now=NOW)
    scan = StoredScan.model_validate(to_json(result))
    plan = build_plan([scan], now=NOW, deadlines=Profile.EU_HIGH_RISK)
    assert plan.due
    assert plan.due[-1][0] == date(2030, 12, 31)
    text = to_markdown(plan)
    assert "## Deadlines" in text
    assert "treating every item as a high-risk use case" in text
    assert "| Migrate by |" in text
    page = to_html(plan)
    assert "<h2>Deadlines</h2>" in page
    quiet = build_plan([scan], now=NOW, deadlines=Profile.NONE)
    assert not quiet.due
    assert "## Deadlines" not in to_markdown(quiet)


def test_plan_lists_below_parameter_pq_under_cnsa2() -> None:
    f = finding(MLKEM768, Category.INVENTORY, scanner="tls", rule="tls-kex")
    result = scan_path(FIXTURES / "certs", Config(), now=NOW)
    data = to_json(result)
    data["findings"].append(f.model_dump(mode="json"))
    scan = StoredScan.model_validate(data)
    plan = build_plan([scan], now=NOW, deadlines=Profile.CNSA2)
    review = [i.asset for i in plan.sections["review"]]
    assert "ML-KEM-768" in review
    assert build_plan([scan], now=NOW).sections["review"] == []


def test_overdue_marker() -> None:
    result = scan_path(FIXTURES / "certs", Config(), now=NOW)
    scan = StoredScan.model_validate(to_json(result))
    late = build_plan([scan], now=NOW.replace(year=2033, month=2), deadlines=Profile.NIST)
    assert "(overdue)" in to_markdown(late)
    assert any(overdue > 0 for _, _, overdue in late.due)


def test_cli_deadlines_option(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    res = runner.invoke(app, ["scan", str(FIXTURES / "certs"), "--deadlines", "eu", "-f", "json",
                              "-o", str(out), "--fail-on", "none"])
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text(encoding="utf-8"))
    profiles = {f["deadline"]["profile"] for f in data["findings"] if f["deadline"]}
    assert profiles == {"eu"}
    bad = runner.invoke(app, ["scan", str(FIXTURES / "certs"), "--deadlines", "nope"])
    assert bad.exit_code == 2
    plan = runner.invoke(app, ["report", str(out), "--deadlines", "cnsa2"])
    assert plan.exit_code == 0, plan.output
    assert "Dates follow NSA CNSA 2.0" in plan.output


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("rsa-sha3", "RSA with SHA3-256"),
        ("ec-sha3", "ECDSA with SHA3-384"),
        ("pss", "RSA with SHA-256"),
        ("dsa384", "DSA with SHA-384"),
    ],
)
def test_signature_algorithms_without_a_cryptography_name(name: str, expected: str) -> None:
    data = (FIXTURES / "certs" / "sigalgs" / f"{name}.crt").read_bytes()
    algo = _signature_algorithm(x509.load_pem_x509_certificate(data))
    assert algo is not None
    assert algo.name == expected
    assert algo.status.value == "quantum-vulnerable"


def test_pss_without_a_hash_means_sha1() -> None:
    data = (FIXTURES / "certs" / "sigalgs" / "pss-sha1-default.der").read_bytes()
    algo = _signature_algorithm(x509.load_der_x509_certificate(data))
    assert algo is not None
    assert algo.name == "RSA with SHA-1"
    assert algo.status.value == "classically-broken"
