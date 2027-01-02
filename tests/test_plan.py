from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from qready.app.history import StoredScan, latest_by_target, load_report, store_result
from qready.app.plan import SECTIONS, build_plan
from qready.app.scan import scan_path
from qready.cli import app
from qready.core.policy import Config
from qready.dashboard.app import create_app
from qready.reporters.plan import to_html, to_markdown
from qready.reporters.text import to_json
from tests.conftest import FIXTURES, NOW, make_cert, pem

runner = CliRunner()
XSS = "<script>alert(1)</script>|`x`"


def stored(path: Path, target: str) -> StoredScan:
    result = scan_path(path, Config(), now=NOW)
    result.target = target
    return StoredScan.model_validate(to_json(result))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "code", root)
    return root


def test_sections_follow_categories(repo: Path) -> None:
    plan = build_plan([stored(repo, "org/app")], now=NOW)
    seen = {item.finding.category.value for items in plan.sections.values() for item in items}
    assert "QR100" not in seen
    fix_now = plan.sections["fix-now"]
    assert fix_now
    assert all(i.finding.category.value in {"QR001", "QR006"} for i in fix_now)
    assert [i.finding.severity.rank for i in fix_now] == sorted(
        i.finding.severity.rank for i in fix_now
    )
    assert plan.targets[0].compared is False
    assert plan.replacements
    assert {s.key for s in SECTIONS} == set(plan.sections)


def test_new_and_fixed(repo: Path) -> None:
    before = stored(repo, "org/app")
    (repo / "sample.py").unlink()
    (repo / "added.py").write_text("import hashlib\nhashlib.sha1()\n", encoding="utf-8")
    after = stored(repo, "org/app")
    plan = build_plan([after], [before], now=NOW)
    target = plan.targets[0]
    assert target.compared
    assert target.new == 1
    assert target.fixed
    assert all(f.location.path == "sample.py" for f in target.fixed)
    first = plan.sections["fix-now"][0]
    assert first.new is True
    assert first.where == "added.py:2"
    text = to_markdown(plan)
    assert "1 new" in text
    assert "## Fixed since the last scan" in text


def test_expiring_certificates(tmp_path: Path, rsa_key: object) -> None:
    root = tmp_path / "certs"
    root.mkdir()
    (root / "soon.crt").write_bytes(pem(make_cert(rsa_key, cn="soon.test", days=30)))  # type: ignore[arg-type]
    (root / "later.crt").write_bytes(pem(make_cert(rsa_key, cn="later.test", days=900)))  # type: ignore[arg-type]
    plan = build_plan([stored(root, "pki")], now=NOW)
    assert [i.asset for i in plan.expiring] == ["certificate CN=soon.test"]
    assert "Certificates expired or expiring within a year" in to_markdown(plan)


def test_rendering_escapes_untrusted_text(tmp_path: Path) -> None:
    root = tmp_path / "evil"
    root.mkdir()
    (root / "x.py").write_text(f"import hashlib\nhashlib.md5('{XSS}')\n", encoding="utf-8")
    plan = build_plan([stored(root, f"team {XSS}")], now=NOW)
    md = to_markdown(plan)
    assert "<script>" not in md
    assert "\\<script\\>" in md
    pipes = [len(re.findall(r"(?<!\\)\|", line)) for line in md.splitlines()
             if line.startswith("| Severity") or line.startswith("| critical")]
    assert len(set(pipes)) == 1
    assert "\\|" in md
    page = to_html(plan)
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


def test_empty_plan(tmp_path: Path) -> None:
    root = tmp_path / "clean"
    root.mkdir()
    (root / "ok.py").write_text("from hashlib import sha3_256\nsha3_256()\n", encoding="utf-8")
    plan = build_plan([stored(root, "clean")], now=NOW)
    assert plan.open_items == 0
    assert "No open items" in to_markdown(plan)
    assert "No open items" in to_html(plan)


def test_rule_findings_get_readable_names() -> None:
    plan = build_plan([stored(FIXTURES / "config", "edge")], now=NOW)
    assets = {i.asset for items in plan.sections.values() for i in items}
    assert "TLS protocol versions" in assets
    assert "SSH MACs" in assets
    assert all(i.replacement != "see notes" for i in plan.sections["fix-now"])


def test_store_latest_and_previous(tmp_path: Path, repo: Path) -> None:
    store = tmp_path / "store"
    for target in ("a", "b", "a"):
        result = scan_path(repo, Config(), now=NOW)
        result.target = target
        store_result(result, store)
    latest, previous = latest_by_target(store)
    assert sorted(s.target for s in latest) == ["a", "b"]
    assert [s.target for s in previous] == ["a"]


def test_cli_report(tmp_path: Path, repo: Path) -> None:
    one, two = tmp_path / "one.json", tmp_path / "two.json"
    assert runner.invoke(app, ["scan", str(repo), "--name", "org/one", "-f", "json",
                               "-o", str(one), "--fail-on", "none"]).exit_code == 0
    assert runner.invoke(app, ["scan", str(FIXTURES / "config"), "--name", "org/two",
                               "-f", "json", "-o", str(two), "--fail-on", "none"]).exit_code == 0
    assert load_report(one).target == "org/one"
    res = runner.invoke(app, ["report", str(one), str(two)])
    assert res.exit_code == 0, res.output
    assert "| org/one |" in res.output
    assert "org/two: " in res.output
    page = tmp_path / "plan.html"
    res = runner.invoke(app, ["report", str(one), "--previous", str(one), "-f", "html",
                              "-o", str(page)])
    assert res.exit_code == 0, res.output
    assert "0 new, 0 fixed" in page.read_text()


def test_cli_report_errors(tmp_path: Path, repo: Path) -> None:
    one = tmp_path / "one.json"
    runner.invoke(app, ["scan", str(repo), "-f", "json", "-o", str(one), "--fail-on", "none"])
    assert runner.invoke(app, ["report"]).exit_code == 2
    assert runner.invoke(app, ["report", str(one), "--store", str(tmp_path)]).exit_code == 2
    assert runner.invoke(app, ["report", str(one), str(one)]).exit_code == 2
    assert runner.invoke(app, ["report", "--store", str(tmp_path)]).exit_code == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"findings": []}), encoding="utf-8")
    assert runner.invoke(app, ["report", str(bad)]).exit_code == 2
    store = tmp_path / "store"
    runner.invoke(app, ["scan", str(repo), "--store", str(store), "--fail-on", "none"])
    res = runner.invoke(app, ["report", "--store", str(store), "--previous", str(one)])
    assert res.exit_code == 2
    res = runner.invoke(app, ["report", str(one), "--previous", str(one), "--previous", str(one)])
    assert res.exit_code == 2
    assert "two --previous reports" in res.output
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    res = runner.invoke(app, ["report", str(one), "-o", str(blocker / "plan.md")])
    assert res.exit_code == 2
    assert "cannot write" in res.output


def test_cli_report_warns_about_unmatched_previous(tmp_path: Path, repo: Path) -> None:
    one, other = tmp_path / "one.json", tmp_path / "other.json"
    runner.invoke(app, ["scan", str(repo), "--name", "org/one", "-f", "json", "-o", str(one),
                        "--fail-on", "none"])
    runner.invoke(app, ["scan", str(repo), "--name", "org/other", "-f", "json", "-o",
                        str(other), "--fail-on", "none"])
    res = runner.invoke(app, ["report", str(one), "--previous", str(other)])
    assert res.exit_code == 0
    assert "no report for 'org/other'" in res.output


def test_naive_expiry_dates_and_expired_marker(tmp_path: Path, rsa_key: object) -> None:
    root = tmp_path / "certs"
    root.mkdir()
    (root / "old.crt").write_bytes(pem(make_cert(rsa_key, cn="old.test", days=30)))  # type: ignore[arg-type]
    data = to_json(scan_path(root, Config(), now=NOW))
    for finding in data["findings"]:
        #another tool may write timestamps with no zone
        finding["certificate"]["not_after"] = finding["certificate"]["not_after"][:19]
    scan = StoredScan.model_validate(data)
    later = NOW.replace(year=NOW.year + 1)
    text = to_markdown(build_plan([scan], now=later))
    assert "(expired) | certificate CN=old.test" in text


@pytest.mark.parametrize("name", ["", "a" * 201, "bad\nname", "x;rm", " ", "a  b", " org/a"])
def test_cli_rejects_bad_names(repo: Path, name: str) -> None:
    assert runner.invoke(app, ["scan", str(repo), "--name", name]).exit_code == 2


def test_dashboard_inventory(tmp_path: Path, repo: Path) -> None:
    store = tmp_path / "store"
    for target in ("org/one", "org/two", "org/one"):
        result = scan_path(repo, Config(), now=NOW)
        result.target = target
        store_result(result, store)
    client = TestClient(create_app(store), base_url="http://127.0.0.1")
    page = client.get("/").text
    assert "<h2>Inventory</h2>" in page
    assert page.count("?target=org") == 2
    two = client.get("/", params={"target": "org/two"})
    assert two.status_code == 200
    assert "Scans of org/two" in two.text
    assert two.text.count('<td><a href="/scans/') == 2 + 1
    assert client.get("/", params={"target": "nope"}).status_code == 400
    long = client.get("/", params={"target": "x" * 600})
    assert long.status_code == 400
    assert "application/json" not in long.headers["content-type"]
