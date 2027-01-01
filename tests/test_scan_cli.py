from __future__ import annotations

import json
import shutil
from collections.abc import Iterable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qready.app.scan import scan_path
from qready.cli import app
from qready.core.fs import SourceFile
from qready.core.models import Finding
from qready.core.policy import Config, ScanLimits
from qready.scanners.base import ScanContext
from qready.scanners.code.scanner import CodeScanner
from tests.conftest import FIXTURES

runner = CliRunner()


class Exploding:
    name = "boom"

    def wants(self, source: SourceFile, data: bytes) -> bool:
        return True

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        raise RuntimeError("parser crashed")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / "code", tmp_path / "repo")
    return tmp_path / "repo"


def test_scanner_errors_are_collected(tree: Path) -> None:
    result = scan_path(tree, Config(), scanners=[Exploding(), CodeScanner()])
    assert len(result.errors) == 5
    assert all(err == "boom: RuntimeError" for _, err in result.errors)
    assert result.findings


def test_duplicate_snippets_get_distinct_ids(tmp_path: Path) -> None:
    (tmp_path / "d.py").write_text(
        "import hashlib\nhashlib.md5()\nhashlib.md5()\n", encoding="utf-8"
    )
    ids = [f.id for f in scan_path(tmp_path, Config()).findings]
    assert len(ids) == 2
    assert ids[1] == f"{ids[0]}-2"


def test_finding_limit(tree: Path) -> None:
    cfg = Config(scan=ScanLimits(max_findings=3))
    result = scan_path(tree, cfg)
    assert result.truncated
    assert len(result.findings) == 3


def test_cli_text_and_exit_codes(tree: Path) -> None:
    res = runner.invoke(app, ["scan", str(tree)])
    assert res.exit_code == 1
    assert "[CRITICAL]" in res.stdout
    assert runner.invoke(app, ["scan", str(tree), "--fail-on", "none"]).exit_code == 0
    only_go = runner.invoke(app, ["scan", str(tree / "main.go"), "--fail-on", "critical"])
    assert only_go.exit_code == 1


@pytest.mark.parametrize(
    ("fmt", "key"), [("json", "findings"), ("cbom", "components"), ("sarif", "runs")]
)
def test_cli_formats(tree: Path, tmp_path: Path, fmt: str, key: str) -> None:
    out = tmp_path / "out" / f"report.{fmt}.json"
    res = runner.invoke(app, ["scan", str(tree), "-f", fmt, "-o", str(out), "--fail-on", "none"])
    assert res.exit_code == 0, res.output
    assert key in json.loads(out.read_text(encoding="utf-8"))


def test_cli_config_and_rules(tree: Path, tmp_path: Path) -> None:
    cfg = tmp_path / "qready.toml"
    cfg.write_text("[policy]\nfail_on = 'none'\n", encoding="utf-8")
    assert runner.invoke(app, ["scan", str(tree), "-c", str(cfg)]).exit_code == 2
    cfg.write_text(
        "[policy]\nfail_on = 'critical'\n"
        "[scan]\nexclude = ['*.go', '*.py', '*.c', '*.js', '*.java']\n",
        encoding="utf-8",
    )
    assert runner.invoke(app, ["scan", str(tree), "-c", str(cfg)]).exit_code == 0
    bad = tmp_path / "bad.toml"
    bad.write_text("[[rule]]\nid='x'\n", encoding="utf-8")
    res = runner.invoke(app, ["scan", str(tree), "--rules", str(bad)])
    assert res.exit_code == 2
    assert "invalid rules" in res.output


def test_cli_rejects_bad_options(tree: Path) -> None:
    assert runner.invoke(app, ["scan", str(tree), "--only", "network"]).exit_code == 2
    assert runner.invoke(app, ["scan", str(tree), "--fail-on", "urgent"]).exit_code == 2
    assert (
        runner.invoke(app, ["scan", str(tree), "--only", "certs", "--fail-on", "low"]).exit_code
        == 0
    )


def test_explain_and_version() -> None:
    res = runner.invoke(app, ["explain", "SHA1withRSA"])
    assert res.exit_code == 0
    assert json.loads(res.stdout)["status"] == "classically-broken"
    assert runner.invoke(app, ["explain", "banana"]).exit_code == 2
    assert runner.invoke(app, ["version"]).stdout.strip()
