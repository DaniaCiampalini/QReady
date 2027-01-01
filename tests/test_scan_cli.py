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


def test_cli_baseline_store_and_extra_outputs(tree: Path, tmp_path: Path) -> None:
    first = tmp_path / "first.json"
    store = tmp_path / "store"
    args = ["scan", str(tree), "--json-output", str(first), "--store", str(store)]
    res = runner.invoke(app, [*args, "--fail-on", "none"])
    assert res.exit_code == 0, res.output
    assert len(list(store.glob("*.json"))) == 1
    sarif = tmp_path / "out.sarif"
    again = runner.invoke(
        app, ["scan", str(tree), "--baseline", str(first), "--sarif-output", str(sarif)]
    )
    assert again.exit_code == 0, again.output
    assert "0 new since the baseline" in again.stdout
    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert {r["baselineState"] for r in results} == {"unchanged"}
    (tree / "new.py").write_text("import hashlib\nhashlib.md5()\n", encoding="utf-8")
    assert runner.invoke(app, ["scan", str(tree), "--baseline", str(first)]).exit_code == 1


def test_cli_rejects_bad_baseline_and_image(tree: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    assert runner.invoke(app, ["scan", str(tree), "--baseline", str(bad)]).exit_code == 2
    img = tmp_path / "img"
    img.mkdir()
    (img / "oci-layout").write_text("[]", encoding="utf-8")
    res = runner.invoke(app, ["scan", str(img)])
    assert res.exit_code == 2
    assert "imageLayoutVersion" in res.output


def test_cli_dashboard_refuses_public_bind(tmp_path: Path) -> None:
    res = runner.invoke(app, ["dashboard", "--store", str(tmp_path), "--host", "0.0.0.0"])  # noqa: S104
    assert res.exit_code == 2
    assert "loopback" in res.output


def test_cli_tampered_image_exits_2(tmp_path: Path) -> None:
    from tests.oci_helpers import LAYER_TAR, build_layout, layer_tar, write_dir

    files = build_layout([(layer_tar({"a.py": b"import hashlib\nhashlib.md5()\n"}), LAYER_TAR)],
                         corrupt_layer=0)
    root = write_dir(files, tmp_path / "img")
    res = runner.invoke(app, ["scan", str(root), "--fail-on", "none"])
    assert res.exit_code == 2
    assert "failed the digest check" in res.output
    assert "OCI image layout" in res.output


def _image(tmp_path: Path, files: dict[str, bytes]) -> Path:
    from tests.oci_helpers import LAYER_GZIP, build_layout, layer_tar, write_dir

    return write_dir(build_layout([(layer_tar(files), LAYER_GZIP)]), tmp_path / "img")


def test_cli_layer_over_unpacked_cap_fails_closed(tmp_path: Path) -> None:
    root = _image(tmp_path, {"a.py": b"import hashlib\nhashlib.md5()\n", "pad": b"\0" * 5000})
    cfg = tmp_path / "q.toml"
    cfg.write_text("[scan]\nmax_layer_unpacked_bytes = 1000\n", encoding="utf-8")
    res = runner.invoke(app, ["scan", str(root), "-c", str(cfg), "--fail-on", "low"])
    assert res.exit_code == 2
    assert "could not be fully scanned" in res.output
    allowed = runner.invoke(
        app, ["scan", str(root), "-c", str(cfg), "--fail-on", "low", "--allow-unscanned-layers"]
    )
    assert allowed.exit_code == 0
    assert "1 image layer(s) were not scanned" in allowed.stdout


def test_cli_missing_layer_fails_closed_but_tampering_always_fails(tmp_path: Path) -> None:
    from tests.test_oci import _layer_blob

    root = _image(tmp_path, {"a.py": b"import hashlib\nhashlib.md5()\n"})
    blob = _layer_blob(root)
    original = blob.read_bytes()
    blob.unlink()
    assert runner.invoke(app, ["scan", str(root)]).exit_code == 2
    assert runner.invoke(app, ["scan", str(root), "--allow-unscanned-layers"]).exit_code == 0
    blob.write_bytes(original[:-4] + b"\0\0\0\0")
    res = runner.invoke(app, ["scan", str(root), "--allow-unscanned-layers", "--fail-on", "none"])
    assert res.exit_code == 2
    assert "failed the digest check" in res.output
