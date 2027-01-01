from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from qready.app.history import (
    HistoryError,
    apply_baseline,
    list_scans,
    load_baseline,
    load_scan,
    store_result,
)
from qready.app.scan import scan_path
from qready.core.policy import Config
from qready.reporters.sarif import to_sarif
from qready.reporters.text import to_json
from tests.conftest import FIXTURES, NOW


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / "code", tmp_path / "repo")
    return tmp_path / "repo"


def test_baseline_marks_only_new_findings(repo: Path, tmp_path: Path) -> None:
    first = scan_path(repo, Config(), now=NOW)
    report = tmp_path / "base.json"
    report.write_text(json.dumps(to_json(first)), encoding="utf-8")
    (repo / "added.py").write_text("import hashlib\nhashlib.sha1()\n", encoding="utf-8")
    second = scan_path(repo, Config(), now=NOW)
    apply_baseline(second, load_baseline(report))
    assert second.new_ids is not None
    (new,) = [f for f in second.findings if f.id in second.new_ids]
    assert new.location.path == "added.py"
    assert second.fails(second.worst() or new.severity)
    sarif = to_sarif(second)
    states = {r["baselineState"] for r in sarif["runs"][0]["results"]}
    assert states == {"new", "unchanged"}
    assert to_json(second)["new_findings"] == [new.id]


def test_baseline_without_new_findings_passes(repo: Path, tmp_path: Path) -> None:
    result = scan_path(repo, Config(), now=NOW)
    apply_baseline(result, {f.id for f in result.findings})
    assert result.worst() is None
    assert not result.fails(result.findings[0].severity)


@pytest.mark.parametrize(
    "content",
    ["[]", '{"findings": 3}', '{"findings": [{"id": "../../etc"}]}', "nope"],
)
def test_invalid_baselines(tmp_path: Path, content: str) -> None:
    f = tmp_path / "b.json"
    f.write_text(content, encoding="utf-8")
    with pytest.raises(HistoryError):
        load_baseline(f)


def test_store_list_load(repo: Path, tmp_path: Path) -> None:
    store = tmp_path / "store"
    result = scan_path(repo, Config(), now=NOW)
    saved = store_result(result, store)
    if os.name == "posix":
        assert (store.stat().st_mode & 0o777) == 0o700
    (scan_id,) = list_scans(store)
    assert saved.stem == scan_id
    loaded = load_scan(store, scan_id)
    assert loaded.target == "repo"
    assert len(loaded.findings) == len(result.findings)
    assert not list(store.glob("*.tmp"))


def test_load_scan_rejects_bad_ids_and_files(tmp_path: Path) -> None:
    store = tmp_path / "store"
    store.mkdir()
    for bad in ["../x", "20261230T000000Z-zzzzzzzz", "x" * 300]:
        with pytest.raises(HistoryError):
            load_scan(store, bad)
    (store / "20261230T000000Z-00000000.json").write_text('{"target": 1}', encoding="utf-8")
    with pytest.raises(HistoryError, match="not a valid"):
        load_scan(store, "20261230T000000Z-00000000")
    assert list_scans(tmp_path / "missing") == []


@pytest.mark.skipif(
    not os.environ.get("QREADY_SARIF_SCHEMA"), reason="set QREADY_SARIF_SCHEMA to the OASIS schema"
)
def test_baseline_sarif_matches_oasis_schema(repo: Path) -> None:
    import jsonschema

    result = scan_path(repo, Config(), now=NOW)
    apply_baseline(result, {result.findings[0].id})
    schema = json.loads(Path(os.environ["QREADY_SARIF_SCHEMA"]).read_text(encoding="utf-8"))
    jsonschema.Draft4Validator(schema).validate(to_sarif(result))


def test_store_does_not_change_existing_directory_permissions(repo: Path, tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    if os.name == "posix":
        shared.chmod(0o755)
    store_result(scan_path(repo, Config(), now=NOW), shared)
    if os.name == "posix":
        assert (shared.stat().st_mode & 0o777) == 0o755
