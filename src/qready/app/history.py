"""Stored scans (for the dashboard) and baselines (to gate only new findings)."""

from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from qready.app.scan import ScanResult
from qready.core.models import Finding
from qready.reporters.text import to_json

MAX_REPORT_BYTES = 64 * 1024**2
SCAN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
FINDING_ID = re.compile(r"^[0-9a-f]{20}(-[0-9]{1,6})?$")


class HistoryError(ValueError):
    pass


class StoredScan(BaseModel):
    """The JSON report as written by `qready scan --format json`, validated on read."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    target: str = Field(max_length=500)
    started_at: datetime
    finished_at: datetime
    summary: dict[str, int]
    files_scanned: int = Field(ge=0)
    truncated: bool = False
    findings: list[Finding]
    new_findings: list[str] | None = None
    errors: list[dict[str, str]] = Field(default_factory=list)
    endpoints: list[str] | None = None


def _read_json(path: Path) -> object:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise HistoryError(f"cannot read {path}: {exc}") from exc
    if size > MAX_REPORT_BYTES:
        raise HistoryError(f"{path} is larger than {MAX_REPORT_BYTES} bytes")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HistoryError(f"{path} is not a JSON report: {exc}") from exc


def load_baseline(path: Path) -> set[str]:
    data = _read_json(path)
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise HistoryError(f"{path} has no findings list; use a report from --format json")
    ids = set()
    for item in findings:
        fid = item.get("id") if isinstance(item, dict) else None
        if not isinstance(fid, str) or not FINDING_ID.fullmatch(fid):
            raise HistoryError(f"{path} contains an invalid finding id")
        ids.add(fid)
    return ids


def apply_baseline(result: ScanResult, known: set[str]) -> None:
    result.new_ids = {f.id for f in result.findings if f.id not in known}


def store_result(result: ScanResult, store: Path) -> Path:
    """Writes the JSON report atomically into the store and returns its path."""
    if not store.exists():
        #a new store is private; an existing directory keeps the permissions its owner chose
        store.mkdir(parents=True, mode=0o700)
    scan_id = f"{result.finished_at:%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    target = store / f"{scan_id}.json"
    fd, tmp = tempfile.mkstemp(dir=store, prefix=".scan-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(to_json(result), f)
        Path(tmp).replace(target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return target


def list_scans(store: Path) -> list[str]:
    if not store.is_dir():
        return []
    ids = [p.stem for p in store.glob("*.json") if SCAN_ID.fullmatch(p.stem) and p.is_file()]
    return sorted(ids)


def scan_file(store: Path, scan_id: str) -> Path:
    if not SCAN_ID.fullmatch(scan_id):
        raise HistoryError("invalid scan id")
    path = store / f"{scan_id}.json"
    if path.is_symlink() or not path.is_file():
        raise HistoryError("scan not found")
    return path


def load_scan(store: Path, scan_id: str) -> StoredScan:
    path = scan_file(store, scan_id)
    try:
        return StoredScan.model_validate(_read_json(path))
    except ValidationError as exc:
        raise HistoryError(f"{path.name} is not a valid scan report") from exc


def load_report(path: Path) -> StoredScan:
    """A JSON report written by `qready scan` or `qready probe` with `--format json`."""
    try:
        return StoredScan.model_validate(_read_json(path))
    except ValidationError as exc:
        raise HistoryError(f"{path} is not a valid qready JSON report") from exc


MAX_INVENTORY = 500


def latest_by_target(store: Path) -> tuple[list[StoredScan], list[StoredScan]]:
    """The newest scan of each target among the last MAX_INVENTORY scans in the store, and the
    scan before it where there is one. Unreadable reports are skipped."""
    latest: dict[str, StoredScan] = {}
    previous: dict[str, StoredScan] = {}
    for scan_id in reversed(list_scans(store)[-MAX_INVENTORY:]):
        try:
            scan = load_scan(store, scan_id)
        except (HistoryError, OSError):
            continue
        if scan.target not in latest:
            latest[scan.target] = scan
        elif scan.target not in previous:
            previous[scan.target] = scan
    return list(latest.values()), list(previous.values())
