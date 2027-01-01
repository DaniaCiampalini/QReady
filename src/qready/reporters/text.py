"""Plain JSON and terminal summaries."""

from __future__ import annotations

from typing import Any

from qready import __version__
from qready.app.scan import ScanResult
from qready.core.models import Severity


def to_json(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": {"name": "qready", "version": __version__},
        "target": result.target,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat(),
        "summary": {s.value: n for s, n in result.counts().items()},
        "files_scanned": result.stats.files,
        "skipped": {
            "too_large": result.stats.skipped_large,
            "links_or_special": result.stats.skipped_special,
            "unreadable": result.stats.unreadable,
        },
        "errors": [{"path": p, "error": e} for p, e in result.errors],
        "truncated": result.truncated,
        "findings": [f.model_dump(mode="json") for f in result.findings],
    }


def to_text(result: ScanResult, *, include_info: bool = False) -> str:
    lines = [f"qready {__version__}: {result.stats.files} files scanned in {result.target}"]
    counts = result.counts()
    lines.append("  " + "  ".join(f"{s.value} {counts[s]}" for s in Severity))
    for f in result.findings:
        if f.severity is Severity.INFO and not include_info:
            continue
        where = f.location.path + (f":{f.location.line}" if f.location.line else "")
        lines.append(f"[{f.severity.value.upper():8}] {f.category.value} {where}")
        lines.append(f"           {f.reason}")
    if result.errors:
        lines.append(f"{len(result.errors)} files could not be analysed (see JSON output)")
    if result.truncated:
        lines.append("finding limit reached, output truncated")
    return "\n".join(lines)
