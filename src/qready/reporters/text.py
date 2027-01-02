"""Plain JSON and terminal summaries."""

from __future__ import annotations

from typing import Any

from qready import __version__
from qready.app.scan import ScanResult
from qready.core.deadlines import DUE_NOW
from qready.core.models import Severity


def to_json(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": {"name": "qready", "version": __version__},
        "target": result.target,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat(),
        "summary": {s.value: n for s, n in result.counts().items()},
        "files_scanned": result.stats.files,
        "endpoints": result.endpoints,
        "skipped": {
            "too_large": result.stats.skipped_large,
            "links_or_special": result.stats.skipped_special,
            "unreadable": result.stats.unreadable,
        },
        "errors": [{"path": p, "error": e} for p, e in result.errors],
        "unscanned_layers": result.unscanned_layers,
        "truncated": result.truncated,
        "image": None
        if result.image is None
        else {
            "refs": result.image.refs,
            "manifests": result.image.manifests,
            "layers": [layer.digest for layer in result.image.layers],
        },
        "new_findings": None if result.new_ids is None else sorted(result.new_ids),
        "findings": [f.model_dump(mode="json") for f in result.findings],
    }


def to_text(result: ScanResult, *, include_info: bool = False) -> str:
    if result.endpoints is not None:
        head = f"{len(result.endpoints)} endpoint(s) probed"
    else:
        head = f"{result.stats.files} files scanned in {result.target}"
    lines = [f"qready {__version__}: {head}"]
    counts = result.counts()
    lines.append("  " + "  ".join(f"{s.value} {counts[s]}" for s in Severity))
    if result.new_ids is not None:
        lines.append(f"  {len(result.new_ids)} new since the baseline")
    for f in result.findings:
        if f.severity is Severity.INFO and not include_info:
            continue
        where = f.location.path + (f":{f.location.line}" if f.location.line else "")
        tag = " NEW" if result.new_ids is not None and f.id in result.new_ids else ""
        lines.append(f"[{f.severity.value.upper():8}] {f.category.value} {where}{tag}")
        lines.append(f"           {f.reason}")
        if f.deadline is not None and f.category not in DUE_NOW:
            late = ", overdue" if f.deadline.overdue else ""
            by = f.deadline.migrate_by
            lines.append(f"           migrate by {by}{late} ({f.deadline.source})")
    layers = len(result.unscanned_layers)
    if layers:
        lines.append(f"{layers} image layer(s) were not scanned (see errors in the JSON output)")
    if result.endpoints is not None:
        #at most 64 endpoints, so every failure fits on screen
        lines.extend(f"[ERROR   ] {where}: {error}" for where, error in result.errors)
    elif len(result.errors) > layers:
        lines.append(f"{len(result.errors) - layers} files could not be analysed (see JSON output)")
    if result.truncated:
        lines.append("finding limit reached, output truncated")
    return "\n".join(lines)
