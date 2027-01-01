"""Scan use case: walk a tree, run every scanner on every file, collect findings."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from qready.core.fs import WalkStats, read_file, walk
from qready.core.models import Finding, Severity
from qready.core.policy import Config
from qready.scanners.base import ScanContext, Scanner
from qready.scanners.certs import CertificateScanner
from qready.scanners.code.scanner import CodeScanner


@dataclass
class ScanResult:
    target: str
    findings: list[Finding]
    stats: WalkStats
    started_at: datetime
    finished_at: datetime
    errors: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False

    def counts(self) -> dict[Severity, int]:
        tally = Counter(f.severity for f in self.findings)
        return {s: tally.get(s, 0) for s in Severity}

    def worst(self) -> Severity | None:
        return min((f.severity for f in self.findings), key=lambda s: s.rank, default=None)

    def fails(self, threshold: Severity) -> bool:
        worst = self.worst()
        return worst is not None and worst.at_least(threshold)


def default_scanners() -> list[Scanner]:
    return [CertificateScanner(), CodeScanner()]


def _unique(findings: list[Finding]) -> list[Finding]:
    #identical snippets in one file share a fingerprint, so later copies get an ordinal suffix
    seen: Counter[str] = Counter()
    out = []
    for f in findings:
        seen[f.id] += 1
        out.append(f if seen[f.id] == 1 else f.model_copy(update={"id": f"{f.id}-{seen[f.id]}"}))
    return out


def scan_path(
    root: Path,
    config: Config,
    *,
    scanners: Sequence[Scanner] | None = None,
    now: datetime | None = None,
) -> ScanResult:
    started = datetime.now(UTC)
    ctx = ScanContext(policy=config.policy, now=now or started)
    active = list(scanners) if scanners is not None else default_scanners()
    stats = WalkStats()
    findings: list[Finding] = []
    errors: list[tuple[str, str]] = []
    truncated = False
    for source in walk(root, config.scan, stats):
        data = read_file(source, config.scan.max_file_bytes)
        if data is None:
            stats.unreadable.append(source.rel)
            continue
        for scanner in active:
            if not scanner.wants(source, data):
                continue
            try:
                findings.extend(scanner.scan(source, data, ctx))
            except Exception as exc:
                #one malformed file must not abort an inventory of thousands
                errors.append((source.rel, f"{scanner.name}: {type(exc).__name__}"))
        if len(findings) >= config.scan.max_findings:
            findings = findings[: config.scan.max_findings]
            truncated = True
            break
    findings.sort(key=lambda f: (f.severity.rank, f.location.path, f.location.line or 0))
    return ScanResult(
        target=root.resolve().name or str(root),
        findings=_unique(findings),
        stats=stats,
        started_at=started,
        finished_at=datetime.now(UTC),
        errors=errors,
        truncated=truncated,
    )
