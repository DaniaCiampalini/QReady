"""Scan use case: walk a tree or an image, run every scanner on every file, collect findings."""

from __future__ import annotations

import tarfile
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from qready.core.deadlines import with_deadlines
from qready.core.fs import LimitExceededError, SourceFile, WalkStats, read_file, walk
from qready.core.models import Finding, Severity
from qready.core.policy import Config
from qready.scanners.base import ScanContext, Scanner
from qready.scanners.certs import CertificateScanner
from qready.scanners.code.scanner import CodeScanner
from qready.scanners.config.scanner import ConfigScanner
from qready.scanners.k8s import KubernetesSecretScanner
from qready.scanners.keystore import KeystoreScanner
from qready.scanners.oci import (
    DigestMismatchError,
    ImageError,
    ImageInfo,
    LayerStats,
    TarStore,
    is_oci_layout,
    iter_layer,
    open_store,
    walk_layout,
)


@dataclass
class ScanResult:
    target: str
    findings: list[Finding]
    stats: WalkStats
    started_at: datetime
    finished_at: datetime
    errors: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False
    image: ImageInfo | None = None
    new_ids: set[str] | None = None
    integrity_failures: int = 0
    unscanned_layers: list[str] = field(default_factory=list)
    endpoints: list[str] | None = None

    def counts(self) -> dict[Severity, int]:
        tally = Counter(f.severity for f in self.findings)
        return {s: tally.get(s, 0) for s in Severity}

    def gating(self) -> list[Finding]:
        """Findings that count toward failure: all of them, or only new ones with a baseline."""
        if self.new_ids is None:
            return self.findings
        return [f for f in self.findings if f.id in self.new_ids]

    def worst(self) -> Severity | None:
        return min((f.severity for f in self.gating()), key=lambda s: s.rank, default=None)

    def fails(self, threshold: Severity) -> bool:
        worst = self.worst()
        return worst is not None and worst.at_least(threshold)


def default_scanners() -> list[Scanner]:
    return [
        CertificateScanner(),
        CodeScanner(),
        ConfigScanner(),
        KubernetesSecretScanner(),
        KeystoreScanner(),
    ]


def _unique(findings: list[Finding]) -> list[Finding]:
    #identical snippets in one file share a fingerprint, so later copies get an ordinal suffix
    seen: Counter[str] = Counter()
    out = []
    for f in findings:
        seen[f.id] += 1
        out.append(f if seen[f.id] == 1 else f.model_copy(update={"id": f"{f.id}-{seen[f.id]}"}))
    return out


def _run_scanners(
    source: SourceFile,
    data: bytes,
    scanners: Sequence[Scanner],
    ctx: ScanContext,
    errors: list[tuple[str, str]],
) -> Iterable[Finding]:
    for scanner in scanners:
        if not scanner.wants(source, data):
            continue
        try:
            yield from list(scanner.scan(source, data, ctx))
        except Exception as exc:
            #one malformed file must not abort an inventory of thousands
            errors.append((ctx.display_path(source.rel), f"{scanner.name}: {type(exc).__name__}"))


def _finish(
    target: str,
    findings: list[Finding],
    stats: WalkStats,
    started: datetime,
    errors: list[tuple[str, str]],
    truncated: bool,
    image: ImageInfo | None = None,
    *,
    ctx: ScanContext,
) -> ScanResult:
    findings.sort(key=lambda f: (f.severity.rank, f.location.path, f.location.line or 0))
    dated = with_deadlines(_unique(findings), ctx.policy.deadlines, ctx.now.date())
    return ScanResult(
        target=target,
        findings=dated,
        stats=stats,
        started_at=started,
        finished_at=datetime.now(UTC),
        errors=errors,
        truncated=truncated,
        image=image,
    )


def scan_path(
    root: Path,
    config: Config,
    *,
    scanners: Sequence[Scanner] | None = None,
    now: datetime | None = None,
) -> ScanResult:
    """Scans a directory or file, or an OCI image layout when root is one."""
    if is_oci_layout(root):
        return scan_image(root, config, scanners=scanners, now=now)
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
        findings.extend(_run_scanners(source, data, active, ctx, errors))
        if len(findings) >= config.scan.max_findings:
            findings, truncated = findings[: config.scan.max_findings], True
            break
    return _finish(
        root.resolve().name or str(root), findings, stats, started, errors, truncated, ctx=ctx
    )


def scan_image(
    path: Path,
    config: Config,
    *,
    scanners: Sequence[Scanner] | None = None,
    now: datetime | None = None,
) -> ScanResult:
    """Scans every layer of an OCI image. Layers are scanned separately, so a file
    deleted in a later layer is still reported: it can still be extracted from the image."""
    started = datetime.now(UTC)
    active = list(scanners) if scanners is not None else default_scanners()
    stats = WalkStats()
    findings: list[Finding] = []
    errors: list[tuple[str, str]] = []
    truncated = False
    integrity_failures = 0
    unscanned: list[str] = []
    store = open_store(path)
    try:
        info = walk_layout(store, config.scan)
        for layer in info.layers:
            short = layer.digest.split(":", 1)[1][:12]
            ctx = ScanContext(policy=config.policy, now=now or started, path_prefix=f"{short}:/")
            layer_stats = LayerStats()
            buffered: list[Finding] = []
            layer_errors: list[tuple[str, str]] = []
            room = config.scan.max_findings - len(findings)
            try:
                for name, data in iter_layer(store, layer, config.scan, layer_stats):
                    if stats.files + layer_stats.files > config.scan.max_files:
                        limit = config.scan.max_files
                        raise LimitExceededError(f"image has more than {limit} files")
                    if len(buffered) < room:
                        source = SourceFile(name, Path(name), len(data))
                        buffered.extend(_run_scanners(source, data, active, ctx, layer_errors))
            except (ImageError, tarfile.TarError, LimitExceededError, OSError, EOFError) as exc:
                #a layer that was not fully read and verified may hide anything
                if isinstance(exc, DigestMismatchError):
                    integrity_failures += 1
                unscanned.append(layer.digest)
                errors.append((f"layer {layer.digest}", f"{type(exc).__name__}: {exc}"[:300]))
                continue
            #only a layer that verified counts toward the totals
            stats.files += layer_stats.files
            findings.extend(buffered)
            errors.extend(layer_errors)
            stats.skipped_large.extend([f"{short}:/(large file)"] * layer_stats.skipped_large)
            stats.skipped_special.extend([f"{short}:/(unsafe path)"] * layer_stats.skipped_unsafe)
            if len(findings) >= config.scan.max_findings:
                findings, truncated = findings[: config.scan.max_findings], True
                break
    finally:
        if isinstance(store, TarStore):
            store.close()
    target = info.refs[0] if info.refs else path.name
    result = _finish(
        target,
        findings,
        stats,
        started,
        errors,
        truncated,
        image=info,
        ctx=ScanContext(policy=config.policy, now=now or started),
    )
    result.integrity_failures = integrity_failures
    result.unscanned_layers = unscanned
    return result
