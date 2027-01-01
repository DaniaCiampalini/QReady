"""File discovery and reading that does not follow links or trust file sizes."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from qready.core.policy import ScanLimits

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


class LimitExceededError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SourceFile:
    rel: str
    path: Path
    size: int


@dataclass
class WalkStats:
    files: int = 0
    skipped_large: list[str] = field(default_factory=list)
    skipped_special: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def walk(root: Path, limits: ScanLimits, stats: WalkStats) -> Iterator[SourceFile]:
    """Yields regular files under root in a stable order. Symlinks are never followed."""
    base = root.resolve(strict=True)
    if base.is_file():
        yield SourceFile(base.name, base, base.stat().st_size)
        return
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        here = Path(dirpath)
        kept = []
        for name in sorted(dirnames):
            full = here / name
            rel = full.relative_to(base).as_posix()
            if full.is_symlink():
                stats.skipped_special.append(rel)
            elif not limits.excluded(rel) and not limits.excluded(rel + "/"):
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            full = here / name
            rel = full.relative_to(base).as_posix()
            if limits.excluded(rel):
                continue
            try:
                st = full.lstat()
            except OSError:
                stats.unreadable.append(rel)
                continue
            if not stat.S_ISREG(st.st_mode):
                stats.skipped_special.append(rel)
                continue
            if st.st_size > limits.max_file_bytes:
                stats.skipped_large.append(rel)
                continue
            stats.files += 1
            if stats.files > limits.max_files:
                raise LimitExceededError(f"more than {limits.max_files} files under {root}")
            yield SourceFile(rel, full, st.st_size)


def read_file(source: SourceFile, max_bytes: int) -> bytes | None:
    """Reads without following a symlink swapped in after the walk; None if it changed."""
    try:
        fd = os.open(source.path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return None if len(data) > max_bytes else data
    finally:
        os.close(fd)


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]
