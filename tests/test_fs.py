from __future__ import annotations

import sys
from pathlib import Path

import pytest

from qready.core.fs import LimitExceededError, WalkStats, looks_binary, read_file, walk
from qready.core.policy import ScanLimits


def _tree(root: Path) -> None:
    (root / "src").mkdir()
    (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (root / "big.bin").write_bytes(b"0" * 2000)


needs_symlinks = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs extra privileges on Windows"
)


@needs_symlinks
def test_walk_skips_git_large_and_links(tmp_path: Path) -> None:
    _tree(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "secret.pem").write_text("nope", encoding="utf-8")
    (tmp_path / "linkdir").symlink_to(outside, target_is_directory=True)
    (tmp_path / "link.pem").symlink_to(outside / "secret.pem")
    stats = WalkStats()
    files = [f.rel for f in walk(tmp_path, ScanLimits(max_file_bytes=1000), stats)]
    assert files == ["src/a.py"]
    assert stats.skipped_large == ["big.bin"]
    assert sorted(stats.skipped_special) == ["link.pem", "linkdir"]


def test_walk_single_file(tmp_path: Path) -> None:
    f = tmp_path / "one.py"
    f.write_text("pass\n", encoding="utf-8")
    assert [s.rel for s in walk(f, ScanLimits(), WalkStats())] == ["one.py"]


def test_file_limit(tmp_path: Path) -> None:
    for i in range(3):
        (tmp_path / f"{i}.py").write_text("", encoding="utf-8")
    with pytest.raises(LimitExceededError):
        list(walk(tmp_path, ScanLimits(max_files=2), WalkStats()))


@needs_symlinks
def test_read_file_rejects_swapped_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("ok", encoding="utf-8")
    sources = list(walk(tmp_path, ScanLimits(), WalkStats()))
    assert read_file(sources[0], 100) == b"ok"
    target.unlink()
    target.symlink_to(tmp_path / "elsewhere")
    (tmp_path / "elsewhere").write_text("secret", encoding="utf-8")
    assert read_file(sources[0], 100) is None


def test_read_file_size_guard(tmp_path: Path) -> None:
    f = tmp_path / "grow.txt"
    f.write_text("abc", encoding="utf-8")
    src = next(iter(walk(tmp_path, ScanLimits(), WalkStats())))
    f.write_text("x" * 50, encoding="utf-8")
    assert read_file(src, 10) is None
    assert read_file(src, 100) == b"x" * 50


def test_binary_detection() -> None:
    assert looks_binary(b"ab\x00cd")
    assert not looks_binary(b"plain text")
