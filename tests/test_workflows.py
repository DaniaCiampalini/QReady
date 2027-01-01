"""Static checks on action.yml and workflows: pinned actions, no input interpolation in scripts."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / "action.yml", *sorted((ROOT / ".github" / "workflows").glob("*.yml"))]
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.M)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_actions_are_pinned_to_commits(path: Path) -> None:
    for ref in USES.findall(path.read_text(encoding="utf-8")):
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), ref


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_expressions_inside_run_scripts(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    inside, indent = False, 0
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("run:"):
            inside, indent = True, len(line) - len(stripped)
            assert "${{" not in stripped, line
            continue
        if inside and stripped and len(line) - len(stripped) <= indent:
            inside = False
        if inside:
            assert "${{" not in line, line
