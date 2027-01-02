"""Static checks on action.yml and workflows: pinned actions, no input interpolation in scripts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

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


def _load(name: str) -> dict[str, Any]:
    import yaml

    data = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_release_permissions_are_per_job() -> None:
    release = _load("release.yml")
    assert release["permissions"] == {}
    jobs = release["jobs"]
    holders = {name for name, job in jobs.items() if job["permissions"].get("id-token")}
    assert holders == {"pypi", "image", "github-release"}
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["pypi"]["permissions"] == {"id-token": "write"}
    assert jobs["pypi"]["environment"]["name"] == "pypi"
    assert set(jobs["github-release"]["needs"]) == {"build", "pypi", "image"}


def test_release_runs_only_for_tags_and_builds_once() -> None:
    release = _load("release.yml")
    triggers = release[True]  # yaml reads the key "on" as a boolean
    assert set(triggers) == {"push"}
    assert triggers["push"] == {"tags": ["v*"]}
    builds = [
        name
        for name, job in release["jobs"].items()
        if any("uv build" in str(step.get("run", "")) for step in job["steps"])
    ]
    assert builds == ["build"]


def test_release_uses_no_stored_secrets() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert set(re.findall(r"secrets\.(\w+)", text)) == {"GITHUB_TOKEN"}


def test_image_name_is_lowercase() -> None:
    release = _load("release.yml")
    assert release["env"]["IMAGE"] == release["env"]["IMAGE"].lower()


def test_ci_image_job_is_read_only() -> None:
    ci = _load("ci.yml")
    assert "permissions" not in ci["jobs"]["image"]
    assert ci["permissions"] == {"contents": "read"}
