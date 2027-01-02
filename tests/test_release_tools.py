from __future__ import annotations

from pathlib import Path

import pytest
from tools.release import ReleaseError, changelog_section, check_tag, main

ROOT = Path(__file__).resolve().parents[1]

CHANGELOG = """# Changelog

## 0.4.0 (2027-01-02)

### Added
- releases on PyPI

## 0.3.0

- probes

## 0.2.0

"""


@pytest.mark.parametrize(
    ("tag", "version", "prerelease"),
    [
        ("v0.4.0", "0.4.0", False),
        ("v0.5.0rc1", "0.5.0rc1", True),
        ("v1.0.0a2", "1.0.0a2", True),
        ("v1.0.0b1", "1.0.0b1", True),
        ("v1.2.3.dev4", "1.2.3.dev4", True),
        ("v1.2.3.post1", "1.2.3.post1", False),
    ],
)
def test_check_tag(tag: str, version: str, prerelease: bool) -> None:
    assert check_tag(tag, version) is prerelease


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("v0.4.0", "0.3.0"),
        ("0.4.0", "0.4.0"),
        ("v0.4", "0.4"),
        ("v0.4.0 ", "0.4.0"),
        ("v0.4.0;rm", "0.4.0"),
        ("v0.4.0-rc1", "0.4.0-rc1"),
        ("v01.0.0", "01.0.0"),
        ("v1.0.0rc01", "1.0.0rc01"),
    ],
)
def test_check_tag_rejects(tag: str, version: str) -> None:
    with pytest.raises(ReleaseError):
        check_tag(tag, version)


def test_changelog_section() -> None:
    section = changelog_section(CHANGELOG, "0.4.0")
    assert section == "### Added\n- releases on PyPI"
    assert changelog_section(CHANGELOG, "0.3.0") == "- probes"


def test_changelog_section_ignores_headings_in_code() -> None:
    text = "## 1.0.0\n\n```md\n## not a heading\n```\nmore\n\n## 0.9.0\n- old\n"
    assert changelog_section(text, "1.0.0") == "```md\n## not a heading\n```\nmore"


@pytest.mark.parametrize("version", ["0.2.0", "0.9.0", "0.4"])
def test_changelog_section_missing_or_empty(version: str) -> None:
    with pytest.raises(ReleaseError):
        changelog_section(CHANGELOG, version)


def test_cli_against_the_repository(capsys: pytest.CaptureFixture[str]) -> None:
    import tomllib

    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    assert main(["check", f"v{version}"]) == 0
    assert capsys.readouterr().out.strip() in {"prerelease=true", "prerelease=false"}
    assert main(["notes", version]) == 0
    assert capsys.readouterr().out.strip()
    assert main(["check", "v99.0.0"]) == 1
    assert "does not match" in capsys.readouterr().err
    assert main(["nonsense"]) == 2
