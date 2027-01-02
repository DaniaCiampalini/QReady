"""Release checks used by .github/workflows/release.yml.

check TAG      exit 1 unless TAG is v<project.version>; print prerelease=true|false
notes VERSION  print the CHANGELOG.md section for VERSION; exit 1 if it is missing or empty
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#public PEP 440 versions only: no local part, no epoch, canonical spelling
_N = r"(?:0|[1-9]\d*)"
_VERSION = re.compile(
    rf"(?P<release>{_N}(?:\.{_N}){{2,}})"
    rf"(?P<pre>(?:a|b|rc){_N})?"
    rf"(?P<post>\.post{_N})?"
    rf"(?P<dev>\.dev{_N})?"
)


class ReleaseError(ValueError):
    pass


def check_tag(tag: str, version: str) -> bool:
    """True when the release is a pre-release (PEP 440 a, b, rc or dev)."""
    match = _VERSION.fullmatch(version)
    if match is None:
        raise ReleaseError(f"{version!r} is not a canonical release version")
    if tag != f"v{version}":
        raise ReleaseError(f"tag {tag!r} does not match project version {version!r}")
    return bool(match["pre"] or match["dev"])


def changelog_section(text: str, version: str) -> str:
    heading = re.compile(rf"## {re.escape(version)}(?:\s.*)?")
    lines: list[str] | None = None
    fenced = False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            if lines is not None:
                break
            if heading.fullmatch(line):
                lines = []
                continue
        if lines is not None:
            lines.append(line)
    if lines is None:
        raise ReleaseError(f"CHANGELOG.md has no section for {version}")
    section = "\n".join(lines).strip()
    if not section:
        raise ReleaseError(f"the CHANGELOG.md section for {version} is empty")
    return section


def _project_version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in {"check", "notes"}:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if argv[0] == "check":
            pre = check_tag(argv[1], _project_version())
            print(f"prerelease={'true' if pre else 'false'}")
        else:
            text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
            print(changelog_section(text, argv[1]))
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
