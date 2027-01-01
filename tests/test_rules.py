from __future__ import annotations

from pathlib import Path

import pytest

from qready.core.fs import SourceFile
from qready.scanners.code.rules import RuleError, builtin_rules, load_rules
from qready.scanners.code.scanner import CodeScanner
from tests.test_code import CTX

CUSTOM = """
[[rule]]
id = "py-internal-wrapper"
language = "python"
callees = ["corp.crypto.legacy_*"]
algorithm = "RSA"
key_size_arg = { keywords = ["bits"] }
"""


def test_builtin_rules_are_valid() -> None:
    rules = builtin_rules()
    assert len(rules.rule) > 50
    assert {r.language.value for r in rules.rule} == {"python", "java", "go", "c", "javascript"}


def test_custom_rules_extend_builtin(tmp_path: Path) -> None:
    f = tmp_path / "rules.toml"
    f.write_text(CUSTOM, encoding="utf-8")
    scanner = CodeScanner(builtin_rules().merged(load_rules(f)))
    data = b"import corp.crypto\ncorp.crypto.legacy_sign(m, bits=1024)\n"
    (finding,) = list(scanner.scan(SourceFile("w.py", Path("w.py"), len(data)), data, CTX))
    assert finding.rule_id == "py-internal-wrapper"
    assert finding.algorithm is not None
    assert finding.algorithm.name == "RSA-1024"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[[rule]]\nid="bad-one"\nlanguage="python"\ncallees=["x"]\n', "exactly one"),
        (
            '[[rule]]\nid="bad-two"\nlanguage="python"\ncallees=["x"]\nalgorithm="nope"\n',
            "not in the catalogue",
        ),
        (
            '[[rule]]\nid="bad-three"\nlanguage="python"\ncallees=["x"]\nalgorithm="RSA"\n'
            'family="Nope"\n',
            "unknown family",
        ),
        (
            '[[rule]]\nid="dup-id"\nlanguage="go"\ncallees=["a"]\nalgorithm="RSA"\n'
            '[[rule]]\nid="dup-id"\nlanguage="go"\ncallees=["b"]\nalgorithm="RSA"\n',
            "duplicate",
        ),
        ("not toml [", "invalid rules"),
    ],
)
def test_invalid_rules(tmp_path: Path, body: str, message: str) -> None:
    f = tmp_path / "r.toml"
    f.write_text(body, encoding="utf-8")
    with pytest.raises(RuleError, match=message):
        load_rules(f)


def test_rules_file_size_limit(tmp_path: Path) -> None:
    f = tmp_path / "huge.toml"
    f.write_bytes(b"#" * (1024 * 1024 + 1))
    with pytest.raises(RuleError, match="larger"):
        load_rules(f)
