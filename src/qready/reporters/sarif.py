"""SARIF 2.1.0 output for GitHub code scanning and other SAST consumers."""

from __future__ import annotations

from typing import Any

from qready import __version__
from qready.app.scan import ScanResult
from qready.core.models import CATEGORY_TITLES, Category, Finding, Severity

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}
#github orders alerts by this score, 0.0 to 10.0
_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
_INFO_URI = "https://github.com/DaniaCiampalini/qready/blob/main/docs/rules.md"


def _rule(category: Category) -> dict[str, Any]:
    return {
        "id": category.value,
        "name": category.name.title().replace("_", ""),
        "shortDescription": {"text": CATEGORY_TITLES[category]},
        "helpUri": f"{_INFO_URI}#{category.value.lower()}",
        "properties": {"tags": ["security", "cryptography", "post-quantum"]},
    }


def _result(f: Finding, index: dict[Category, int], new_ids: set[str] | None) -> dict[str, Any]:
    region: dict[str, Any] = {}
    if f.location.line is not None:
        region["startLine"] = f.location.line
    if f.location.column is not None:
        region["startColumn"] = f.location.column
    physical: dict[str, Any] = {"artifactLocation": {"uri": f.location.path}}
    if region:
        physical["region"] = region
    props: dict[str, Any] = {"severity": f.severity.value, "rule": f.rule_id}
    if f.algorithm is not None:
        props["algorithm"] = f.algorithm.name
        props["replacement"] = f.algorithm.replacement
    if f.deadline is not None:
        props["migrateBy"] = f.deadline.migrate_by.isoformat()
        props["deadlineSource"] = f.deadline.source
    result: dict[str, Any] = {
        "ruleId": f.category.value,
        "ruleIndex": index[f.category],
        "level": _LEVEL[f.severity],
        "message": {"text": f.reason},
        "locations": [{"physicalLocation": physical}],
        "partialFingerprints": {"qready/v1": f.id},
        "properties": props,
    }
    if new_ids is not None:
        result["baselineState"] = "new" if f.id in new_ids else "unchanged"
    return result


def to_sarif(result: ScanResult, *, include_info: bool = False) -> dict[str, Any]:
    findings = [f for f in result.findings if include_info or f.severity is not Severity.INFO]
    used = sorted({f.category for f in findings}, key=lambda c: c.value)
    index = {c: i for i, c in enumerate(used)}
    rules = []
    for c in used:
        rule = _rule(c)
        worst = min((f.severity for f in findings if f.category is c), key=lambda s: s.rank)
        rule["properties"]["security-severity"] = _SCORE[worst]
        rules.append(rule)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qready",
                        "version": __version__,
                        "informationUri": "https://github.com/DaniaCiampalini/qready",
                        "rules": rules,
                    }
                },
                "results": [_result(f, index, result.new_ids) for f in findings],
                "invocations": [
                    {
                        "executionSuccessful": not result.errors and not result.truncated,
                        "startTimeUtc": result.started_at.isoformat(),
                        "endTimeUtc": result.finished_at.isoformat(),
                    }
                ],
            }
        ],
    }
