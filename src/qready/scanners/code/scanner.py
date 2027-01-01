"""Source code scanner built on tree-sitter and the TOML rule set."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import PurePosixPath

from qready.core.fs import SourceFile, looks_binary
from qready.core.models import (
    AlgorithmRecord,
    AssetType,
    Finding,
    Location,
    Severity,
    clip,
    fingerprint,
)
from qready.core.risk import assess
from qready.scanners.base import ScanContext
from qready.scanners.code.extract import (
    EXTENSIONS,
    Lang,
    calls,
    expand,
    javascript_aliases,
    parse,
    python_aliases,
)
from qready.scanners.code.rules import Rule, RuleSet, builtin_rules

MAX_SOURCE_BYTES = 2 * 1024 * 1024


def language_of(rel: str) -> Lang | None:
    return EXTENSIONS.get(PurePosixPath(rel).suffix.lower())


class CodeScanner:
    name = "code"

    def __init__(self, rules: RuleSet | None = None) -> None:
        ruleset = rules or builtin_rules()
        self._rules: dict[Lang, list[Rule]] = {lang: ruleset.for_language(lang) for lang in Lang}

    def wants(self, source: SourceFile, data: bytes) -> bool:
        return (
            language_of(source.rel) is not None
            and len(data) <= MAX_SOURCE_BYTES
            and not looks_binary(data)
        )

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        lang = language_of(source.rel)
        if lang is None:
            return
        rules = self._rules[lang]
        if not rules:
            return
        yield from self._scan(lang, rules, source, data, ctx)

    def _scan(
        self, lang: Lang, rules: list[Rule], source: SourceFile, data: bytes, ctx: ScanContext
    ) -> Iterator[Finding]:
        root = parse(data, lang)
        if lang is Lang.PYTHON:
            aliases = python_aliases(root)
        elif lang is Lang.JAVASCRIPT:
            aliases = javascript_aliases(data.decode("utf-8", "replace"))
        else:
            aliases = {}
        path = ctx.display_path(source.rel)
        for call in calls(root, lang):
            callee = expand(call.callee, aliases)
            for rule in rules:
                if not rule.matches(callee):
                    continue
                algo = rule.evaluate(call, callee)
                if algo is None:
                    continue
                category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
                if severity.rank < Severity.LOW.rank and rule.declared_non_security(call):
                    severity = Severity.LOW
                    reason = f"{reason} (declared not for security use, review the claim)"
                evidence = clip(call.text)
                yield Finding(
                    id=fingerprint(rule.id, source.rel, algo.name, " ".join(call.text.split())),
                    rule_id=rule.id,
                    scanner=self.name,
                    category=category,
                    severity=severity,
                    reason=reason,
                    asset_type=AssetType.ALGORITHM,
                    algorithm=AlgorithmRecord.of(algo),
                    location=Location(path=path, line=call.line, column=call.column),
                    evidence=evidence,
                    crypto_functions=list(rule.functions),
                )
                break
