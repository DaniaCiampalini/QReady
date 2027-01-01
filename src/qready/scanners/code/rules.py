"""Detection rules: which calls are cryptographic and how to read their arguments."""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import replace
from importlib import resources
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from qready.core.catalog import FAMILIES, Algorithm, Primitive, normalize_mode, resolve
from qready.scanners.code.extract import Arg, Call, Lang

MAX_RULES_BYTES = 1024 * 1024


class RuleError(ValueError):
    pass


class ArgSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    position: int | None = Field(default=None, ge=0, le=32)
    keywords: list[str] = Field(default_factory=list)

    def pick(self, call: Call) -> Arg | None:
        for name in self.keywords:
            if name in call.kwargs:
                return call.kwargs[name]
        if self.position is not None and self.position < len(call.args):
            return call.args[self.position]
        return None


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    language: Lang
    callees: list[str] = Field(min_length=1)
    algorithm: str | None = None
    algorithm_arg: ArgSpec | None = None
    algorithm_from_callee: int | None = Field(default=None, le=-1, ge=-4)
    prefix: str = ""
    family: str | None = None
    primitive: Primitive | None = None
    key_size_arg: ArgSpec | None = None
    curve_arg: ArgSpec | None = None
    mode_arg: ArgSpec | None = None
    functions: list[str] = Field(default_factory=list)
    ignore_primitives: list[Primitive] = Field(default_factory=list)
    non_security_flag: ArgSpec | None = None

    @model_validator(mode="after")
    def _one_source(self) -> Rule:
        sources = [self.algorithm, self.algorithm_arg, self.algorithm_from_callee]
        if sum(s is not None for s in sources) != 1:
            raise ValueError(
                f"rule {self.id}: set exactly one of "
                "algorithm, algorithm_arg, algorithm_from_callee"
            )
        if self.family is not None and self.family not in FAMILIES:
            raise ValueError(f"rule {self.id}: unknown family {self.family}")
        if self.algorithm is not None and resolve(self.algorithm) is None:
            raise ValueError(
                f"rule {self.id}: algorithm {self.algorithm!r} is not in the catalogue"
            )
        return self

    def matches(self, callee: str) -> bool:
        for pattern in self.callees:
            if any(ch in pattern for ch in "*?["):
                if fnmatch.fnmatchcase(callee, pattern) or fnmatch.fnmatchcase(
                    callee, "*." + pattern
                ):
                    return True
            elif callee == pattern or callee.endswith("." + pattern):
                return True
        return False

    def declared_non_security(self, call: Call) -> bool:
        """True when the call says it is not used for security, e.g. usedforsecurity=False."""
        if self.non_security_flag is None:
            return False
        arg = self.non_security_flag.pick(call)
        return arg is not None and arg.text in {"False", "false"}

    def evaluate(self, call: Call, callee: str) -> Algorithm | None:
        if self.algorithm is not None:
            name: str | None = self.algorithm
        elif self.algorithm_arg is not None:
            arg = self.algorithm_arg.pick(call)
            name = arg.token if arg is not None else None
        else:
            parts = callee.removeprefix("new ").split(".")
            index = self.algorithm_from_callee if self.algorithm_from_callee is not None else -1
            name = parts[index] if len(parts) >= -index else None
        if not name:
            return None
        algo = resolve(self.prefix + name)
        if algo is None:
            return None
        if self.family is not None:
            algo = replace(algo, family=FAMILIES[self.family])
        if self.primitive is not None:
            algo = replace(algo, primitive_override=self.primitive)
        if self.key_size_arg is not None:
            arg = self.key_size_arg.pick(call)
            if arg is not None and arg.integer is not None and 0 < arg.integer <= 65536:
                algo = replace(algo, key_size=arg.integer)
        if self.curve_arg is not None:
            arg = self.curve_arg.pick(call)
            curve = resolve(arg.token) if arg is not None else None
            if curve is not None and curve.curve is not None:
                algo = replace(algo, curve=curve.curve)
        if self.mode_arg is not None:
            arg = self.mode_arg.pick(call)
            mode = normalize_mode(arg.token) if arg is not None else None
            if mode is not None:
                algo = replace(algo, mode=mode)
        if algo.primitive in self.ignore_primitives:
            return None
        return algo


class RuleSet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule: list[Rule]

    @model_validator(mode="after")
    def _unique_ids(self) -> RuleSet:
        ids = [r.id for r in self.rule]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate rule ids: {sorted(dupes)}")
        return self

    def for_language(self, lang: Lang) -> list[Rule]:
        return [r for r in self.rule if r.language is lang]

    def merged(self, other: RuleSet) -> RuleSet:
        return RuleSet(rule=[*self.rule, *other.rule])


def _parse(text: str, origin: str) -> RuleSet:
    try:
        return RuleSet.model_validate(tomllib.loads(text))
    except (tomllib.TOMLDecodeError, ValidationError) as exc:
        raise RuleError(f"invalid rules in {origin}: {exc}") from exc


def builtin_rules() -> RuleSet:
    text = resources.files("qready.scanners.code").joinpath("rules.toml").read_text("utf-8")
    return _parse(text, "built-in rules")


def load_rules(path: Path) -> RuleSet:
    raw = path.read_bytes()
    if len(raw) > MAX_RULES_BYTES:
        raise RuleError(f"{path} is larger than {MAX_RULES_BYTES} bytes")
    return _parse(raw.decode("utf-8"), str(path))
