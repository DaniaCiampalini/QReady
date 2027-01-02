"""Scan policy: Mosca parameters, per-path overrides and scan limits, loaded from TOML."""

from __future__ import annotations

import fnmatch
import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from qready.core.deadlines import Profile
from qready.core.models import Severity

MAX_CONFIG_BYTES = 256 * 1024


class ConfigError(ValueError):
    pass


class MoscaOverride(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    paths: list[str] = Field(min_length=1)
    shelf_life_years: float | None = Field(default=None, ge=0, le=200)
    migration_years: float | None = Field(default=None, ge=0, le=100)


class Policy(BaseModel):
    """Mosca's inequality: data is at risk when shelf life + migration time > time to a CRQC.

    The defaults are deliberately pessimistic. `crqc_years` is an assumption that
    belongs to the organisation's own threat assessment, not to this tool.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    shelf_life_years: float = Field(default=10, ge=0, le=200)
    migration_years: float = Field(default=5, ge=0, le=100)
    crqc_years: float = Field(default=10, gt=0, le=100)
    fail_on: Severity = Severity.HIGH
    #which published transition plan sets the migrate-by dates
    deadlines: Profile = Profile.NIST
    override: list[MoscaOverride] = Field(default_factory=list)

    def for_path(self, path: str) -> tuple[float, float]:
        shelf, migration = self.shelf_life_years, self.migration_years
        for rule in self.override:
            if any(fnmatch.fnmatchcase(path, pattern) for pattern in rule.paths):
                shelf = rule.shelf_life_years if rule.shelf_life_years is not None else shelf
                migration = rule.migration_years if rule.migration_years is not None else migration
        return shelf, migration


class ScanLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    exclude: list[str] = Field(default_factory=lambda: [".git/**", "**/.git/**"])
    max_file_bytes: int = Field(default=5 * 1024**2, gt=0, le=1024**3)
    max_files: int = Field(default=200_000, gt=0)
    max_findings: int = Field(default=100_000, gt=0)
    max_layers: int = Field(default=256, gt=0, le=4096)
    max_layer_bytes: int = Field(default=4 * 1024**3, gt=0)
    max_layer_unpacked_bytes: int = Field(default=8 * 1024**3, gt=0)

    def excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatchcase(path, pattern) for pattern in self.exclude)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy: Policy = Field(default_factory=Policy)
    scan: ScanLimits = Field(default_factory=ScanLimits)


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{path} is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        return Config.model_validate(tomllib.loads(raw.decode("utf-8")))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, ValidationError) as exc:
        raise ConfigError(f"invalid configuration in {path}: {exc}") from exc
