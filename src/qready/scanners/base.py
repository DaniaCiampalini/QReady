"""Scanner interface. A scanner turns the bytes of one file into findings."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

from qready.core.fs import SourceFile
from qready.core.models import Finding
from qready.core.policy import Policy


@dataclass(frozen=True)
class ScanContext:
    policy: Policy
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    path_prefix: str = ""

    def display_path(self, rel: str) -> str:
        return f"{self.path_prefix}{rel}"


@runtime_checkable
class Scanner(Protocol):
    name: str

    def wants(self, source: SourceFile, data: bytes) -> bool: ...

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]: ...
