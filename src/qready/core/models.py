"""Findings: one detected use of cryptography, with where it was found and how bad it is."""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from qready.core.catalog import Algorithm


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    def at_least(self, other: Severity) -> bool:
        return self.rank <= other.rank


class Category(StrEnum):
    CLASSICALLY_BROKEN = "QR001"
    QUANTUM_KEY_ESTABLISHMENT = "QR002"
    QUANTUM_SIGNATURE = "QR003"
    QUANTUM_UNSPECIFIED = "QR004"
    SYMMETRIC_REVIEW = "QR005"
    EXPOSED_PRIVATE_KEY = "QR006"
    INVENTORY = "QR100"


CATEGORY_TITLES: dict[Category, str] = {
    Category.CLASSICALLY_BROKEN: "Cryptography that is broken without a quantum computer",
    Category.QUANTUM_KEY_ESTABLISHMENT: (
        "Key establishment or encryption broken by Shor's algorithm"
    ),
    Category.QUANTUM_SIGNATURE: "Digital signature broken by Shor's algorithm",
    Category.QUANTUM_UNSPECIFIED: "Public key algorithm broken by Shor's algorithm, usage unknown",
    Category.SYMMETRIC_REVIEW: "Symmetric key size below 192 bits or not determinable",
    Category.EXPOSED_PRIVATE_KEY: "Private key stored in the scanned tree",
    Category.INVENTORY: "Quantum-resistant cryptography (inventory only)",
}


class AssetType(StrEnum):
    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    KEY = "related-crypto-material"


class AlgorithmRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    family: str
    primitive: str
    status: str
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    hash: str | None = None
    classical_security: int | None = None
    nist_quantum_level: int | None = None
    replacement: str

    @classmethod
    def of(cls, algo: Algorithm) -> AlgorithmRecord:
        return cls(
            name=algo.name,
            family=algo.family.name,
            primitive=algo.primitive.value,
            status=algo.status.value,
            key_size=algo.key_size,
            curve=algo.curve,
            mode=algo.mode,
            padding=algo.padding,
            hash=algo.hash,
            classical_security=algo.classical_security,
            nist_quantum_level=algo.nist_quantum_level,
            replacement=algo.replacement,
        )


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str = Field(description="POSIX path relative to the scan root, layer prefixed for images")
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)


class CertificateInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    subject: str
    issuer: str
    serial: str
    not_before: datetime
    not_after: datetime
    signature_algorithm: AlgorithmRecord | None
    public_key_algorithm: AlgorithmRecord | None
    fingerprint_sha256: str


class KeyInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: str = Field(pattern="^(public|private)$")
    encrypted: bool = False
    fingerprint_sha256: str | None = Field(
        default=None, description="SHA-256 of the DER SubjectPublicKeyInfo, never the key itself"
    )


class Deadline(BaseModel):
    """When a published transition plan expects this asset to be migrated."""

    model_config = ConfigDict(frozen=True)

    profile: str
    migrate_by: date
    overdue: bool
    stage: str = Field(max_length=200)
    source: str = Field(max_length=200)


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    rule_id: str
    scanner: str
    category: Category
    severity: Severity
    reason: str
    asset_type: AssetType
    algorithm: AlgorithmRecord | None
    location: Location
    evidence: str = Field(max_length=240)
    crypto_functions: list[str] = Field(default_factory=list)
    certificate: CertificateInfo | None = None
    key: KeyInfo | None = None
    deadline: Deadline | None = None


def fingerprint(*parts: str) -> str:
    """Stable id from the path inside the scan root (or inside the layer), the rule and the
    snippet. Line numbers and layer digests are left out, so moving code or rebuilding an
    image does not turn known findings into new ones."""
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8", "surrogateescape"))
        h.update(b"\x00")
    return h.hexdigest()[:20]


def clip(text: str, limit: int = 200) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."
