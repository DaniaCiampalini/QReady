"""Turns an algorithm and its context into a category, a severity and a reason."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from qready.core.catalog import Algorithm, Primitive, QuantumStatus
from qready.core.models import Category, Severity
from qready.core.policy import Policy

_KEY_ESTABLISHMENT = {Primitive.PKE, Primitive.KEM, Primitive.KEY_AGREE}


def assess(
    algo: Algorithm,
    path: str,
    policy: Policy,
    *,
    valid_until: datetime | None = None,
    now: datetime | None = None,
) -> tuple[Category, Severity, str]:
    status = algo.status
    if status is QuantumStatus.CLASSICALLY_BROKEN:
        return (
            Category.CLASSICALLY_BROKEN,
            Severity.CRITICAL,
            f"{algo.name} is insecure today; replace with {algo.replacement}",
        )
    if status is QuantumStatus.QUANTUM_RESISTANT:
        return Category.INVENTORY, Severity.INFO, f"{algo.name} is considered quantum-resistant"
    if status in {QuantumStatus.QUANTUM_WEAKENED, QuantumStatus.UNKNOWN}:
        detail = (
            "key size could not be determined"
            if status is QuantumStatus.UNKNOWN
            else "Grover's algorithm halves the effective key length"
        )
        return Category.SYMMETRIC_REVIEW, Severity.LOW, f"{algo.name}: {detail}; prefer AES-256"

    shelf, migration = policy.for_path(path)
    z = policy.crqc_years
    if algo.primitive is Primitive.SIGNATURE:
        horizon = (now or datetime.now(UTC)) + timedelta(days=365.25 * z)
        outlives = valid_until is not None and valid_until > horizon
        too_slow = migration >= z
        if outlives:
            why = f"still valid after the assumed CRQC date ({z:g} years from now)"
        elif too_slow:
            why = f"migration ({migration:g} years) would not finish before a CRQC ({z:g} years)"
        else:
            why = "signatures can be forged once a CRQC exists"
        return (
            Category.QUANTUM_SIGNATURE,
            Severity.HIGH if outlives or too_slow else Severity.MEDIUM,
            f"{algo.name}: {why}; migrate to {algo.replacement}",
        )

    category = (
        Category.QUANTUM_KEY_ESTABLISHMENT
        if algo.primitive in _KEY_ESTABLISHMENT
        else Category.QUANTUM_UNSPECIFIED
    )
    exposed = shelf + migration > z
    mosca = f"shelf life {shelf:g} + migration {migration:g} {'>' if exposed else '<='} {z:g} years"
    subject = (
        "traffic recorded today"
        if category is Category.QUANTUM_KEY_ESTABLISHMENT
        else "if used for encryption or key exchange, traffic recorded today"
    )
    why = (
        f"{subject} can be decrypted later ({mosca})"
        if exposed
        else f"vulnerable to Shor's algorithm ({mosca})"
    )
    return (
        category,
        Severity.HIGH if exposed else Severity.MEDIUM,
        f"{algo.name}: {why}; migrate to {algo.replacement}",
    )
