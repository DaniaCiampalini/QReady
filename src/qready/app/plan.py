"""Migration plan: turns one or more stored scan reports into a prioritised list of work."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from qready.app.history import HistoryError, StoredScan, latest_by_target, load_report
from qready.core.deadlines import DUE_NOW, Profile, deadline_for
from qready.core.models import Category, Deadline, Finding, Severity

EXPIRY_WINDOW = timedelta(days=365)


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    advice: str
    categories: frozenset[Category]


SECTIONS = (
    Section(
        "fix-now",
        "Fix now",
        "Broken without a quantum computer, or a private key sitting in the tree. Each of "
        "these is a risk today.",
        frozenset({Category.CLASSICALLY_BROKEN, Category.EXPOSED_PRIVATE_KEY}),
    ),
    Section(
        "key-exchange",
        "Migrate key exchange and encryption",
        "Traffic and data protected by these can be recorded now and decrypted once a "
        "quantum computer exists (harvest now, decrypt later), so they come before signatures. "
        "Hybrid X25519MLKEM768 is the usual first step for TLS and SSH.",
        frozenset({Category.QUANTUM_KEY_ESTABLISHMENT}),
    ),
    Section(
        "signatures",
        "Migrate signatures",
        "A forged signature needs a quantum computer at the time of the attack, so these can "
        "follow key exchange; long-lived roots, firmware and documents go first.",
        frozenset({Category.QUANTUM_SIGNATURE}),
    ),
    Section(
        "review",
        "Review",
        "The algorithm or its use could not be pinned down, or the setting depends on a library "
        "default. Check each one by hand.",
        frozenset({Category.QUANTUM_UNSPECIFIED, Category.SYMMETRIC_REVIEW}),
    ),
)


#what a finding without an algorithm is about, and what to change it to
RULE_HINTS: dict[str, tuple[str, str]] = {
    "tls-config-protocol": ("TLS protocol versions", "TLSv1.2 and TLSv1.3 only"),
    "tls-config-cipher": ("TLS cipher suites", "ECDHE suites with AES-GCM or ChaCha20-Poly1305"),
    "tls-config-groups": ("TLS key exchange groups", "X25519MLKEM768 first, then X25519"),
    "ssh-config-kex": ("SSH key exchange", "mlkem768x25519-sha256 first"),
    "ssh-config-cipher": (
        "SSH ciphers",
        "chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com",
    ),
    "ssh-config-mac": ("SSH MACs", "hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com"),
    "ssh-kex": ("SSH key exchange", "mlkem768x25519-sha256 first"),
    "keystore-locked": ("PKCS#12 keystore", "check its contents with keytool or openssl"),
}


@dataclass(frozen=True)
class Item:
    finding: Finding
    target: str
    new: bool | None
    deadline: Deadline | None = None

    @property
    def asset(self) -> str:
        f = self.finding
        if f.certificate is not None:
            return f"certificate {f.certificate.subject}"
        if f.algorithm is not None:
            return f.algorithm.name
        return RULE_HINTS.get(f.rule_id, (f.rule_id, ""))[0]

    @property
    def where(self) -> str:
        loc = self.finding.location
        return f"{loc.path}:{loc.line}" if loc.line else loc.path

    @property
    def replacement(self) -> str:
        algo = self.finding.algorithm
        if self.finding.category is Category.EXPOSED_PRIVATE_KEY:
            return "remove the key from the tree and rotate it"
        if self.finding.category is Category.INVENTORY:
            return "the CNSA 2.0 parameter sets: ML-KEM-1024, ML-DSA-87, AES-256"
        if algo is not None:
            return algo.replacement
        return RULE_HINTS.get(self.finding.rule_id, ("", "see notes"))[1] or "see notes"

    @property
    def expires(self) -> datetime | None:
        cert = self.finding.certificate
        if cert is None:
            return None
        #reports written by other tools may carry naive timestamps; read them as utc
        when = cert.not_after
        return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


@dataclass
class TargetPlan:
    target: str
    scanned_at: datetime
    counts: dict[Severity, int]
    resistant: int
    total: int
    errors: int
    compared: bool
    fixed: list[Finding] = field(default_factory=list)
    new: int = 0


@dataclass
class Plan:
    generated_at: datetime
    targets: list[TargetPlan]
    sections: dict[str, list[Item]]
    replacements: list[tuple[str, int]]
    expiring: list[Item]
    profile: Profile = Profile.NIST

    @property
    def due(self) -> list[tuple[date, int, int]]:
        """(migrate-by date, items, of which overdue), earliest first. Broken algorithms and
        exposed private keys are left out: they are due now and listed under fix now."""
        dates: Counter[date] = Counter()
        late: Counter[date] = Counter()
        for items in self.sections.values():
            for item in items:
                if item.deadline is not None and item.finding.category not in DUE_NOW:
                    dates[item.deadline.migrate_by] += 1
                    late[item.deadline.migrate_by] += item.deadline.overdue
        return [(d, n, late[d]) for d, n in sorted(dates.items())]

    @property
    def open_items(self) -> int:
        return sum(len(items) for items in self.sections.values())


def _sort_key(item: Item) -> tuple[int, int, date, str, str, str]:
    f = item.finding
    by = item.deadline.migrate_by if item.deadline is not None else date.max
    return (0 if item.new else 1, f.severity.rank, by, item.target, f.location.path, f.id)


def build_plan(
    scans: list[StoredScan],
    previous: list[StoredScan] | None = None,
    *,
    now: datetime | None = None,
    deadlines: Profile = Profile.NIST,
) -> Plan:
    """One plan for all targets. A previous report for the same target marks findings as new
    and lists the ones that disappeared as fixed."""
    now = now or datetime.now(UTC)
    before = {s.target: s for s in previous or []}
    sections: dict[str, list[Item]] = {s.key: [] for s in SECTIONS}
    targets = []
    replacements: Counter[str] = Counter()
    expiring: list[Item] = []
    for scan in sorted(scans, key=lambda s: s.target):
        old = before.get(scan.target)
        old_ids = {f.id for f in old.findings} if old else None
        current = {f.id for f in scan.findings}
        plan = TargetPlan(
            target=scan.target,
            scanned_at=scan.finished_at,
            counts=Counter(f.severity for f in scan.findings),
            resistant=sum(1 for f in scan.findings if f.category is Category.INVENTORY),
            total=len(scan.findings),
            errors=len(scan.errors),
            compared=old is not None,
            fixed=[
                f
                for f in (old.findings if old else [])
                if f.id not in current and f.category is not Category.INVENTORY
            ],
        )
        for f in scan.findings:
            #recomputed, so one plan uses one profile whatever each scan was run with
            due = deadline_for(f, deadlines, now.date())
            if f.category is Category.INVENTORY and due is None:
                continue
            item = Item(f, scan.target, None if old_ids is None else f.id not in old_ids, due)
            plan.new += 1 if item.new else 0
            #quantum-resistant but below a profile's parameters, such as ML-KEM-768 for cnsa2
            section = next(
                (s for s in SECTIONS if f.category in s.categories), SECTIONS[-1]
            )
            sections[section.key].append(item)
            if section.key in {"key-exchange", "signatures"}:
                replacements[item.replacement] += 1
            if item.expires is not None and item.expires <= now + EXPIRY_WINDOW:
                expiring.append(item)
        targets.append(plan)
    for items in sections.values():
        items.sort(key=_sort_key)
    expiring.sort(key=lambda i: (i.expires or now, i.where))
    return Plan(now, targets, sections, replacements.most_common(), expiring, deadlines)


def load_inputs(
    reports: list[Path], store: Path | None
) -> tuple[list[StoredScan], list[StoredScan]]:
    """Scans to plan from and, for a store, the scan before each one."""
    if store is not None:
        latest, previous = latest_by_target(store)
        if not latest:
            raise HistoryError(f"{store} holds no scan reports")
        return latest, previous
    scans = [load_report(p) for p in reports]
    if not scans:
        raise HistoryError("give at least one JSON report or --store")
    names = [s.target for s in scans]
    if len(set(names)) != len(names):
        raise HistoryError("two reports have the same target; scan them with distinct --name")
    return scans, []
