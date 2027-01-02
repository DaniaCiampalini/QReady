"""Migration deadlines taken from published transition plans.

Each profile turns a finding into the date by which that plan expects the asset to be
migrated. The dates come from these documents, read on 2 January 2027:

- NIST, Accelerating Cryptographic Algorithm Transition Timelines (30 December 2026), and
  the timelines at csrc.nist.gov/projects/crypto-transitions/timelines, which supersede the
  transition guidance in SP 800-131A and IR 8547. Elliptic curves under 384 bits (P-224,
  P-256, Ed25519 and the like) are deprecated now and disallowed after 2027; RSA of 2048 bits
  or more, P-384 and larger curves, Ed448 and safe-prime finite-field DH are acceptable through
  2028, deprecated from 2029 and disallowed after 2032; DSA is disallowed.
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, October 2026),
  section 4.1, kept as the profile nist-ir8547: quantum-vulnerable signatures and key
  establishment deprecated after 2030 and disallowed after 2035.
- NSA, Announcing the Commercial National Security Algorithm Suite 2.0 (September 2022) and
  the CNSA 2.0 FAQ version 2.1 (December 2024): CNSA 2.0 is mandated from 31 December 2031
  unless otherwise noted; web browsers, servers and cloud services use it exclusively by
  2033. The parameters are ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512, and
  SLH-DSA is not part of the suite. NSA's advisory of 2 December 2026 asks national security
  system owners to accelerate the move; it sets no new dates.
- NIS Cooperation Group, A Coordinated Implementation Roadmap for the Transition to
  Post-Quantum Cryptography (June 2025): high-risk use cases migrated no later than the end
  of 2030, the rest by the end of 2035.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from qready.core.models import AlgorithmRecord, Category, Deadline, Finding


class Profile(StrEnum):
    NIST = "nist"
    NIST_IR8547 = "nist-ir8547"
    CNSA2 = "cnsa2"
    EU = "eu"
    EU_HIGH_RISK = "eu-high-risk"
    NONE = "none"


NIST_SOURCE = "NIST crypto transition timelines (30 December 2026)"
IR8547_SOURCE = "NIST IR 8547 (October 2026), section 4.1, superseded in December 2026"
CNSA_SOURCE = "NSA CNSA 2.0 advisory (September 2022) and FAQ v2.1 (December 2024)"
EU_SOURCE = "NIS Cooperation Group PQC roadmap (June 2025)"
NOW_SOURCE = "no transition period applies"

NIST_SMALL_CURVES_BY = date(2027, 12, 31)
NIST_DEPRECATED_AFTER = date(2028, 12, 31)
NIST_DISALLOWED_AFTER = date(2032, 12, 31)
IR8547_DEPRECATED_AFTER = date(2030, 12, 31)
IR8547_DISALLOWED_AFTER = date(2035, 12, 31)
CNSA_MANDATED = date(2031, 12, 31)
#"exclusively use cnsa 2.0 by 2033", read as the start of that year
CNSA_WEB = date(2033, 1, 1)
EU_HIGH_RISK_BY = date(2030, 12, 31)
EU_ALL_BY = date(2035, 12, 31)

#due now under every profile: broken algorithms and private keys lying in the tree
DUE_NOW = frozenset({Category.CLASSICALLY_BROKEN, Category.EXPOSED_PRIVATE_KEY})

_CURVE_FAMILIES = {"EC", "ECDSA", "ECDH", "EdDSA"}
_CNSA_OK = {"ML-KEM-1024", "ML-DSA-87", "SecP384r1MLKEM1024"}
_PQ_FAMILIES = {"ML-KEM", "ML-DSA", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
_NOT_IN_CNSA = {
    "SLH-DSA": "SLH-DSA is not part of CNSA 2.0; use ML-DSA-87, or LMS or XMSS for firmware",
    "sntrup761x25519": "sntrup761 is not part of CNSA 2.0; use ML-KEM-1024",
    "ChaCha20-Poly1305": "CNSA 2.0 allows only AES-256 for encryption",
    "SHA-3": "CNSA 2.0 allows SHA-3 only inside hardware; use SHA-384 or SHA-512",
    "BLAKE2": "BLAKE2 is not part of CNSA 2.0; use SHA-384 or SHA-512",
}
_CNSA_HASHES = ("SHA-384", "SHA-512")


def _vulnerable(f: Finding) -> bool:
    return f.algorithm is not None and f.algorithm.status == "quantum-vulnerable"


def _make(profile: Profile, by: date, stage: str, source: str, today: date) -> Deadline:
    return Deadline(
        profile=profile.value, migrate_by=by, overdue=today > by, stage=stage, source=source
    )


def _now(f: Finding, profile: Profile, today: date) -> Deadline:
    stage = (
        "private key in the tree: remove and rotate it now"
        if f.category is Category.EXPOSED_PRIVATE_KEY
        else "insecure today"
    )
    return _make(profile, today, stage, NOW_SOURCE, today)


def _small_curve(algo: AlgorithmRecord) -> bool | None:
    """True for a curve under 384 bits, None when the curve is not known."""
    if algo.classical_security is None:
        return None
    return algo.classical_security < 192


def _nist(f: Finding, today: date) -> Deadline | None:
    algo = f.algorithm
    if algo is None or not _vulnerable(f):
        return None
    if algo.family == "DSA":
        return _make(Profile.NIST, today, "DSA is disallowed", NIST_SOURCE, today)
    if algo.family in _CURVE_FAMILIES and _small_curve(algo) is not False:
        #an unknown curve gets the earlier date, since most deployed curves are under 384 bits
        unknown = "curve not determined; " if _small_curve(algo) is None else ""
        stage = (
            f"{unknown}curves under 384 bits are deprecated now and disallowed after 2027"
            if today <= NIST_SMALL_CURVES_BY
            else f"{unknown}curves under 384 bits are disallowed since 2028"
        )
        return _make(Profile.NIST, NIST_SMALL_CURVES_BY, stage, NIST_SOURCE, today)
    if today <= NIST_DEPRECATED_AFTER:
        stage = "acceptable through 2028, deprecated from 2029, disallowed after 2032"
    elif today <= NIST_DISALLOWED_AFTER:
        stage = "deprecated; disallowed after 2032"
    else:
        stage = "disallowed since 2033"
    return _make(Profile.NIST, NIST_DISALLOWED_AFTER, stage, NIST_SOURCE, today)


def _ir8547(f: Finding, today: date) -> Deadline | None:
    if not _vulnerable(f):
        return None
    if today <= IR8547_DEPRECATED_AFTER:
        stage = "approved until the end of 2030, then deprecated; disallowed after 2035"
    elif today <= IR8547_DISALLOWED_AFTER:
        stage = "deprecated; disallowed after 2035"
    else:
        stage = "disallowed since 2036"
    return _make(Profile.NIST_IR8547, IR8547_DISALLOWED_AFTER, stage, IR8547_SOURCE, today)


def _web_facing(f: Finding) -> bool:
    #https endpoints and web server configuration; mail, directory and database servers
    #fall under the general cnsa 2.0 date
    return f.location.path.startswith("tls://") or f.rule_id.startswith("tls-config")


def _cnsa_reason(algo: AlgorithmRecord) -> str | None:
    if algo.family in _NOT_IN_CNSA:
        return _NOT_IN_CNSA[algo.family]
    if algo.family in _PQ_FAMILIES and algo.name not in _CNSA_OK:
        return f"{algo.name} is below the CNSA 2.0 parameters (ML-KEM-1024, ML-DSA-87)"
    if algo.family == "AES":
        if algo.key_size is None:
            return "AES key size not determined; CNSA 2.0 requires AES-256"
        if algo.key_size < 256:
            return "CNSA 2.0 requires AES-256"
    if algo.family in {"SHA-2", "HMAC"} and not algo.name.endswith(_CNSA_HASHES):
        return f"{algo.name}: CNSA 2.0 requires SHA-384 or SHA-512"
    return None


def _cnsa(f: Finding, today: date) -> Deadline | None:
    algo = f.algorithm
    if algo is None:
        return None
    if _vulnerable(f):
        if _web_facing(f):
            return _make(Profile.CNSA2, CNSA_WEB, "web servers and cloud services: CNSA 2.0 "
                         "only by 2033", CNSA_SOURCE, today)
        return _make(Profile.CNSA2, CNSA_MANDATED, "CNSA 2.0 mandated from 31 December 2031",
                     CNSA_SOURCE, today)
    reason = _cnsa_reason(algo)
    if reason is None:
        return None
    return _make(Profile.CNSA2, CNSA_MANDATED, reason, CNSA_SOURCE, today)


def _eu(f: Finding, profile: Profile, today: date) -> Deadline | None:
    if not _vulnerable(f):
        return None
    if profile is Profile.EU_HIGH_RISK:
        return _make(profile, EU_HIGH_RISK_BY, "high-risk use cases migrated by the end of 2030",
                     EU_SOURCE, today)
    return _make(profile, EU_ALL_BY, "all use cases migrated by the end of 2035; high-risk "
                 "ones by the end of 2030", EU_SOURCE, today)


def deadline_for(f: Finding, profile: Profile, today: date) -> Deadline | None:
    """The deadline for one finding, or None when the profile sets no date for it."""
    if profile is Profile.NONE:
        return None
    if f.category in DUE_NOW:
        return _now(f, profile, today)
    if profile is Profile.NIST:
        return _nist(f, today)
    if profile is Profile.NIST_IR8547:
        return _ir8547(f, today)
    if profile is Profile.CNSA2:
        return _cnsa(f, today)
    return _eu(f, profile, today)


def with_deadlines(findings: list[Finding], profile: Profile, today: date) -> list[Finding]:
    return [f.model_copy(update={"deadline": deadline_for(f, profile, today)}) for f in findings]
