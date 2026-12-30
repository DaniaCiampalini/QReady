from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from qready.core.catalog import resolve
from qready.core.models import Category, Severity
from qready.core.policy import ConfigError, MoscaOverride, Policy, load_config
from qready.core.risk import assess
from tests.conftest import NOW


def _algo(name: str):  # type: ignore[no-untyped-def]
    algo = resolve(name)
    assert algo is not None
    return algo


def test_defaults_and_overrides() -> None:
    p = Policy(override=[MoscaOverride(paths=["payments/**"], shelf_life_years=30)])
    assert p.for_path("web/app.py") == (10, 5)
    assert p.for_path("payments/core/keys.py") == (30, 5)


def test_load_config(tmp_path: Path) -> None:
    cfg_file = tmp_path / "qready.toml"
    cfg_file.write_text(
        "[policy]\ncrqc_years = 20\nfail_on = 'critical'\n"
        "[[policy.override]]\npaths = ['legacy/*']\nmigration_years = 12\n"
        "[scan]\nexclude = ['vendor/**']\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.policy.crqc_years == 20
    assert cfg.policy.fail_on is Severity.CRITICAL
    assert cfg.policy.for_path("legacy/x.c") == (10, 12)
    assert cfg.scan.excluded("vendor/lib/a.py")
    assert load_config(None).policy.crqc_years == 10


@pytest.mark.parametrize(
    "content",
    [
        "[policy]\nunknown = 1\n",
        "[policy]\ncrqc_years = -1\n",
        "not toml [",
        "[scan]\nmax_files = 0\n",
    ],
)
def test_bad_config(tmp_path: Path, content: str) -> None:
    f = tmp_path / "c.toml"
    f.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(f)


def test_config_limits(tmp_path: Path) -> None:
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * 300_000)
    with pytest.raises(ConfigError, match="larger"):
        load_config(big)
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.toml")


def test_classically_broken_is_critical() -> None:
    cat, sev, reason = assess(_algo("md5"), "a.py", Policy())
    assert (cat, sev) == (Category.CLASSICALLY_BROKEN, Severity.CRITICAL)
    assert "SHA-256" in reason


def test_resistant_is_inventory() -> None:
    assert assess(_algo("ML-KEM-768"), "a", Policy())[:2] == (Category.INVENTORY, Severity.INFO)


@pytest.mark.parametrize("name", ["aes-128-gcm", "aes"])
def test_symmetric_review(name: str) -> None:
    assert assess(_algo(name), "a", Policy())[:2] == (Category.SYMMETRIC_REVIEW, Severity.LOW)


def test_mosca_boundary() -> None:
    algo = _algo("ECDH")
    exposed = Policy(shelf_life_years=6, migration_years=5, crqc_years=10)
    boundary = Policy(shelf_life_years=5, migration_years=5, crqc_years=10)
    assert assess(algo, "a", exposed)[:2] == (Category.QUANTUM_KEY_ESTABLISHMENT, Severity.HIGH)
    cat, sev, reason = assess(algo, "a", boundary)
    assert (cat, sev) == (Category.QUANTUM_KEY_ESTABLISHMENT, Severity.MEDIUM)
    assert "<=" in reason


def test_unspecified_use() -> None:
    cat, _, reason = assess(_algo("EC"), "a", Policy())
    assert cat is Category.QUANTUM_UNSPECIFIED
    assert reason.startswith("EC: if used for encryption")


def test_signature_rules() -> None:
    algo = _algo("ECDSA")
    relaxed = Policy(migration_years=2, crqc_years=10)
    assert assess(algo, "a", relaxed, now=NOW)[:2] == (Category.QUANTUM_SIGNATURE, Severity.MEDIUM)
    slow = Policy(migration_years=10, crqc_years=10)
    assert assess(algo, "a", slow, now=NOW)[1] is Severity.HIGH
    long_cert = NOW + dt.timedelta(days=365 * 15)
    _, sev, reason = assess(algo, "a", relaxed, valid_until=long_cert, now=NOW)
    assert sev is Severity.HIGH
    assert "still valid after" in reason
