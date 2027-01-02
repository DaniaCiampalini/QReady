"""Probe use case: connect to explicitly named TLS and SSH endpoints and rate what they offer."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime

from qready.app.scan import ScanResult, _finish
from qready.core.catalog import FAMILIES, Algorithm, Primitive
from qready.core.fs import WalkStats
from qready.core.models import (
    AlgorithmRecord,
    AssetType,
    Category,
    Finding,
    Location,
    Severity,
    clip,
    fingerprint,
)
from qready.core.policy import Config
from qready.core.risk import assess
from qready.probes import ssh, tls
from qready.probes.net import ProbeError
from qready.probes.targets import Target
from qready.scanners.base import ScanContext
from qready.scanners.certs import certificate_finding

MAX_WORKERS = 4
DEFAULT_TIMEOUT = 5.0


def _finding(
    rule: str,
    scanner: str,
    path: str,
    algo: Algorithm | None,
    verdict: tuple[Category, Severity, str],
    evidence: str,
    functions: list[str],
) -> Finding:
    category, severity, reason = verdict
    return Finding(
        id=fingerprint(rule, path, algo.name if algo else evidence),
        rule_id=rule,
        scanner=scanner,
        category=category,
        severity=severity,
        reason=reason,
        asset_type=AssetType.ALGORITHM,
        algorithm=AlgorithmRecord.of(algo) if algo else None,
        location=Location(path=path),
        evidence=clip(evidence),
        crypto_functions=functions,
    )


def _milder(a: Severity, b: Severity) -> Severity:
    return a if a.rank >= b.rank else b


Verdict = tuple[Category, Severity, str]


def _suite_algorithm(suite: int | None) -> Algorithm:
    kex = tls.SUITE_KEX.get(suite or 0, "ECDH")
    if kex == "RSA":
        #rsa key transport: the premaster secret is encrypted to the server key
        return Algorithm(FAMILIES["RSA"], primitive_override=Primitive.PKE)
    return Algorithm(FAMILIES[kex])


def _tls_kex(
    reply: tls.ServerReply, pq: tls.ServerReply | None, path: str, ctx: ScanContext
) -> tuple[Algorithm, Verdict]:
    if reply.version != "TLS 1.3" or reply.group is None:
        algo = _suite_algorithm(reply.cipher_suite)
        if reply.version in {"TLS 1.0", "TLS 1.1"}:
            return algo, (
                Category.CLASSICALLY_BROKEN,
                Severity.CRITICAL,
                f"server negotiates {reply.version}, deprecated by RFC 8996",
            )
        category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
        why = f"{reply.version} only; hybrid post-quantum key exchange needs TLS 1.3. {reason}"
        return algo, (category, severity, why)
    algo = tls.group_algorithm(reply.group)
    category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
    if reply.group in tls.PQ_GROUPS:
        return algo, (category, severity, f"negotiated {algo.name}; {reason}")
    if pq is not None and pq.group == tls.X25519MLKEM768:
        #offered first with a share and still refused, so real clients get this too
        return algo, (
            category,
            severity,
            f"supports X25519MLKEM768 but chose {algo.name} when both were offered, so "
            f"clients that prefer the hybrid still get a classical key exchange. {reason}",
        )
    if pq is not None and pq.group in tls.PQ_GROUPS:
        preferred = tls.GROUPS[pq.group].name
        return algo, (
            category,
            _milder(severity, Severity.MEDIUM),
            f"supports {preferred}, which qready listed after the classical groups, and "
            f"chose {algo.name}; clients that list {preferred} first get the hybrid. {reason}",
        )
    refused = pq.alert_name if pq is not None and pq.alert is not None else "no hybrid group"
    return algo, (
        category,
        severity,
        f"no hybrid post-quantum group accepted ({refused}); negotiated {algo.name}. {reason}",
    )


def tls_findings(target: Target, report: tls.TlsReport, ctx: ScanContext) -> list[Finding]:
    path = target.url
    out: list[Finding] = []
    pq = report.pq
    reply = next(
        (r for r in (report.default, report.legacy) if tls.usable(r)),
        pq if pq is not None and pq.group in tls.PQ_GROUPS else None,
    )
    if reply is not None:
        algo, verdict = _tls_kex(reply, pq, path, ctx)
        group = f", group {tls.GROUPS[reply.group].name}" if reply.group is not None else ""
        suite = f", suite {reply.cipher_suite:#06x}" if reply.cipher_suite is not None else ""
        evidence = f"{reply.version}{group}{suite}"
        out.append(_finding("tls-kex", "tls", path, algo, verdict, evidence, ["keyderive"]))
    if report.certificate is not None:
        out.append(
            certificate_finding(
                report.certificate, rel=path, path=path, line=None, ctx=ctx, scanner="tls"
            )
        )
    return out


def _same_key_type(algorithm: str, kind: str) -> bool:
    if kind == "ssh-rsa":
        return algorithm in {"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
    return algorithm == kind


def ssh_findings(target: Target, kexinit: ssh.KexInit, ctx: ScanContext) -> list[Finding]:
    path = target.url
    out: list[Finding] = []
    names = [n for n in kexinit.kex if not ssh.PSEUDO_KEX.fullmatch(n)]
    evidence = f"{kexinit.software}; kex {','.join(names)}"
    pq_names = [n for n in names if n in ssh.PQ_KEX]
    pq_algo = ssh.kex_algorithm(pq_names[0]) if pq_names else None
    if pq_algo is not None:
        algo = pq_algo
        category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
        verdict = (category, severity, f"offers {', '.join(pq_names)}; {reason}")
        out.append(_finding("ssh-kex", "ssh", path, algo, verdict, evidence, ["keyderive"]))
    else:
        #deprecated methods get their own finding below, so rate the best of the rest
        ranked = sorted(names, key=lambda n: ssh.weak_kex(n) is not None)
        classical = [a for a in map(ssh.kex_algorithm, ranked) if a is not None]
        if classical:
            algo = classical[0]
            category, severity, reason = assess(algo, path, ctx.policy, now=ctx.now)
            verdict = (
                category,
                severity,
                f"no post-quantum key exchange offered; recorded sessions can be decrypted "
                f"once a CRQC exists. {reason}",
            )
            out.append(_finding("ssh-kex", "ssh", path, algo, verdict, evidence, ["keyderive"]))
        else:
            verdict = (
                Category.QUANTUM_UNSPECIFIED,
                Severity.MEDIUM,
                "no key exchange method recognised; review the list manually",
            )
            out.append(_finding("ssh-kex", "ssh", path, None, verdict, evidence, ["keyderive"]))
    for name in names:
        level = ssh.weak_kex(name)
        if level is not None:
            weak = ssh.kex_algorithm(name)
            verdict = (
                Category.CLASSICALLY_BROKEN,
                Severity.CRITICAL,
                f"{name} is deprecated: RFC 9142 says {level}",
            )
            out.append(
                _finding("ssh-kex-weak", "ssh", path, weak, verdict, name, ["keyderive"])
            )
    seen: set[str] = set()
    for name in kexinit.host_keys:
        host_algo = ssh.host_key_algorithm(name)
        if host_algo is None or host_algo.name in seen:
            continue
        seen.add(host_algo.name)
        evidence = name
        key = kexinit.host_key
        if key is not None and key.bits and _same_key_type(name, key.kind):
            #the size comes from the key the server sent, not from the algorithm name
            host_algo = replace(host_algo, key_size=key.bits)
            evidence = f"{name}; {key.bits}-bit host key {key.fingerprint}"
        elif kexinit.host_key_error and name in ssh.SIZED_HOST_KEYS:
            evidence = f"{name}; host key size not read: {kexinit.host_key_error}"
        category, severity, reason = assess(host_algo, path, ctx.policy, now=ctx.now)
        verdict = (category, severity, f"host key type {name}: {reason}")
        out.append(
            _finding("ssh-hostkey", "ssh", path, host_algo, verdict, evidence, ["sign"])
        )
    return out


def _probe_one(
    target: Target, ctx: ScanContext, timeout: float, with_certificate: bool
) -> tuple[list[Finding], list[tuple[str, str]]]:
    try:
        return _probe(target, ctx, timeout, with_certificate)
    except Exception as exc:
        #a bug triggered by one server must cost that endpoint, not the whole run
        return [], [(target.url, f"internal error: {type(exc).__name__}")]


def _probe(
    target: Target, ctx: ScanContext, timeout: float, with_certificate: bool
) -> tuple[list[Finding], list[tuple[str, str]]]:
    if target.scheme == "ssh":
        try:
            kexinit = ssh.probe(target, timeout)
        except ProbeError as exc:
            return [], [(target.url, str(exc))]
        #a failed host key exchange only leaves the rsa size unknown, noted in the evidence
        return ssh_findings(target, kexinit, ctx), []
    report, errors = tls.probe(target, timeout, with_certificate=with_certificate)
    failed = [(target.url, e) for e in errors]
    try:
        return tls_findings(target, report, ctx), failed
    except Exception as exc:
        #a certificate the rating code cannot handle must not hide the key exchange finding
        failed.append((target.url, f"certificate not rated: {type(exc).__name__}"))
        return tls_findings(target, replace(report, certificate=None), ctx), failed


def probe_targets(
    targets: Sequence[Target],
    config: Config,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    with_certificate: bool = True,
    now: datetime | None = None,
) -> ScanResult:
    started = datetime.now(UTC)
    ctx = ScanContext(policy=config.policy, now=now or started)
    findings: list[Finding] = []
    errors: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets)) or 1) as pool:
        jobs = [pool.submit(_probe_one, t, ctx, timeout, with_certificate) for t in targets]
        for job in jobs:
            found, failed = job.result()
            findings.extend(found)
            errors.extend(failed)
    name = ", ".join(t.url for t in targets[:3]) + (" ..." if len(targets) > 3 else "")
    #the store keeps target names up to 500 characters
    name = name if len(name) <= 480 else name[:476] + " ..."
    result = _finish(name, findings, WalkStats(), started, errors, truncated=False, ctx=ctx)
    result.endpoints = [t.url for t in targets]
    return result
