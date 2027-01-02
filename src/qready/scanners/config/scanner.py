"""Finds TLS and SSH configuration files and rates the settings in them."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from qready.core.catalog import Algorithm
from qready.core.fs import SourceFile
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
from qready.core.risk import assess
from qready.probes import ssh as ssh_names
from qready.scanners.base import ScanContext
from qready.scanners.config.parse import (
    ConfigError,
    Statement,
    parse_apache,
    parse_haproxy,
    parse_nginx,
    parse_openssl_cnf,
    parse_ssh,
)
from qready.scanners.config.tls import TlsSettings, Verdict, verdicts

_SNIFF = 256 * 1024
_NGINX = re.compile(rb"^\s*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_certificate)\s", re.M)
_APACHE = re.compile(
    rb"^\s*(SSLProtocol|SSLCipherSuite|SSLEngine|SSLOpenSSLConfCmd)\s", re.M | re.I
)
_HAPROXY = re.compile(rb"^\s*(ssl-default-bind-\w+|bind\s.*\sssl(\s|$))", re.M)
_OPENSSL = re.compile(rb"^\s*(CipherString|MinProtocol|Groups)\s*=", re.M)
_SSH_CIPHERS = {
    "3des-cbc": "3DES",
    "blowfish-cbc": "Blowfish",
    "cast128-cbc": "CAST-128",
    "arcfour": "RC4",
    "arcfour128": "RC4",
    "arcfour256": "RC4",
}


def config_kind(source: SourceFile, data: bytes) -> str | None:
    rel = source.rel.lower()
    name = rel.rsplit("/", 1)[-1]
    head = data[:_SNIFF]
    in_ssh_dir = "/sshd_config.d/" in f"/{rel}" or "/ssh_config.d/" in f"/{rel}"
    if name in {"sshd_config", "ssh_config"} or (name.endswith(".conf") and in_ssh_dir):
        return "ssh"
    if name == "openssl.cnf" or (name.endswith(".cnf") and _OPENSSL.search(head)):
        return "openssl"
    if name == "haproxy.cfg" or (name.endswith(".cfg") and _HAPROXY.search(head)):
        return "haproxy"
    parent = rel.rsplit("/", 2)[-2] if rel.count("/") else ""
    #debian keeps virtual hosts without an extension in sites-available and sites-enabled
    in_sites = parent in {"sites-available", "sites-enabled", "conf.d"} and "." not in name
    conf = name.endswith((".conf", ".conf.template", ".vhost")) or name == "nginx.conf"
    if not conf and not in_sites:
        return None
    if _APACHE.search(head):
        return "apache"
    if _NGINX.search(head) or (name == "nginx.conf" and b"ssl" in head):
        return "nginx"
    return None


class ConfigScanner:
    name = "config"

    def wants(self, source: SourceFile, data: bytes) -> bool:
        return config_kind(source, data) is not None

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        kind = config_kind(source, data)
        if kind is None:
            return
        text = data.decode("utf-8-sig", errors="replace")
        try:
            if kind == "ssh":
                yield from self._ssh(parse_ssh(text), source, ctx)
                return
            parser = {
                "nginx": parse_nginx,
                "apache": parse_apache,
                "haproxy": parse_haproxy,
                "openssl": parse_openssl_cnf,
            }[kind]
            blocks = parser(text)
        except ConfigError as exc:
            raise ValueError(f"{kind} configuration: {exc}") from exc
        seen: set[tuple[str, int, str, str]] = set()
        for block in blocks:
            for verdict in verdicts(block):
                #a setting inherited by several blocks is reported once, at its own line
                key = (verdict.rule, verdict.line, verdict.category.value, verdict.reason)
                if key in seen:
                    continue
                seen.add(key)
                yield self._finding(kind, block, verdict, source, ctx)

    def _finding(
        self, kind: str, block: TlsSettings, v: Verdict, source: SourceFile, ctx: ScanContext
    ) -> Finding:
        path = ctx.display_path(source.rel)
        category, severity, reason = v.category, v.severity, v.reason
        if severity is None:
            if v.algorithm is None:
                raise ValueError("a verdict without a severity needs an algorithm")
            rated, severity, why = assess(v.algorithm, path, ctx.policy, now=ctx.now)
            if rated is Category.CLASSICALLY_BROKEN:
                category = rated
            reason = f"{reason}. {why}"
        key = v.extra.get("weakness") or (v.algorithm.name if v.algorithm else category.value)
        return Finding(
            id=fingerprint(v.rule, source.rel, block.label, category.value, key),
            rule_id=v.rule,
            scanner=self.name,
            category=category,
            severity=severity,
            reason=f"{kind} {block.label}: {reason}",
            asset_type=AssetType.ALGORITHM,
            algorithm=AlgorithmRecord.of(v.algorithm) if v.algorithm else None,
            location=Location(path=path, line=v.line),
            evidence=clip(v.evidence),
            crypto_functions=[] if v.rule == "tls-config-cipher" else ["keyderive"],
        )

    def _ssh(
        self, statements: list[Statement], source: SourceFile, ctx: ScanContext
    ) -> Iterator[Finding]:
        rel = source.rel.lower()
        server = "sshd_config" in rel
        rate = _SshRater(source, ctx, "server" if server else "client")
        first: set[tuple[int, str]] = set()
        for st in statements:
            directive, value = st.words
            #for each keyword the first value obtained wins, per Host or Match block
            if (st.section, directive) in first:
                continue
            first.add((st.section, directive))
            #a leading + - or ^ edits the built-in default instead of replacing it
            edit = value[:1] if value[:1] in "+-^" else ""
            if edit == "-":
                continue
            names = [n for n in value.lstrip("+^").split(",") if n]
            if directive == "kexalgorithms":
                yield from rate.kex(st, names, edited=bool(edit))
            elif directive == "ciphers":
                yield from rate.ciphers(st, names)
            elif directive == "macs":
                yield from rate.macs(st, names)
            else:
                yield from rate.signatures(st, names)
        main_file = rel.rsplit("/", 1)[-1] == "sshd_config"
        if main_file and not any(st.words[0] == "kexalgorithms" for st in statements):
            yield rate.default_kex()


class _SshRater:
    def __init__(self, source: SourceFile, ctx: ScanContext, side: str) -> None:
        self.source = source
        self.ctx = ctx
        self.side = side
        self.path = ctx.display_path(source.rel)

    def _finding(
        self,
        rule: str,
        directive: str,
        line: int,
        algo: Algorithm | None,
        verdict: tuple[Category, Severity, str],
        key: str,
        evidence: str,
    ) -> Finding:
        category, severity, reason = verdict
        return Finding(
            id=fingerprint(rule, self.source.rel, directive, key),
            rule_id=rule,
            scanner="config",
            category=category,
            severity=severity,
            reason=f"ssh {self.side} {directive}: {reason}",
            asset_type=AssetType.ALGORITHM,
            algorithm=AlgorithmRecord.of(algo) if algo else None,
            location=Location(path=self.path, line=line),
            evidence=clip(evidence),
            crypto_functions=["keyderive"] if rule.startswith("ssh-config-kex") else [],
        )

    def _st(self, rule: str, st: Statement, algo: Algorithm | None,
            verdict: tuple[Category, Severity, str], key: str) -> Finding:
        return self._finding(rule, st.words[0], st.line, algo, verdict,
                             key, f"{st.words[0]} {st.words[1]}")

    def _assess(self, algo: Algorithm) -> tuple[Category, Severity, str]:
        return assess(algo, self.path, self.ctx.policy, now=self.ctx.now)

    def kex(self, st: Statement, names: list[str], *, edited: bool) -> Iterator[Finding]:
        for n in names:
            level = ssh_names.weak_kex(n)
            if level is not None:
                verdict = (
                    Category.CLASSICALLY_BROKEN,
                    Severity.CRITICAL,
                    f"{n} is deprecated: RFC 9142 says {level}",
                )
                yield self._st("ssh-config-kex-weak", st, ssh_names.kex_algorithm(n), verdict, n)
        pq = [n for n in names if n in ssh_names.PQ_KEX]
        pq_algo = ssh_names.kex_algorithm(pq[0]) if pq else None
        if pq_algo is not None:
            category, severity, reason = self._assess(pq_algo)
            note = ""
            if names[0] not in pq and not edited:
                note = f"; {names[0]} comes first, so clients that follow this order use it"
            verdict = (category, severity, f"offers {', '.join(pq)}{note}. {reason}")
            yield self._st("ssh-config-kex", st, pq_algo, verdict, "pq")
            return
        if edited:
            return
        ranked = sorted(names, key=lambda n: ssh_names.weak_kex(n) is not None)
        classical = [a for a in map(ssh_names.kex_algorithm, ranked) if a is not None]
        if classical:
            category, severity, reason = self._assess(classical[0])
            verdict = (
                category,
                severity,
                "no post-quantum key exchange listed; put mlkem768x25519-sha256 first "
                f"(OpenSSH 9.9 or later). {reason}",
            )
            yield self._st("ssh-config-kex", st, classical[0], verdict, "classical")

    def ciphers(self, st: Statement, names: list[str]) -> Iterator[Finding]:
        for n in names:
            label = _SSH_CIPHERS.get(n.lower())
            if label:
                verdict = (Category.CLASSICALLY_BROKEN, Severity.CRITICAL,
                           f"enables {n} ({label}); remove it")
                yield self._st("ssh-config-cipher", st, None, verdict, n)

    def macs(self, st: Statement, names: list[str]) -> Iterator[Finding]:
        for n in names:
            if n.lower().startswith("hmac-md5"):
                verdict = (Category.CLASSICALLY_BROKEN, Severity.CRITICAL,
                           f"enables {n}, based on MD5; remove it")
                yield self._st("ssh-config-mac", st, None, verdict, n)

    def signatures(self, st: Statement, names: list[str]) -> Iterator[Finding]:
        seen: set[str] = set()
        for n in names:
            algo = ssh_names.host_key_algorithm(n)
            if algo is None or algo.name in seen:
                continue
            seen.add(algo.name)
            category, severity, reason = self._assess(algo)
            verdict = (category, severity, f"{n}: {reason}")
            yield self._st("ssh-config-signature", st, algo, verdict, algo.name)

    def default_kex(self) -> Finding:
        verdict = (
            Category.QUANTUM_UNSPECIFIED,
            Severity.LOW,
            "not set, so the OpenSSH default applies: 10.0 and later prefer "
            "mlkem768x25519-sha256, 9.0 to 9.9 sntrup761x25519-sha512, older versions only "
            "classical methods; set it explicitly",
        )
        return self._finding("ssh-config-kex", "kexalgorithms", 1, None, verdict,
                             "default", "KexAlgorithms not set")
