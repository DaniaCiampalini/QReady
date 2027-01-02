from __future__ import annotations

import json
import re
import socket
import ssl
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from typer.testing import CliRunner

from qready.app.probe import probe_targets, ssh_findings, tls_findings
from qready.cli import app
from qready.core.models import Category, Finding, Severity
from qready.core.policy import Config
from qready.probes import ssh, tls
from qready.probes.net import Deadline, ProbeError, ProtocolError
from qready.probes.targets import MAX_TARGETS, Target, TargetError, parse_target, parse_targets
from qready.scanners.base import ScanContext
from tests.conftest import NOW
from tests.probe_helpers import (
    Handler,
    ParsedHello,
    alert,
    kexinit,
    openssl_handler,
    parse_client_hello,
    recv_record,
    server_hello,
    ssh_handler,
    ssh_packet,
    tcp_server,
)

runner = CliRunner()
REFUSED = r"(cannot connect|timed out while connecting)"
CTX = ScanContext(policy=Config().policy, now=NOW)
HAS_MLKEM_TLS = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def local(scheme: str, port: int) -> Target:
    return Target(scheme, "127.0.0.1", port)


@pytest.mark.parametrize(
    ("text", "url"),
    [
        ("example.com", "tls://example.com:443"),
        ("TLS://Example.COM.:8443", "tls://example.com:8443"),
        ("ssh://git.example.org", "ssh://git.example.org:22"),
        ("tls://[2001:db8::1]:8443", "tls://[2001:db8::1]:8443"),
        ("ssh://192.0.2.7:2222", "ssh://192.0.2.7:2222"),
    ],
)
def test_parse_target(text: str, url: str) -> None:
    assert parse_target(text).url == url


@pytest.mark.parametrize(
    "text",
    [
        "",
        "http://example.com",
        "tls://10.0.0.0/8",
        "tls://*.example.com",
        "tls://a,b",
        "tls://user@example.com",
        "tls://example.com:0",
        "tls://example.com:99999",
        "tls://2001:db8::1",
        "tls://[example.com]:443",
        "tls://ex_ample.com",
        "tls://-bad.example",
        "tls://999.1.1.1",
        "tls://exämple.com",
        "tls://" + "a" * 300,
    ],
)
def test_parse_target_rejects(text: str) -> None:
    with pytest.raises(TargetError):
        parse_target(text)


def test_parse_targets_dedupes_and_limits() -> None:
    assert len(parse_targets(["a.test", "tls://a.test:443", "ssh://a.test"])) == 2
    with pytest.raises(TargetError):
        parse_targets([])
    with pytest.raises(TargetError):
        parse_targets([f"h{i}.test" for i in range(MAX_TARGETS + 1)])


def test_client_hello_is_well_formed() -> None:
    sid = bytes(range(32))
    hello = parse_client_hello(tls.client_hello("svc.example.test", tls.DEFAULT_OFFER, sid))
    assert hello.server_name == "svc.example.test"
    assert hello.groups == tls.DEFAULT_OFFER.groups
    assert hello.groups[0] == tls.X25519MLKEM768
    assert hello.versions == [0x0304, 0x0303]
    assert hello.session_id == sid
    share = hello.shares[tls.X25519MLKEM768]
    assert len(share) == 1184 + 32
    #the encapsulation key must load, or servers reject it (FIPS 203 section 7.2)
    mlkem.MLKEM768PublicKey.from_public_bytes(share[:1184])
    x25519.X25519PublicKey.from_public_bytes(share[1184:])
    assert len(hello.shares[tls.X25519]) == 32
    assert hello.suites[:3] == tls.TLS13_SUITES

    pq = parse_client_hello(tls.client_hello(None, tls.PQ_OFFER, sid))
    assert pq.server_name is None
    assert pq.versions == [0x0304]
    assert pq.groups == tls.PQ_GROUPS
    assert set(pq.suites) == set(tls.TLS13_SUITES)

    legacy = parse_client_hello(tls.client_hello(None, tls.LEGACY_OFFER, sid))
    assert legacy.versions == []
    assert legacy.shares == {}
    assert set(legacy.suites) == set(tls.SUITE_KEX)

    bad = tls.Offer([0x0017], [0x0017], tls.TLS13_SUITES, [0x0304], tls13=True)
    with pytest.raises(ValueError, match="no key share"):
        tls.client_hello(None, bad, sid)


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (0x11EC, "X25519MLKEM768"),
        (0x11EB, "SecP256r1MLKEM768"),
        (0x11ED, "SecP384r1MLKEM1024"),
        (0x001D, "ECDH-X25519"),
        (0x0017, "ECDH-P-256"),
        (0x0019, "ECDH-P-521"),
        (0x0101, "DH-3072"),
    ],
)
def test_group_algorithm(code: int, name: str) -> None:
    assert tls.group_algorithm(code).name == name


def _body(record: bytes) -> bytes:
    return record[9:]


OFFER = tls.Offer(
    [tls.X25519MLKEM768, tls.X25519, 0x0017],
    [tls.X25519MLKEM768, tls.X25519],
    [*tls.TLS13_SUITES, 0xC02F],
    [0x0304, 0x0303],
    tls13=True,
)
SID = b"\x00" * 32


def test_parse_server_hello_variants() -> None:
    hello = tls.parse_server_hello(_body(server_hello(group=0x11EC, share_len=1120)), OFFER, SID)
    assert (hello.version, hello.group, hello.retry) == ("TLS 1.3", 0x11EC, False)
    retry = tls.parse_server_hello(_body(server_hello(group=0x0017, retry=True)), OFFER, SID)
    assert retry.retry
    assert retry.group == 0x0017
    old = tls.parse_server_hello(
        _body(server_hello(group=None, version=None, suite=0xC02F, session_id=b"")), OFFER, SID
    )
    assert old.version == "TLS 1.2"
    assert old.group is None
    cookie = b"\x00\x2c\x00\x04\x00\x02\xab\xcd"
    retry_cookie = tls.parse_server_hello(
        _body(server_hello(group=None, retry=True, extra=cookie)), OFFER, SID
    )
    assert retry_cookie.retry
    assert retry_cookie.group is None
    assert not tls.usable(retry_cookie)
    legacy = tls.Offer([0x0017], [], [0x002F], [0x0303, 0x0302, 0x0301], tls13=False)
    tls10 = tls.parse_server_hello(
        _body(server_hello(group=None, version=None, suite=0x002F, legacy=0x0301)), legacy, SID
    )
    assert tls10.version == "TLS 1.0"


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (server_hello(group=0x11EC, share_len=1119), "wrong key share length"),
        (server_hello(group=0x0017, share_len=65), "never sent"),
        (server_hello(group=0x0018, retry=True), "did not offer"),
        (server_hello(group=tls.X25519, retry=True), "already had a share"),
        (server_hello(group=None), "without a key share"),
        (server_hello(group=None, version=0x0305), "did not offer"),
        (server_hello(group=0x001D, share_len=32, suite=0xC02B), "cipher suite"),
        (server_hello(group=0x001D, share_len=32, suite=0xC02F), "inconsistent"),
        (server_hello(group=0x001D, share_len=32, legacy=0x0301), "inconsistent"),
        (server_hello(group=0x001D, share_len=32, session_id=b"\x01" * 32), "not echoed"),
        (server_hello(group=None, retry=True), "asks for nothing"),
        (server_hello(group=None, version=0x0303, suite=0x1301), "TLS 1.3 fields"),
        (server_hello(group=None, version=0x0303, retry=True), "outside TLS 1.3"),
        (
            server_hello(group=0x001D, share_len=32, extra=b"\x00\x2b\x00\x02\x03\x04"),
            "duplicate extension",
        ),
    ],
)
def test_parse_server_hello_rejects(record: bytes, message: str) -> None:
    with pytest.raises(ProtocolError, match=message):
        tls.parse_server_hello(_body(record), OFFER, SID)


def test_parse_server_hello_rejects_truncation_and_compression() -> None:
    body = _body(server_hello(group=0x001D, share_len=32))
    for cut in (0, 10, 40, len(body) - 1):
        with pytest.raises(ProtocolError):
            tls.parse_server_hello(body[:cut], OFFER, SID)
    with pytest.raises(ProtocolError, match="trailing"):
        tls.parse_server_hello(body + b"\x00", OFFER, SID)
    squashed = bytearray(body)
    squashed[2 + 32 + 1 + 32 + 2] = 1
    with pytest.raises(ProtocolError, match="compression"):
        tls.parse_server_hello(bytes(squashed), OFFER, SID)


Reply = Callable[[ParsedHello], bytes | None]


def _scripted(replies: list[Reply]) -> tuple[list[bytes], Handler]:
    """Answers the n-th connection with replies[n] (the last one repeats); None closes."""
    seen: list[bytes] = []

    def handle(conn: socket.socket) -> None:
        record = recv_record(conn)
        seen.append(record)
        out = replies[min(len(seen), len(replies)) - 1](parse_client_hello(record))
        if out is not None:
            conn.sendall(out)

    return seen, handle


def _fragmented(hello: ParsedHello) -> bytes:
    msg = server_hello(group=0x11EC, share_len=1120, session_id=hello.session_id)[5:]
    return b"".join(
        b"\x16\x03\x03" + len(part).to_bytes(2, "big") + part for part in (msg[:3], msg[3:])
    )


def test_probe_reads_fragmented_hello_and_alerts() -> None:
    seen, handle = _scripted([_fragmented, lambda _: alert(40)])
    with tcp_server(handle) as port:
        report, errors = tls.probe(local("tls", port), 3, with_certificate=False)
    assert errors == []
    assert report.pq is not None
    assert report.pq.group == 0x11EC
    assert report.default is not None
    assert report.default.alert_name == "handshake_failure"
    assert report.legacy is None
    assert parse_client_hello(seen[0]).groups == tls.PQ_GROUPS
    assert parse_client_hello(seen[1]).groups[0] == tls.X25519MLKEM768


def test_probe_keeps_going_after_a_reset_first_hello() -> None:
    def classical(hello: ParsedHello) -> bytes:
        return server_hello(group=tls.X25519, share_len=32, session_id=hello.session_id)

    _, handle = _scripted([lambda _: None, classical])
    with tcp_server(handle) as port:
        report, errors = tls.probe(local("tls", port), 3, with_certificate=False)
    assert report.pq is None
    assert report.default is not None
    assert report.default.group == tls.X25519
    assert len(errors) == 1
    assert errors[0].startswith("pq hello:")


def test_probe_reports_when_every_hello_is_refused() -> None:
    seen, handle = _scripted([lambda _: alert(40)])
    with tcp_server(handle) as port:
        report, errors = tls.probe(local("tls", port), 3, with_certificate=False)
    assert len(seen) == 3
    assert report.legacy is not None
    expected = "no key exchange accepted (handshake_failure, handshake_failure, handshake_failure)"
    assert errors == [expected]


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", "did not answer with TLS"),
        (b"\x15\x03\x03\x00\x03\x02\x28\x00", "malformed alert"),
        (b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00", "not a ServerHello"),
        (b"\x16\x03\x03\x00\x04\x02\x01\x00\x00", "too large"),
        (b"\x16\x03\x03\x00\x02\x02\x00", "closed"),
    ],
)
def test_probe_rejects_bad_replies(reply: bytes, message: str) -> None:
    _, handle = _scripted([lambda _: reply])
    with tcp_server(handle) as port:
        report, errors = tls.probe(local("tls", port), 3, with_certificate=False)
    assert report.pq is None
    assert report.default is None
    assert len(errors) == 3
    assert all(message in e for e in errors)


def test_probe_times_out_on_a_silent_server() -> None:
    def handle(conn: socket.socket) -> None:
        conn.recv(65536)
        conn.recv(1)

    with tcp_server(handle) as port:
        _, errors = tls.probe(local("tls", port), 1, with_certificate=False)
    assert errors
    assert "timed out" in errors[0]


def test_probe_reports_refused_connection() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    _, errors = tls.probe(local("tls", port), 2)
    assert errors
    #windows retries a refused localhost connect for about two seconds, then times out
    assert re.search(REFUSED, errors[0])


def test_deadline_expires() -> None:
    deadline = Deadline(0)
    with pytest.raises(ProbeError, match="timed out"):
        deadline.remaining()


def _findings(report: tls.TlsReport) -> dict[str, Finding]:
    out = tls_findings(local("tls", 443), report, CTX)
    return {f.rule_id: f for f in out}


def test_tls_rating() -> None:
    pq_hello = tls.ServerReply(version="TLS 1.3", group=0x11EC)
    classical = tls.ServerReply(version="TLS 1.3", group=0x001D)
    refused = tls.ServerReply(alert=40)

    good = _findings(tls.TlsReport(pq=pq_hello, default=pq_hello))["tls-kex"]
    assert good.category is Category.INVENTORY

    prefers = _findings(tls.TlsReport(pq=pq_hello, default=classical))["tls-kex"]
    assert prefers.category is Category.QUANTUM_KEY_ESTABLISHMENT
    assert prefers.severity is Severity.HIGH
    assert "supports X25519MLKEM768 but chose ECDH-X25519" in prefers.reason

    p256 = tls.ServerReply(version="TLS 1.3", group=0x11EB)
    other = _findings(tls.TlsReport(pq=p256, default=classical))["tls-kex"]
    assert other.severity is Severity.MEDIUM
    assert "listed after the classical groups" in other.reason

    none = _findings(tls.TlsReport(pq=refused, default=classical))["tls-kex"]
    assert none.severity is Severity.HIGH
    assert "handshake_failure" in none.reason

    tls12 = tls.ServerReply(version="TLS 1.2")
    old = _findings(tls.TlsReport(pq=tls.ServerReply(alert=70), default=tls12))
    assert "TLS 1.2 only" in old["tls-kex"].reason
    ancient = _findings(tls.TlsReport(default=tls.ServerReply(version="TLS 1.0")))
    assert ancient["tls-kex"].category is Category.CLASSICALLY_BROKEN

    only_pq = _findings(tls.TlsReport(pq=pq_hello, default=refused))["tls-kex"]
    assert only_pq.category is Category.INVENTORY
    assert _findings(tls.TlsReport(pq=refused, default=refused)) == {}


@pytest.mark.parametrize(("suite", "family"), [(0x009E, "DH"), (0x002F, "RSA"), (0xC02F, "ECDH")])
def test_tls12_rating_follows_the_suite(suite: int, family: str) -> None:
    reply = tls.ServerReply(version="TLS 1.2", cipher_suite=suite)
    kex = _findings(tls.TlsReport(legacy=reply))["tls-kex"]
    assert kex.algorithm is not None
    assert kex.algorithm.family == family
    assert kex.category is Category.QUANTUM_KEY_ESTABLISHMENT


def test_kex_finding_ids_change_with_the_group() -> None:
    a = _findings(tls.TlsReport(default=tls.ServerReply(version="TLS 1.3", group=0x11EC)))
    b = _findings(tls.TlsReport(default=tls.ServerReply(version="TLS 1.3", group=0x001D)))
    assert a["tls-kex"].id != b["tls-kex"].id


@pytest.mark.skipif(not HAS_MLKEM_TLS, reason="needs OpenSSL 3.5 or later")
def test_real_openssl_accepts_the_hybrid_share(tmp_path: Path) -> None:
    with tcp_server(openssl_handler(tmp_path)) as port:
        report, errors = tls.probe(local("tls", port), 5)
    assert errors == []
    assert report.pq is not None
    assert report.pq.group == tls.X25519MLKEM768
    assert report.default is not None
    assert report.default.group == tls.X25519MLKEM768
    assert report.certificate is not None
    rules = {f.rule_id: f for f in tls_findings(local("tls", port), report, CTX)}
    assert rules["tls-kex"].category is Category.INVENTORY
    assert rules["cert-x509"].category is Category.QUANTUM_SIGNATURE


@pytest.mark.parametrize(
    ("curve", "group", "retry"), [("prime256v1", 0x0017, True), ("X25519", 0x001D, False)]
)
def test_real_openssl_classical_only(tmp_path: Path, curve: str, group: int, retry: bool) -> None:
    with tcp_server(openssl_handler(tmp_path, curve=curve)) as port:
        report, errors = tls.probe(local("tls", port), 5, with_certificate=False)
    assert errors == []
    assert report.pq is not None
    assert report.pq.alert is not None
    assert report.default is not None
    assert (report.default.group, report.default.retry) == (group, retry)


def test_real_openssl_tls12_only(tmp_path: Path) -> None:
    with tcp_server(openssl_handler(tmp_path, max_tls12=True)) as port:
        report, errors = tls.probe(local("tls", port), 5)
    assert errors == []
    assert report.pq is not None
    assert report.pq.alert is not None
    assert report.default is not None
    assert report.default.version == "TLS 1.2"
    assert report.certificate is not None


OPENSSH_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
]
HOST_KEYS = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]


def _ssh(
    kex: list[str], host_keys: list[str], banner: bytes = b"SSH-2.0-OpenSSH_10.2\r\n"
) -> Handler:
    return ssh_handler(banner, ssh_packet(kexinit(kex, host_keys)))


def test_ssh_probe_reads_kexinit() -> None:
    handler = _ssh(OPENSSH_KEX, HOST_KEYS, b"welcome\r\nSSH-2.0-OpenSSH_10.2 Debian\r\n")
    with tcp_server(handler) as port:
        result = ssh.probe(local("ssh", port), 3)
    assert result.software == "OpenSSH_10.2"
    assert result.kex == OPENSSH_KEX
    assert result.host_keys == HOST_KEYS


def test_ssh_rating_with_pq() -> None:
    init = ssh.KexInit(software="OpenSSH_10.2", kex=OPENSSH_KEX, host_keys=HOST_KEYS)
    out = ssh_findings(local("ssh", 22), init, CTX)
    kex = [f for f in out if f.rule_id == "ssh-kex"]
    assert len(kex) == 1
    assert kex[0].category is Category.INVENTORY
    assert "mlkem768x25519-sha256" in kex[0].reason
    keys = {f.algorithm.name for f in out if f.rule_id == "ssh-hostkey" and f.algorithm}
    assert keys == {
        "RSA with SHA-512",
        "RSA with SHA-256",
        "ECDSA-P-256 with SHA-256",
        "EdDSA-Ed25519",
    }
    assert all(f.category is Category.QUANTUM_SIGNATURE for f in out if f.rule_id == "ssh-hostkey")


def test_ssh_rating_legacy_server() -> None:
    init = ssh.KexInit(
        software="OpenSSH_7.4",
        kex=[
            "curve25519-sha256",
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group-exchange-sha1",
        ],
        host_keys=["ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "unknown-key"],
    )
    out = ssh_findings(local("ssh", 22), init, CTX)
    rules = [f.rule_id for f in out]
    assert rules.count("ssh-kex-weak") == 2
    kex = next(f for f in out if f.rule_id == "ssh-kex")
    assert kex.category is Category.QUANTUM_KEY_ESTABLISHMENT
    assert "no post-quantum" in kex.reason
    hostkeys = [f for f in out if f.rule_id == "ssh-hostkey"]
    assert len(hostkeys) == 2
    assert all(f.category is Category.CLASSICALLY_BROKEN for f in hostkeys)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sntrup761x25519-sha512@openssh.com", "sntrup761x25519"),
        ("curve448-sha512", "ECDH-X448"),
        ("ecdh-sha2-nistp521", "ECDH-P-521"),
        ("diffie-hellman-group16-sha512", "DH-4096"),
        ("diffie-hellman-group-exchange-sha256", "DH"),
        ("gss-group14-sha256-abc", None),
    ],
)
def test_kex_algorithm(name: str, expected: str | None) -> None:
    algo = ssh.kex_algorithm(name)
    assert (algo.name if algo else None) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sk-ssh-ed25519@openssh.com", "EdDSA-Ed25519"),
        ("sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA-P-256 with SHA-256"),
        ("ecdsa-sha2-nistp521-cert-v01@openssh.com", "ECDSA-P-521 with SHA-512"),
        ("ssh-ed448", "EdDSA-Ed448"),
        ("ssh-dss", "DSA-1024 with SHA-1"),
    ],
)
def test_host_key_algorithm(name: str, expected: str) -> None:
    algo = ssh.host_key_algorithm(name)
    assert algo is not None
    assert algo.name == expected


@pytest.mark.parametrize(
    ("banner", "packet", "message"),
    [
        (b"SSH-1.5-old\r\n", b"", "not an SSH 2.0"),
        (b"SSH-2.0-" + b"x" * 300 + b"\r\n", b"", "too long"),
        (b"hello\r\n" * 40, b"", "no identification"),
        (b"SSH-2.0-x\r\n", b"\x00\x00\x00\x05\x04\x14\x00\x00\x00", "invalid packet length"),
        (b"SSH-2.0-x\r\n", b"\x00\x00\xff\xff" + b"\x00" * 16, "invalid packet length"),
        (b"SSH-2.0-x\r\n", ssh_packet(b"\x15" + b"\x00" * 20), "not SSH_MSG_KEXINIT"),
        (b"SSH-2.0-x\r\n", ssh_packet(b"\x14" + b"\x00" * 10), "truncated"),
        (b"SSH-2.0-x\r\n", ssh_packet(kexinit(["a b"], [])), "malformed algorithm"),
        (b"SSH-2.0-x\r\n", ssh_packet(kexinit(["x" * 65], [])), "malformed algorithm"),
        (b"SSH-2.0-x\r\n", ssh_packet(kexinit(["a", ""], [])), "malformed algorithm"),
        (
            b"SSH-2.0-x\r\n",
            ssh_packet(kexinit(["curve25519-sha256"], ["ssh-ed25519"]) + b"\x00"),
            "trailing",
        ),
        (b"SSH-2.0-x\r\n", ssh_packet(kexinit([], ["ssh-ed25519"])), "empty"),
        (b"SSH-2.0-x\r\n", ssh_packet(kexinit(["curve25519-sha256"], [])), "empty"),
    ],
)
def test_ssh_probe_rejects(banner: bytes, packet: bytes, message: str) -> None:
    with tcp_server(ssh_handler(banner, packet)) as port, pytest.raises(ProbeError, match=message):
        ssh.probe(local("ssh", port), 3)


def test_ssh_rejects_bad_padding_and_non_ascii() -> None:
    bad = (12).to_bytes(4, "big") + b"\x0b" + b"\x14" + b"\x00" * 10
    with pytest.raises(ProtocolError, match="padding"):
        ssh.read_packet(_FakeSock(bad), Deadline(1))  # type: ignore[arg-type]
    with pytest.raises(ProtocolError, match="ASCII"):
        ssh.parse_kexinit(kexinit(["é"], []), "x")


class _FakeSock:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def settimeout(self, _: float) -> None:
        return None

    def recv(self, n: int) -> bytes:
        out, self.data = self.data[:n], self.data[n:]
        return out


def test_probe_targets_mixes_protocols_and_errors(tmp_path: Path) -> None:
    with tcp_server(_ssh(OPENSSH_KEX, HOST_KEYS)) as ssh_port, tcp_server(
        openssl_handler(tmp_path, max_tls12=True)
    ) as tls_port:
        result = probe_targets(
            [local("ssh", ssh_port), local("tls", tls_port), local("ssh", 1)], Config(), timeout=3
        )
    assert result.endpoints is not None
    assert len(result.endpoints) == 3
    assert {f.scanner for f in result.findings} == {"ssh", "tls"}
    assert len(result.errors) == 1
    assert result.errors[0][0] == "ssh://127.0.0.1:1"


def test_cli_probe(tmp_path: Path) -> None:
    with tcp_server(_ssh(["curve25519-sha256"], ["ssh-ed25519"])) as port:
        target = f"ssh://127.0.0.1:{port}"
        res = runner.invoke(app, ["probe", target])
        assert res.exit_code == 1, res.output
        assert "1 endpoint(s) probed" in res.output
        assert "QR002" in res.output
        res = runner.invoke(app, ["probe", target, "--fail-on", "none", "-f", "sarif"])
        assert res.exit_code == 0
        uri = json.loads(res.output)["runs"][0]["results"][0]["locations"][0]
        assert uri["physicalLocation"]["artifactLocation"]["uri"] == target
        report = tmp_path / "r.json"
        res = runner.invoke(app, ["probe", target, "-f", "json", "-o", str(report)])
        assert json.loads(report.read_text())["endpoints"] == [target]
        res = runner.invoke(app, ["probe", target, "--baseline", str(report)])
        assert res.exit_code == 0, res.output
        for fmt in ("cbom", "text"):
            res = runner.invoke(app, ["probe", target, "-f", fmt, "--fail-on", "none"])
            assert res.exit_code == 0


def test_cli_probe_errors_fail_closed() -> None:
    res = runner.invoke(app, ["probe", "ssh://127.0.0.1:1", "--timeout", "1"])
    assert res.exit_code == 2
    assert "--allow-errors" in res.output
    res = runner.invoke(app, ["probe", "ssh://127.0.0.1:1", "--timeout", "1", "--allow-errors"])
    assert res.exit_code == 0
    assert runner.invoke(app, ["probe", "tls://10.0.0.0/8"]).exit_code == 2
    assert runner.invoke(app, ["probe", "x.test", "--fail-on", "bogus"]).exit_code == 2
    assert runner.invoke(app, ["probe", "x.test", "--timeout", "0"]).exit_code == 2


def test_probe_reports_validate(tmp_path: Path) -> None:
    import os

    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    from qready.reporters.cbom import to_cbom
    from qready.reporters.sarif import to_sarif

    with tcp_server(_ssh(OPENSSH_KEX, HOST_KEYS)) as ssh_port, tcp_server(
        openssl_handler(tmp_path)
    ) as tls_port:
        result = probe_targets(
            [local("ssh", ssh_port), local("tls", tls_port)], Config(), timeout=3, now=NOW
        )
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(to_cbom(result)))
    assert error is None, error
    schema_path = os.environ.get("QREADY_SARIF_SCHEMA")
    if schema_path:
        import jsonschema

        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        jsonschema.Draft4Validator(schema).validate(to_sarif(result, include_info=True))


@pytest.mark.parametrize(
    ("kwargs", "algorithm", "category"),
    [
        (
            {"rsa_key": True, "max_tls12": True, "ciphers": "AES128-GCM-SHA256"},
            "RSA",
            Category.QUANTUM_KEY_ESTABLISHMENT,
        ),
        (
            {"rsa_key": True, "only": ssl.TLSVersion.TLSv1, "ciphers": "ALL:@SECLEVEL=0"},
            "ECDH",
            Category.CLASSICALLY_BROKEN,
        ),
    ],
)
def test_real_openssl_legacy_servers_are_rated(
    tmp_path: Path, kwargs: dict[str, object], algorithm: str, category: Category
) -> None:
    try:
        handler = openssl_handler(tmp_path, **kwargs)  # type: ignore[arg-type]
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip(f"this OpenSSL cannot run that server: {exc}")
    with tcp_server(handler) as port:
        report, errors = tls.probe(local("tls", port), 5)
    if report.legacy is None or report.legacy.alert is not None:
        pytest.skip("this OpenSSL refused the legacy handshake")
    assert [e for e in errors if not e.startswith("certificate")] == []
    rules = {f.rule_id: f for f in tls_findings(local("tls", port), report, CTX)}
    kex = rules["tls-kex"]
    assert kex.algorithm is not None
    assert kex.algorithm.family == algorithm
    assert kex.category is category


def test_ssh_unknown_and_deprecated_methods() -> None:
    unknown = ssh.KexInit(software="x", kex=["foo-bar"], host_keys=["ssh-ed25519"])
    kex = next(f for f in ssh_findings(local("ssh", 22), unknown, CTX) if f.rule_id == "ssh-kex")
    assert kex.category is Category.QUANTUM_UNSPECIFIED
    assert kex.algorithm is None

    names = ["curve25519-sha256", "rsa1024-sha1", "gss-group14-sha1-abc", "ecmqv-sha2",
             "diffie-hellman-group14-sha1"]
    old = ssh.KexInit(software="x", kex=names, host_keys=["ssh-ed25519"])
    weak = [f for f in ssh_findings(local("ssh", 22), old, CTX) if f.rule_id == "ssh-kex-weak"]
    assert sorted(f.evidence for f in weak) == ["gss-group14-sha1-abc", "rsa1024-sha1"]
    assert any("MUST NOT" in f.reason for f in weak)
    assert ssh.kex_algorithm("rsa2048-sha256") is not None


def test_connect_budget_covers_every_address(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[object] = []
    addr = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [addr] * 10)

    def slow(self: socket.socket, target: object) -> None:
        attempts.append(target)
        time.sleep(min(self.gettimeout() or 0, 0.6))
        raise TimeoutError

    monkeypatch.setattr(socket.socket, "connect", slow)
    start = time.monotonic()
    with pytest.raises(ProbeError):
        ssh.probe(Target("ssh", "many.example.test", 22), 1)
    assert time.monotonic() - start < 1.5
    assert len(attempts) <= 4


def test_unresolvable_name(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object, **__: object) -> None:
        raise socket.gaierror("no such name")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ProbeError, match="cannot resolve"):
        ssh.probe(Target("ssh", "nowhere.example.test", 22), 1)


def test_unexpected_exception_becomes_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import qready.app.probe as probe_module

    def boom(*_: object, **__: object) -> None:
        raise ValueError("bad key")

    monkeypatch.setattr(probe_module, "tls_findings", boom)
    with tcp_server(openssl_handler(tmp_path)) as port:
        result = probe_targets([local("tls", port)], Config(), timeout=3)
    assert result.errors == [(f"tls://127.0.0.1:{port}", "internal error: ValueError")]


def test_certificate_failure_keeps_the_key_exchange_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import qready.app.probe as probe_module

    def boom(*_: object, **__: object) -> None:
        raise ValueError("Invalid RSA PSS parameters")

    monkeypatch.setattr(probe_module, "certificate_finding", boom)
    with tcp_server(openssl_handler(tmp_path)) as port:
        result = probe_targets([local("tls", port)], Config(), timeout=3)
    assert result.errors == [(f"tls://127.0.0.1:{port}", "certificate not rated: ValueError")]
    assert [f.rule_id for f in result.findings] == ["tls-kex"]


def test_cli_probe_without_certificate_and_error_listing(tmp_path: Path) -> None:
    with tcp_server(openssl_handler(tmp_path, curve="X25519")) as port:
        target = f"tls://127.0.0.1:{port}"
        res = runner.invoke(app, ["probe", target, "--no-certificate", "--fail-on", "none"])
        assert res.exit_code == 0, res.output
        assert "cert-x509" not in res.output
        assert "QR003" not in res.output
    res = runner.invoke(app, ["probe", "ssh://127.0.0.1:1", "--timeout", "1"])
    assert re.search(r"\[ERROR   \] ssh://127\.0\.0\.1:1: " + REFUSED, res.output)
