from __future__ import annotations

import base64
import hashlib
import socket
import warnings

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from qready.app.probe import probe_targets, ssh_findings
from qready.core.models import Category, Severity
from qready.core.policy import Config
from qready.probes import ssh
from qready.probes.net import ProtocolError, Reader
from qready.probes.targets import Target
from qready.scanners.base import ScanContext
from tests.conftest import NOW
from tests.probe_helpers import Handler, kexinit, ssh_packet, tcp_server

CTX = ScanContext(policy=Config().policy, now=NOW)
BANNER = b"SSH-2.0-OpenSSH_10.2\r\n"
KEX = ["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256"]


def blob_of(key: object) -> bytes:
    line = key.public_bytes(  # type: ignore[attr-defined]
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return base64.b64decode(line.split()[1])


def openssh_fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def recv_packet(conn: socket.socket) -> bytes:
    head = b""
    while len(head) < 4:
        head += conn.recv(4 - len(head))
    length = int.from_bytes(head, "big")
    body = b""
    while len(body) < length:
        body += conn.recv(length - len(body))
    assert (4 + length) % 8 == 0
    return body[1 : length - body[0]]


def exchange_server(
    host_key_blob: bytes, kex: list[str], host_keys: list[str], *, disconnect: bool = False
) -> tuple[list[bytes], Handler]:
    seen: list[bytes] = []

    def handle(conn: socket.socket) -> None:
        conn.sendall(BANNER + ssh_packet(kexinit(kex, host_keys)))
        line = b""
        while not line.endswith(b"\n"):
            line += conn.recv(1)
        seen.append(recv_packet(conn))
        seen.append(recv_packet(conn))
        if disconnect:
            reply = b"\x01" + (3).to_bytes(4, "big") + _string(b"no") + _string(b"")
        else:
            reply = b"\x1f" + _string(host_key_blob) + _string(b"\x09" * 32) + _string(b"sig")
        conn.sendall(ssh_packet(b"\x02" + _string(b"ignored")) + ssh_packet(reply))

    return seen, handle


def test_rsa_host_key_size_is_read() -> None:
    key = rsa.generate_private_key(65537, 3072).public_key()
    blob = blob_of(key)
    seen, handler = exchange_server(blob, KEX, ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"])
    with tcp_server(handler) as port:
        init = ssh.probe(Target("ssh", "127.0.0.1", port), 3)
    assert init.host_key == ssh.HostKey("ssh-rsa", 3072, openssh_fingerprint(blob))
    client = ssh.parse_kexinit(seen[0], "x")
    assert client.kex == ["curve25519-sha256"]
    assert client.host_keys == ["rsa-sha2-512"]
    assert client.lists[2] == ["aes256-gcm@openssh.com"]
    r = Reader(seen[1])
    assert r.u8() == 30
    assert len(r.vector(4)) == 32
    assert r.done
    out = ssh_findings(Target("ssh", "127.0.0.1", port), init, CTX)
    rsa_finding = next(f for f in out if f.algorithm and f.algorithm.family == "RSA")
    assert rsa_finding.algorithm is not None
    assert rsa_finding.algorithm.key_size == 3072
    assert openssh_fingerprint(blob) in rsa_finding.evidence


def test_small_rsa_host_key_is_broken() -> None:
    key = rsa.generate_private_key(65537, 1024).public_key()  # noqa: S505
    _, handler = exchange_server(blob_of(key), ["ecdh-sha2-nistp256"], ["ssh-rsa"])
    with tcp_server(handler) as port:
        result = probe_targets([Target("ssh", "127.0.0.1", port)], Config(), timeout=3)
    host = [f for f in result.findings if f.rule_id == "ssh-hostkey"]
    assert len(host) == 1
    assert host[0].category is Category.CLASSICALLY_BROKEN
    assert host[0].severity is Severity.CRITICAL
    assert "1024-bit host key" in host[0].evidence


def test_nist_curve_ephemeral_is_an_uncompressed_point() -> None:
    key = rsa.generate_private_key(65537, 2048).public_key()
    seen, handler = exchange_server(blob_of(key), ["ecdh-sha2-nistp384"], ["ssh-rsa"])
    with tcp_server(handler) as port:
        ssh.probe(Target("ssh", "127.0.0.1", port), 3)
    r = Reader(seen[1])
    r.u8()
    point = r.vector(4)
    assert len(point) == 97
    assert point[0] == 4


def test_no_exchange_when_the_name_gives_the_size() -> None:
    seen, handler = exchange_server(b"", KEX, ["ssh-ed25519", "ecdsa-sha2-nistp256"])
    with tcp_server(handler) as port:
        init = ssh.probe(Target("ssh", "127.0.0.1", port), 2)
    assert init.host_key is None
    assert init.host_key_error is None
    assert seen == []


def test_no_exchange_without_a_supported_ecdh_method() -> None:
    seen, handler = exchange_server(b"", ["diffie-hellman-group14-sha256"], ["ssh-rsa"])
    with tcp_server(handler) as port:
        init = ssh.probe(Target("ssh", "127.0.0.1", port), 2)
        out = ssh_findings(Target("ssh", "127.0.0.1", port), init, CTX)
    assert init.host_key is None
    assert init.host_key_error is not None
    assert "no ECDH key exchange offered" in init.host_key_error
    assert seen == []
    host = next(f for f in out if f.rule_id == "ssh-hostkey")
    assert "host key size not read" in host.evidence


def test_key_of_another_type_is_refused() -> None:
    ed = ed25519.Ed25519PrivateKey.generate().public_key()
    _, handler = exchange_server(blob_of(ed), KEX, ["rsa-sha2-256"])
    with tcp_server(handler) as port:
        init = ssh.probe(Target("ssh", "127.0.0.1", port), 3)
    assert init.host_key is None
    assert init.host_key_error is not None
    assert "ssh-ed25519 key when rsa-sha2-256 was agreed" in init.host_key_error


def test_disconnect_leaves_the_size_unknown() -> None:
    key = rsa.generate_private_key(65537, 2048).public_key()
    _, handler = exchange_server(blob_of(key), KEX, ["rsa-sha2-256"], disconnect=True)
    with tcp_server(handler) as port:
        result = probe_targets([Target("ssh", "127.0.0.1", port)], Config(), timeout=3)
    assert result.errors == []
    host = next(f for f in result.findings if f.rule_id == "ssh-hostkey")
    assert "host key size not read" in host.evidence
    assert "SSH_MSG_DISCONNECT" in host.evidence


def test_host_key_blobs() -> None:
    ec_key = ec.generate_private_key(ec.SECP384R1()).public_key()
    assert ssh.parse_host_key(blob_of(ec_key)).bits == 384
    ed = ed25519.Ed25519PrivateKey.generate().public_key()
    assert ssh.parse_host_key(blob_of(ed)).kind == "ssh-ed25519"
    #openssh only writes 1024-bit dsa keys
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        dsa_key = dsa.generate_private_key(1024).public_key()  # noqa: S505
        assert ssh.parse_host_key(blob_of(dsa_key)).bits == 1024


@pytest.mark.parametrize(
    "blob",
    [
        _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x00" + b"\xff" * 2100),
        _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x80\x00"),
        _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x00\xc3") + b"x",
        _string(b"ssh-\xffrsa"),
        _string(b"x-unknown") + _string(b""),
        _string(b"ssh-rsa"),
        _string(b"ecdsa-sha2-nistp256") + _string(b"nistp521") + _string(b"\x04"),
    ],
)
def test_hostile_host_key_blobs(blob: bytes) -> None:
    with pytest.raises(ProtocolError):
        ssh.parse_host_key(blob)


def test_packet_framing() -> None:
    for size in range(0, 40):
        framed = ssh.packet(b"a" * size)
        assert len(framed) % 8 == 0
        assert 4 <= framed[4] <= 11
