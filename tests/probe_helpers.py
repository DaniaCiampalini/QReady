"""Throwaway servers on 127.0.0.1 for the probe tests."""

from __future__ import annotations

import socket
import ssl
import threading
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from tests.conftest import make_cert

Handler = Callable[[socket.socket], None]


@contextmanager
def tcp_server(handler: Handler) -> Iterator[int]:
    """Runs handler once per connection until the block exits; yields the port."""
    srv = socket.create_server(("127.0.0.1", 0))
    srv.settimeout(0.2)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                with suppress(OSError):
                    handler(conn)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        thread.join(2)
        srv.close()


def recv_record(conn: socket.socket) -> bytes:
    head = b""
    while len(head) < 5:
        head += conn.recv(5 - len(head))
    size = int.from_bytes(head[3:5], "big")
    body = b""
    while len(body) < size:
        chunk = conn.recv(size - len(body))
        if not chunk:
            break
        body += chunk
    return head + body


@dataclass
class ParsedHello:
    groups: list[int]
    shares: dict[int, bytes]
    versions: list[int]
    server_name: str | None
    suites: list[int] = field(default_factory=list)
    session_id: bytes = b""


def parse_client_hello(record: bytes) -> ParsedHello:
    """Independent of the code under test: walks the ClientHello by offsets."""
    assert record[0] == 22
    assert record[5] == 1
    body = record[9:]
    pos = 2 + 32
    session_id = body[pos + 1 : pos + 1 + body[pos]]
    pos += 1 + body[pos]
    n = int.from_bytes(body[pos : pos + 2], "big")
    suites = [int.from_bytes(body[pos + 2 + i : pos + 4 + i], "big") for i in range(0, n, 2)]
    pos += 2 + n
    pos += 1 + body[pos]
    end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    hello = ParsedHello(
        groups=[], shares={}, versions=[], server_name=None, suites=suites, session_id=session_id
    )
    while pos < end:
        kind = int.from_bytes(body[pos : pos + 2], "big")
        size = int.from_bytes(body[pos + 2 : pos + 4], "big")
        data = body[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if kind == 0:
            hello.server_name = data[5:].decode()
        elif kind == 10:
            hello.groups = [int.from_bytes(data[i : i + 2], "big") for i in range(2, len(data), 2)]
        elif kind == 43:
            hello.versions = [
                int.from_bytes(data[i : i + 2], "big") for i in range(1, len(data), 2)
            ]
        elif kind == 51:
            i = 2
            while i < len(data):
                group = int.from_bytes(data[i : i + 2], "big")
                length = int.from_bytes(data[i + 2 : i + 4], "big")
                hello.shares[group] = data[i + 4 : i + 4 + length]
                i += 4 + length
    assert pos == end == len(body)
    return hello


def server_hello(
    *,
    group: int | None,
    share_len: int = 0,
    version: int | None = 0x0304,
    retry: bool = False,
    suite: int = 0x1301,
    extra: bytes = b"",
    session_id: bytes = b"\x00" * 32,
    legacy: int = 0x0303,
) -> bytes:
    random = (
        bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        if retry
        else b"\x11" * 32
    )
    ext = b""
    if version is not None:
        ext += b"\x00\x2b\x00\x02" + version.to_bytes(2, "big")
    if group is not None:
        if retry:
            ext += b"\x00\x33\x00\x02" + group.to_bytes(2, "big")
        else:
            share = b"\x00" * share_len
            entry = group.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share
            ext += b"\x00\x33" + len(entry).to_bytes(2, "big") + entry
    ext += extra
    body = (
        legacy.to_bytes(2, "big") + random + bytes([len(session_id)]) + session_id
        + suite.to_bytes(2, "big") + b"\x00"
        + len(ext).to_bytes(2, "big") + ext
    )
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(msg).to_bytes(2, "big") + msg


def alert(code: int) -> bytes:
    return b"\x15\x03\x03\x00\x02\x02" + bytes([code])


def write_cert(directory: Path, *, rsa_key: bool = False) -> tuple[Path, Path]:
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if rsa_key
        else ec.generate_private_key(ec.SECP256R1())
    )
    cert = make_cert(key, cn="localhost", days=30)
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def openssl_handler(
    directory: Path,
    *,
    curve: str | None = None,
    max_tls12: bool = False,
    ciphers: str | None = None,
    rsa_key: bool = False,
    only: ssl.TLSVersion | None = None,
) -> Handler:
    """A real TLS stack: whatever OpenSSL the running Python links against."""
    cert_path, key_path = write_cert(directory, rsa_key=rsa_key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    if curve is not None:
        ctx.set_ecdh_curve(curve)
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if only is not None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = only
    if ciphers is not None:
        ctx.set_ciphers(ciphers)

    def handle(conn: socket.socket) -> None:
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            pass

    return handle


def ssh_packet(payload: bytes, padding: int = 4) -> bytes:
    body = bytes([padding]) + payload + b"\x00" * padding
    return len(body).to_bytes(4, "big") + body


def kexinit(kex: list[str], host_keys: list[str]) -> bytes:
    def names(items: list[str]) -> bytes:
        raw = ",".join(items).encode()
        return len(raw).to_bytes(4, "big") + raw

    lists = [kex, host_keys] + [["aes256-gcm@openssh.com"]] * 2 + [["hmac-sha2-256"]] * 2
    lists += [["none"]] * 2 + [[]] * 2
    return b"\x14" + b"\x07" * 16 + b"".join(names(x) for x in lists) + b"\x00" + b"\x00" * 4


def ssh_handler(banner: bytes, packet: bytes) -> Handler:
    def handle(conn: socket.socket) -> None:
        conn.sendall(banner + packet)
        with suppress(OSError):
            conn.recv(256)

    return handle
