from __future__ import annotations

import socket
from collections.abc import Callable
from pathlib import Path

import pytest

from qready.app.probe import probe_targets
from qready.core.policy import Config
from qready.probes import starttls, tls
from qready.probes.net import Deadline, ProbeError, ProtocolError
from qready.probes.targets import Target, parse_target
from tests.probe_helpers import Handler, openssl_handler, tcp_server

Script = Callable[[socket.socket], bool]


def readline(conn: socket.socket) -> bytes:
    out = b""
    while not out.endswith(b"\n"):
        chunk = conn.recv(1)
        if not chunk:
            break
        out += chunk
    return out


def smtp_ok(conn: socket.socket) -> bool:
    conn.sendall(b"220 mx.example.test ESMTP\r\n")
    assert readline(conn).startswith(b"EHLO qready.invalid")
    conn.sendall(b"250-mx.example.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
    assert readline(conn) == b"STARTTLS\r\n"
    conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
    return True


def smtp_no_starttls(conn: socket.socket) -> bool:
    conn.sendall(b"220 mx.example.test\r\n")
    readline(conn)
    conn.sendall(b"250-mx.example.test\r\n250 SIZE 1000\r\n")
    return False


def imap_ok(conn: socket.socket) -> bool:
    conn.sendall(b"* OK [CAPABILITY IMAP4rev2 STARTTLS] ready\r\n")
    assert readline(conn) == b"q1 STARTTLS\r\n"
    conn.sendall(b"* CAPABILITY IMAP4rev2 STARTTLS\r\nq1 OK Begin TLS negotiation now\r\n")
    return True


def imap_preauth(conn: socket.socket) -> bool:
    conn.sendall(b"* PREAUTH logged in\r\n")
    return False


def pop3_ok(conn: socket.socket) -> bool:
    conn.sendall(b"+OK POP3 ready\r\n")
    assert readline(conn) == b"STLS\r\n"
    conn.sendall(b"+OK Begin TLS negotiation\r\n")
    return True


def pop3_refused(conn: socket.socket) -> bool:
    conn.sendall(b"+OK POP3 ready\r\n")
    readline(conn)
    conn.sendall(b"-ERR not supported\r\n")
    return False


def ldap_response(code: int, msg_id: int = 1) -> bytes:
    body = bytes([0x0A, 1, code]) + b"\x04\x00\x04\x00"
    op = bytes([0x78, len(body)]) + body
    inner = bytes([0x02, 1, msg_id]) + op
    return bytes([0x30, len(inner)]) + inner


def ldap_script(code: int, msg_id: int = 1) -> Script:
    def run(conn: socket.socket) -> bool:
        request = conn.recv(64)
        assert request == starttls.ldap_request()
        conn.sendall(ldap_response(code, msg_id))
        return code == 0 and msg_id == 1

    return run


def postgres_script(answer: bytes) -> Script:
    def run(conn: socket.socket) -> bool:
        assert conn.recv(8) == starttls.PG_SSL_REQUEST
        conn.sendall(answer)
        return answer == b"S"

    return run


def behind(script: Script, tls_handler: Handler | None = None) -> Handler:
    def handle(conn: socket.socket) -> None:
        if script(conn) and tls_handler is not None:
            tls_handler(conn)
        else:
            readline(conn)

    return handle


@pytest.mark.parametrize(
    ("scheme", "script"),
    [
        ("smtp", smtp_ok),
        ("imap", imap_ok),
        ("pop3", pop3_ok),
        ("ldap", ldap_script(0)),
        ("postgres", postgres_script(b"S")),
    ],
)
def test_probe_through_starttls(tmp_path: Path, scheme: str, script: Script) -> None:
    handler = behind(script, openssl_handler(tmp_path))
    with tcp_server(handler) as port:
        result = probe_targets([Target(scheme, "127.0.0.1", port)], Config(), timeout=3)
    assert result.errors == []
    rules = sorted(f.rule_id for f in result.findings)
    assert rules == ["cert-x509", "tls-kex"]
    assert all(f.location.path == f"{scheme}://127.0.0.1:{port}" for f in result.findings)


@pytest.mark.parametrize(
    ("scheme", "script", "message"),
    [
        ("smtp", smtp_no_starttls, "does not offer STARTTLS"),
        ("imap", imap_preauth, "PREAUTH"),
        ("pop3", pop3_refused, "does not offer STLS"),
        ("ldap", ldap_script(2), "result code 2"),
        ("ldap", ldap_script(0, msg_id=0), "result code 80"),
        ("postgres", postgres_script(b"N"), "does not accept SSL"),
        ("postgres", postgres_script(b"E"), "refused the SSL request"),
    ],
)
def test_refusals_are_errors(scheme: str, script: Script, message: str) -> None:
    with tcp_server(behind(script)) as port, pytest.raises(ProbeError, match=message):
        tls.hello_exchange(Target(scheme, "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)


def test_postgres_buffer_stuffing_is_refused() -> None:
    stuffed = postgres_script(b"S\x16\x03\x01")
    refused = pytest.raises(ProtocolError, match="before the TLS handshake")
    with tcp_server(behind(stuffed)) as port, refused:
        tls.hello_exchange(Target("postgres", "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)


@pytest.mark.parametrize(
    "greeting",
    [b"220" + b"x" * 2000 + b"\r\n", b"220-a\r\n" * 80, b"22x hello\r\n", b"220-a\r\n250 b\r\n"],
)
def test_hostile_smtp_replies(greeting: bytes) -> None:
    def script(conn: socket.socket) -> bool:
        conn.sendall(greeting)
        return False

    with tcp_server(behind(script)) as port, pytest.raises(ProtocolError):
        tls.hello_exchange(Target("smtp", "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)


@pytest.mark.parametrize(
    "reply",
    [
        b"\x31\x00",
        b"\x30\x84\x00\x00\x00\x01\x00",
        b"\x30\x82\x20\x00",
        ldap_response(0)[:-3] + b"\x0a\x01",
        bytes([0x30, 5, 0x02, 1, 7, 0x78, 0]),
    ],
)
def test_hostile_ldap_replies(reply: bytes) -> None:
    def script(conn: socket.socket) -> bool:
        conn.recv(64)
        conn.sendall(reply)
        return False

    #a length longer than what arrives ends in a timeout, which is also a refusal
    with tcp_server(behind(script)) as port, pytest.raises(ProbeError):
        tls.hello_exchange(Target("ldap", "127.0.0.1", port), Deadline(1), tls.PQ_OFFER)


def test_ldap_request_encoding() -> None:
    req = starttls.ldap_request()
    assert req[:5] == b"\x30\x1d\x02\x01\x01"
    assert req[5:7] == b"\x77\x18"
    assert req[7:9] == b"\x80\x16"
    assert req.endswith(b"1.3.6.1.4.1.1466.20037")


@pytest.mark.parametrize(
    ("text", "url"),
    [
        ("smtp://mx.example.test", "smtp://mx.example.test:25"),
        ("smtp://mx.example.test:587", "smtp://mx.example.test:587"),
        ("imap://mail.example.test", "imap://mail.example.test:143"),
        ("pop3://mail.example.test", "pop3://mail.example.test:110"),
        ("ldap://dir.example.test", "ldap://dir.example.test:389"),
        ("postgres://db.example.test", "postgres://db.example.test:5432"),
        ("smtps://mx.example.test", "smtps://mx.example.test:465"),
        ("imaps://mail.example.test", "imaps://mail.example.test:993"),
        ("pop3s://mail.example.test", "pop3s://mail.example.test:995"),
        ("ldaps://dir.example.test", "ldaps://dir.example.test:636"),
    ],
)
def test_new_schemes(text: str, url: str) -> None:
    assert parse_target(text).url == url


def test_implicit_tls_scheme_sends_the_hello_at_once(tmp_path: Path) -> None:
    with tcp_server(openssl_handler(tmp_path)) as port:
        result = probe_targets([Target("imaps", "127.0.0.1", port)], Config(), timeout=3)
    assert result.errors == []
    assert {f.rule_id for f in result.findings} == {"cert-x509", "tls-kex"}


def _talk(lines: list[bytes]) -> Script:
    #sends each reply after reading one client line, the first before reading anything
    def run(conn: socket.socket) -> bool:
        for i, reply in enumerate(lines):
            if i:
                readline(conn)
            conn.sendall(reply)
        return False

    return run


@pytest.mark.parametrize(
    ("scheme", "replies", "message"),
    [
        ("smtp", [b"554 go away\r\n"], "refused the session"),
        ("smtp", [b"220 hi\r\n", b"502 no\r\n"], "rejected EHLO"),
        ("smtp", [b"220 hi\r\n", b"250-x\r\n250 STARTTLS\r\n", b"454 later\r\n"], "refused"),
        ("imap", [b"* BYE busy\r\n"], "refused the session"),
        ("imap", [b"* OK hi\r\n", b"q1 BAD unknown\r\n"], "does not offer STARTTLS"),
        ("imap", [b"* OK hi\r\n", b"q9 OK what\r\n"], "malformed IMAP reply"),
        ("imap", [b"* OK hi\r\n", b"* x\r\n" * 70], "too many lines"),
        ("pop3", [b"-ERR busy\r\n"], "refused the session"),
    ],
)
def test_dialogue_errors(scheme: str, replies: list[bytes], message: str) -> None:
    with tcp_server(behind(_talk(replies))) as port, pytest.raises(ProbeError, match=message):
        tls.hello_exchange(Target(scheme, "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (bytes([0x30, 3, 0x04, 1, 1]), "without an id"),
        (bytes([0x30, 5, 0x02, 1, 1, 0x65, 0]), "not an ExtendedResponse"),
        (bytes([0x30, 5, 0x02, 1, 9, 0x78, 0]), "another request"),
        (bytes([0x30, 7, 0x02, 1, 1, 0x78, 2, 0x04, 0]), "without a result code"),
    ],
)
def test_ldap_result_rejects(reply: bytes, message: str) -> None:
    with pytest.raises(ProtocolError, match=message):
        starttls.ldap_result(reply)


def test_active_directory_four_byte_lengths(tmp_path: Path) -> None:
    body = bytes([0x0A, 1, 0]) + b"\x04\x00\x04\x00"
    op = b"\x78\x84" + len(body).to_bytes(4, "big") + body
    inner = b"\x02\x01\x01" + op
    reply = b"\x30\x84" + len(inner).to_bytes(4, "big") + inner
    assert starttls.ldap_result(reply) == 0

    def script(conn: socket.socket) -> bool:
        conn.recv(64)
        conn.sendall(reply)
        return True

    with tcp_server(behind(script, openssl_handler(tmp_path))) as port:
        result = probe_targets([Target("ldap", "127.0.0.1", port)], Config(), timeout=3)
    assert result.errors == []


def test_ldap_result_code_outside_the_response_is_refused() -> None:
    with pytest.raises(ProtocolError, match="truncated"):
        starttls.ldap_result(bytes([0x30, 8, 0x02, 1, 1, 0x78, 0, 0x0A, 1, 0]))


def test_smtp_data_after_the_go_ahead_is_refused() -> None:
    def script(conn: socket.socket) -> bool:
        smtp_ok_then = smtp_ok(conn)
        conn.sendall(b"EXTRA")
        return not smtp_ok_then

    refused = pytest.raises(ProtocolError, match="before the TLS handshake")
    with tcp_server(behind(script)) as port, refused:
        tls.hello_exchange(Target("smtp", "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)


def test_imap_okay_is_not_ok() -> None:
    def script(conn: socket.socket) -> bool:
        conn.sendall(b"* OK hi\r\n")
        readline(conn)
        conn.sendall(b"q1 OKAY sure\r\n")
        return False

    refused = pytest.raises(ProtocolError, match="malformed IMAP reply")
    with tcp_server(behind(script)) as port, refused:
        tls.hello_exchange(Target("imap", "127.0.0.1", port), Deadline(3), tls.PQ_OFFER)
