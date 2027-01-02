"""Plaintext steps that come before TLS on mail, directory and database ports.

Each exchange follows its specification: SMTP STARTTLS (RFC 3207), IMAP STARTTLS and POP3
STLS (RFC 2595, with the IMAP greeting of RFC 9051), LDAP StartTLS (RFC 4511 section 4.14)
and the PostgreSQL SSLRequest (protocol documentation, "SSL Session Encryption"). Replies are
read one byte at a time up to the end of each line or message, so nothing that belongs to the
TLS handshake is consumed. A server that sends anything after its go-ahead, before the client
has spoken TLS, is refused: that is how buffer stuffing starts (CVE-2021-23222 for PostgreSQL).
"""

from __future__ import annotations

import re
import socket

from qready.probes.net import Deadline, ProbeError, ProtocolError, recv_exact, send_all

#schemes that start in plaintext, and schemes that are tls from the first byte
STARTTLS_PORTS = {"smtp": 25, "imap": 143, "pop3": 110, "ldap": 389, "postgres": 5432}
IMPLICIT_TLS_PORTS = {"smtps": 465, "imaps": 993, "pop3s": 995, "ldaps": 636}

MAX_LINE = 1024
MAX_LINES = 64
MAX_LDAP = 4096
#how long to watch for bytes a server should not send before the client hello
STUFFING_WINDOW = 0.1
EHLO_NAME = "qready.invalid"
LDAP_STARTTLS = b"1.3.6.1.4.1.1466.20037"
PG_SSL_REQUEST = (8).to_bytes(4, "big") + (80877103).to_bytes(4, "big")


def _line(sock: socket.socket, deadline: Deadline) -> str:
    out = bytearray()
    while not out.endswith(b"\n"):
        if len(out) >= MAX_LINE:
            raise ProtocolError("reply line too long")
        out += recv_exact(sock, 1, deadline)
    #replies are ascii; anything else is shown escaped, never interpreted
    return out.rstrip(b"\r\n").decode("ascii", "backslashreplace")


def _smtp_reply(sock: socket.socket, deadline: Deadline) -> tuple[int, list[str]]:
    lines: list[str] = []
    for _ in range(MAX_LINES):
        line = _line(sock, deadline)
        m = re.fullmatch(r"(\d{3})([ -])(.*)", line) or re.fullmatch(r"(\d{3})()()", line)
        if not m or (lines and m.group(1) != lines[0][:3]):
            raise ProtocolError("malformed SMTP reply")
        lines.append(line)
        if m.group(2) != "-":
            return int(m.group(1)), [x[4:] for x in lines]
    raise ProtocolError("SMTP reply has too many lines")


def _smtp(sock: socket.socket, deadline: Deadline) -> None:
    code, _ = _smtp_reply(sock, deadline)
    if code != 220:
        raise ProbeError(f"SMTP server refused the session ({code})")
    send_all(sock, f"EHLO {EHLO_NAME}\r\n".encode("ascii"), deadline)
    code, lines = _smtp_reply(sock, deadline)
    if code != 250:
        raise ProbeError(f"SMTP server rejected EHLO ({code})")
    if not any(x.split(" ", 1)[0].upper() == "STARTTLS" for x in lines[1:]):
        raise ProbeError("SMTP server does not offer STARTTLS")
    send_all(sock, b"STARTTLS\r\n", deadline)
    code, _ = _smtp_reply(sock, deadline)
    if code != 220:
        raise ProbeError(f"SMTP server refused STARTTLS ({code})")


def _imap(sock: socket.socket, deadline: Deadline) -> None:
    greeting = _line(sock, deadline)
    if greeting.upper().startswith("* PREAUTH"):
        #already authenticated, where STARTTLS is not allowed
        raise ProbeError("IMAP server sent PREAUTH, so STARTTLS is not possible")
    if not greeting.upper().startswith("* OK"):
        raise ProbeError("IMAP server refused the session")
    send_all(sock, b"q1 STARTTLS\r\n", deadline)
    for _ in range(MAX_LINES):
        line = _line(sock, deadline)
        if line.startswith("* "):
            continue
        word = line.upper().split(" ", 2)[:2]
        if word == ["Q1", "OK"]:
            return
        if word in (["Q1", "NO"], ["Q1", "BAD"]):
            raise ProbeError("IMAP server does not offer STARTTLS")
        raise ProtocolError("malformed IMAP reply")
    raise ProtocolError("IMAP reply has too many lines")


def _pop3(sock: socket.socket, deadline: Deadline) -> None:
    if not _line(sock, deadline).startswith("+OK"):
        raise ProbeError("POP3 server refused the session")
    send_all(sock, b"STLS\r\n", deadline)
    if not _line(sock, deadline).startswith("+OK"):
        raise ProbeError("POP3 server does not offer STLS")


def _tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, start, end) of the BER element at pos inside [pos, end), definite lengths only
    (RFC 4511 5.1). Long lengths may use up to four octets: Active Directory uses four."""
    if pos + 2 > end:
        raise ProtocolError("truncated LDAP message")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first & 0x80:
        size = first & 0x7F
        if not 1 <= size <= 4 or pos + size > end:
            raise ProtocolError("bad LDAP length")
        length = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    else:
        length = first
    if pos + length > end:
        raise ProtocolError("truncated LDAP message")
    return tag, pos, pos + length


def _ldap_message(sock: socket.socket, deadline: Deadline) -> bytes:
    head = recv_exact(sock, 2, deadline)
    if head[0] != 0x30:
        raise ProtocolError("not an LDAP message")
    if head[1] & 0x80:
        size = head[1] & 0x7F
        if not 1 <= size <= 4:
            raise ProtocolError("bad LDAP length")
        extra = recv_exact(sock, size, deadline)
        length = int.from_bytes(extra, "big")
        head += extra
    else:
        length = head[1]
    if length > MAX_LDAP:
        raise ProtocolError("LDAP reply too large")
    return head + recv_exact(sock, length, deadline)


def ldap_request() -> bytes:
    name = bytes([0x80, len(LDAP_STARTTLS)]) + LDAP_STARTTLS
    op = bytes([0x77, len(name)]) + name
    body = b"\x02\x01\x01" + op
    return bytes([0x30, len(body)]) + body


def ldap_result(message: bytes) -> int:
    """resultCode of the ExtendedResponse to message 1."""
    tag, start, end = _tlv(message, 0, len(message))
    if tag != 0x30 or end != len(message):
        raise ProtocolError("not an LDAP message")
    tag, lo, hi = _tlv(message, start, end)
    if tag != 0x02 or not 1 <= hi - lo <= 4:
        raise ProtocolError("LDAP message without an id")
    msg_id = int.from_bytes(message[lo:hi], "big")
    tag, lo, hi = _tlv(message, hi, end)
    if tag != 0x78:
        raise ProtocolError("LDAP reply is not an ExtendedResponse")
    if msg_id not in (0, 1):
        raise ProtocolError("LDAP reply to another request")
    #the result code must sit inside the response, not after it
    tag, rlo, rhi = _tlv(message, lo, hi)
    if tag != 0x0A or not 1 <= rhi - rlo <= 4:
        raise ProtocolError("LDAP reply without a result code")
    code = int.from_bytes(message[rlo:rhi], "big")
    #message id 0 is a notice of disconnection, never a yes
    return code if msg_id == 1 else code or 80


def _ldap(sock: socket.socket, deadline: Deadline) -> None:
    send_all(sock, ldap_request(), deadline)
    code = ldap_result(_ldap_message(sock, deadline))
    if code != 0:
        raise ProbeError(f"LDAP server refused StartTLS (result code {code})")


def _pending(sock: socket.socket, deadline: Deadline) -> bool:
    """Whether the server sent more bytes, peeked so that none are taken from the stream."""
    sock.settimeout(min(STUFFING_WINDOW, deadline.remaining()))
    try:
        return bool(sock.recv(1, socket.MSG_PEEK))
    except (TimeoutError, BlockingIOError):
        return False
    except OSError as exc:
        raise ProbeError(f"connection error: {exc.strerror or type(exc).__name__}") from exc


def _postgres(sock: socket.socket, deadline: Deadline) -> None:
    send_all(sock, PG_SSL_REQUEST, deadline)
    answer = recv_exact(sock, 1, deadline)
    if answer == b"N":
        raise ProbeError("PostgreSQL server does not accept SSL")
    if answer != b"S":
        raise ProbeError("PostgreSQL server refused the SSL request")


_HANDLERS = {"smtp": _smtp, "imap": _imap, "pop3": _pop3, "ldap": _ldap, "postgres": _postgres}


def negotiate(sock: socket.socket, scheme: str, deadline: Deadline) -> None:
    """Runs the plaintext step for scheme, leaving the socket ready for a ClientHello."""
    handler = _HANDLERS.get(scheme)
    if handler is None:
        return
    handler(sock, deadline)
    if _pending(sock, deadline):
        raise ProtocolError(f"{scheme} server sent data before the TLS handshake")
