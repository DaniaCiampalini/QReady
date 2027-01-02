"""TLS probe. Sends a hand-built TLS 1.3 ClientHello (RFC 8446 section 4.1.2) and reads only
the server's first handshake message, so no session is ever completed or keyed.

Hybrid groups and share layouts follow RFC 10024 (draft-ietf-tls-ecdhe-mlkem): the
X25519MLKEM768 client share is the ML-KEM-768 encapsulation key followed by the X25519
share, and servers must check that key (FIPS 203 section 7.2), so a real key is sent.
"""

from __future__ import annotations

import contextlib
import os
import socket
import ssl
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from qready.core.catalog import FAMILIES, Algorithm
from qready.probes import starttls
from qready.probes.net import (
    Deadline,
    ProbeError,
    ProtocolError,
    Reader,
    connect,
    recv_exact,
    send_all,
)
from qready.probes.targets import Target


@dataclass(frozen=True)
class Group:
    name: str
    server_share: int
    pq: bool = False


#RFC 8446 section 4.2.7 and RFC 10024 section 7
GROUPS: dict[int, Group] = {
    0x11EC: Group("X25519MLKEM768", 1088 + 32, pq=True),
    0x11EB: Group("SecP256r1MLKEM768", 65 + 1088, pq=True),
    0x11ED: Group("SecP384r1MLKEM1024", 97 + 1568, pq=True),
    0x001D: Group("x25519", 32),
    0x001E: Group("x448", 56),
    0x0017: Group("secp256r1", 65),
    0x0018: Group("secp384r1", 97),
    0x0019: Group("secp521r1", 133),
    0x0100: Group("ffdhe2048", 256),
    0x0101: Group("ffdhe3072", 384),
    0x0102: Group("ffdhe4096", 512),
}
PQ_GROUPS = [code for code, g in GROUPS.items() if g.pq]
CLASSICAL_GROUPS = [code for code, g in GROUPS.items() if not g.pq]

X25519MLKEM768 = 0x11EC
X25519 = 0x001D

TLS13_SUITES = [0x1301, 0x1302, 0x1303]
#tls 1.2 suites by key exchange (RFC 5246, 5289, 7905, 8422)
SUITE_KEX: dict[int, str] = {
    **dict.fromkeys([0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8], "ECDH"),
    **dict.fromkeys([0xC009, 0xC00A, 0xC013, 0xC014], "ECDH"),
    **dict.fromkeys([0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039], "DH"),
    **dict.fromkeys([0x009C, 0x009D, 0x002F, 0x0035, 0x000A], "RSA"),
}
TLS12_ECDHE_AEAD = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]
SIGNATURE_SCHEMES = [
    *(0x0403, 0x0503, 0x0603),
    *(0x0804, 0x0805, 0x0806),
    *(0x0807, 0x0808),
    *(0x0401, 0x0501, 0x0601),
]

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

ALERTS = {
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}

_MAX_RECORD = 2**14 + 256
_MAX_SERVER_HELLO = 8192
_VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}


@dataclass(frozen=True)
class ServerReply:
    """What the server said to one ClientHello: a hello, a retry request or an alert."""

    version: str | None = None
    group: int | None = None
    cipher_suite: int | None = None
    retry: bool = False
    alert: int | None = None

    @property
    def alert_name(self) -> str:
        return ALERTS.get(self.alert or 0, f"alert {self.alert}")


def group_algorithm(code: int) -> Algorithm:
    name = GROUPS[code].name
    if code in (0x11EC, 0x11EB):
        return Algorithm(FAMILIES[name], variant="768")
    if code == 0x11ED:
        return Algorithm(FAMILIES[name], variant="1024")
    if name.startswith("ffdhe"):
        return Algorithm(FAMILIES["DH"], key_size=int(name[5:]))
    curve = {"x25519": "X25519", "x448": "X448"}.get(name, f"P-{name[4:7]}")
    return Algorithm(FAMILIES["ECDH"], curve=curve)


@dataclass(frozen=True)
class Offer:
    """What one ClientHello offers. Without tls13 the hello has no supported_versions and no
    key_share, which is how a TLS 1.2 or older client looks."""

    groups: list[int]
    shares: list[int]
    suites: list[int]
    versions: list[int]
    tls13: bool


PQ_OFFER = Offer(PQ_GROUPS, [X25519MLKEM768], TLS13_SUITES, [0x0304], tls13=True)
DEFAULT_OFFER = Offer(
    PQ_GROUPS[:1] + CLASSICAL_GROUPS + PQ_GROUPS[1:],
    [X25519MLKEM768, X25519],
    TLS13_SUITES + TLS12_ECDHE_AEAD,
    [0x0304, 0x0303],
    tls13=True,
)
LEGACY_OFFER = Offer(
    [g for g in CLASSICAL_GROUPS if not GROUPS[g].name.startswith("ffdhe")],
    [],
    list(SUITE_KEX),
    [0x0303, 0x0302, 0x0301],
    tls13=False,
)


def _u16(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _vec(data: bytes, length_bytes: int) -> bytes:
    return len(data).to_bytes(length_bytes, "big") + data


def _ext(kind: int, body: bytes) -> bytes:
    return _u16(kind) + _vec(body, 2)


def _share(code: int) -> bytes:
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    if code == X25519MLKEM768:
        encap = mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes(*raw)
        return encap + x25519.X25519PrivateKey.generate().public_key().public_bytes(*raw)
    if code == X25519:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(*raw)
    raise ValueError(f"no key share builder for group {code:#06x}")


def client_hello(server_name: str | None, offer: Offer, session_id: bytes) -> bytes:
    """A complete TLS record holding one ClientHello. The private keys are thrown away."""
    extensions = b""
    if server_name is not None:
        name = server_name.encode("ascii")
        extensions += _ext(0, _vec(b"\x00" + _vec(name, 2), 2))
    extensions += _ext(10, _vec(b"".join(_u16(g) for g in offer.groups), 2))
    if any(s not in TLS13_SUITES for s in offer.suites):
        extensions += _ext(11, _vec(b"\x00", 1))
    extensions += _ext(13, _vec(b"".join(_u16(s) for s in SIGNATURE_SCHEMES), 2))
    if offer.tls13:
        extensions += _ext(43, _vec(b"".join(_u16(v) for v in offer.versions), 1))
        entries = b"".join(_u16(code) + _vec(_share(code), 2) for code in offer.shares)
        extensions += _ext(51, _vec(entries, 2))
    body = (
        _u16(0x0303)
        + os.urandom(32)
        + _vec(session_id, 1)
        + _vec(b"".join(_u16(s) for s in offer.suites), 2)
        + _vec(b"\x00", 1)
        + _vec(extensions, 2)
    )
    handshake = b"\x01" + _vec(body, 3)
    return b"\x16\x03\x01" + _vec(handshake, 2)


def parse_server_hello(body: bytes, offer: Offer, session_id: bytes) -> ServerReply:
    """Parses a ServerHello or HelloRetryRequest body (after the 4 byte handshake header)."""
    r = Reader(body)
    legacy = r.u16()
    random = r.take(32)
    echoed = r.vector(1)
    suite = r.u16()
    if r.u8() != 0:
        raise ProtocolError("server chose a compression method")
    seen: set[int] = set()
    selected_version: int | None = None
    group: int | None = None
    retry = random == HRR_RANDOM
    if not r.done:
        ext = Reader(r.vector(2))
        while not ext.done:
            kind = ext.u16()
            data = Reader(ext.vector(2))
            if kind in seen:
                raise ProtocolError(f"duplicate extension {kind}")
            seen.add(kind)
            if kind == 43:
                selected_version = data.u16()
            elif kind == 51:
                group = data.u16()
                if group not in offer.groups:
                    raise ProtocolError("server selected a group the client did not offer")
                if not retry:
                    share = data.vector(2)
                    if group not in offer.shares:
                        raise ProtocolError("server answered a key share the client never sent")
                    if len(share) != GROUPS[group].server_share:
                        raise ProtocolError(f"wrong key share length for {GROUPS[group].name}")
            else:
                continue
            if not data.done:
                raise ProtocolError(f"malformed extension {kind}")
    if not r.done:
        raise ProtocolError("trailing bytes after ServerHello")
    if selected_version is not None and not offer.tls13:
        raise ProtocolError("supported_versions in reply to a hello that did not send it")
    version = selected_version if selected_version is not None else legacy
    if version not in offer.versions or version not in _VERSIONS:
        raise ProtocolError(f"server selected a version the client did not offer ({version:#06x})")
    if suite not in offer.suites:
        raise ProtocolError("server selected a cipher suite the client did not offer")
    if version == 0x0304:
        if legacy != 0x0303 or suite not in TLS13_SUITES:
            raise ProtocolError("inconsistent TLS 1.3 ServerHello")
        if echoed != session_id:
            raise ProtocolError("session id not echoed")
        if retry:
            if group in offer.shares:
                raise ProtocolError("retry request for a group that already had a share")
            if group is None and 44 not in seen:
                raise ProtocolError("HelloRetryRequest that asks for nothing")
        elif group is None:
            raise ProtocolError("TLS 1.3 ServerHello without a key share")
    else:
        if retry:
            raise ProtocolError("HelloRetryRequest outside TLS 1.3")
        if suite in TLS13_SUITES or group is not None:
            raise ProtocolError(f"TLS 1.3 fields in a {_VERSIONS[version]} ServerHello")
    return ServerReply(version=_VERSIONS[version], group=group, cipher_suite=suite, retry=retry)


def read_reply(
    sock: socket.socket, deadline: Deadline, offer: Offer, session_id: bytes
) -> ServerReply:
    buffer = b""
    while True:
        header = recv_exact(sock, 5, deadline)
        kind, major, length = header[0], header[1], int.from_bytes(header[3:5], "big")
        if kind not in (21, 22) or major != 3 or not 0 < length <= _MAX_RECORD:
            raise ProtocolError("the server did not answer with TLS")
        fragment = recv_exact(sock, length, deadline)
        if kind == 21:
            if buffer or length != 2:
                raise ProtocolError("malformed alert")
            return ServerReply(alert=fragment[1])
        buffer += fragment
        if len(buffer) >= 4:
            if buffer[0] != 2:
                raise ProtocolError("first handshake message is not a ServerHello")
            size = int.from_bytes(buffer[1:4], "big")
            if size > _MAX_SERVER_HELLO:
                raise ProtocolError("ServerHello is too large")
            if len(buffer) >= 4 + size:
                return parse_server_hello(buffer[4 : 4 + size], offer, session_id)


def hello_exchange(target: Target, deadline: Deadline, offer: Offer) -> ServerReply:
    session_id = os.urandom(32)
    record = client_hello(None if target.is_ip else target.host, offer, session_id)
    with connect(target.host, target.port, deadline) as sock:
        starttls.negotiate(sock, target.scheme, deadline)
        send_all(sock, record, deadline)
        return read_reply(sock, deadline, offer, session_id)


def fetch_certificate(target: Target, deadline: Deadline) -> x509.Certificate:
    """Leaf certificate over a normal handshake. It is not validated: the point is to
    inventory what the server presents, whoever issued it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    #no data is exchanged, so accept whatever old server the inventory has to cover
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    with connect(target.host, target.port, deadline) as raw:
        starttls.negotiate(raw, target.scheme, deadline)
        raw.settimeout(deadline.remaining())
        try:
            with ctx.wrap_socket(
                raw, server_hostname=None if target.is_ip else target.host
            ) as tls:
                der = tls.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError) as exc:
            raise ProbeError(f"TLS handshake failed: {exc.__class__.__name__}") from exc
    if not der:
        raise ProbeError("server sent no certificate")
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise ProbeError("server certificate could not be parsed") from exc


@dataclass
class TlsReport:
    pq: ServerReply | None = None
    default: ServerReply | None = None
    legacy: ServerReply | None = None
    certificate: x509.Certificate | None = None


def usable(reply: ServerReply | None) -> bool:
    return reply is not None and reply.alert is None and (
        reply.group is not None or reply.version != "TLS 1.3"
    )


def probe(
    target: Target, timeout: float, *, with_certificate: bool = True
) -> tuple[TlsReport, list[str]]:
    """Up to three hellos: hybrid groups only (is post-quantum supported at all?), hybrid first
    with classical fallbacks (what does an ordinary client get?) and, only when neither gave a
    usable answer, TLS 1.2 and older with RSA, DHE and ECDHE suites."""
    report = TlsReport()
    errors: list[str] = []
    for name, offer in (("pq", PQ_OFFER), ("default", DEFAULT_OFFER)):
        try:
            setattr(report, name, hello_exchange(target, Deadline(timeout), offer))
        except ProbeError as exc:
            errors.append(f"{name} hello: {exc}")
    if not usable(report.default) and not usable(report.pq):
        try:
            report.legacy = hello_exchange(target, Deadline(timeout), LEGACY_OFFER)
        except ProbeError as exc:
            errors.append(f"legacy hello: {exc}")
        if not usable(report.legacy) and not errors:
            alerts = [r.alert_name for r in (report.pq, report.default, report.legacy) if r]
            errors.append(f"no key exchange accepted ({', '.join(alerts)})")
    if with_certificate:
        try:
            report.certificate = fetch_certificate(target, Deadline(timeout))
        except ProbeError as exc:
            errors.append(f"certificate: {exc}")
    return report, errors
