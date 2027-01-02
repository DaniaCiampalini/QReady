"""SSH probe. Reads the server identification line (RFC 4253 section 4.2) and its
SSH_MSG_KEXINIT (section 7.1). When the server offers an RSA or DSA host key, whose size the
algorithm name does not give, the probe goes one step further: it sends its own KEXINIT naming
one ECDH method (RFC 5656, RFC 8731) and that host key type, sends its ephemeral key and reads
SSH_MSG_KEX_ECDH_REPLY, which carries the host key. It then closes without sending NEWKEYS:
nothing is authenticated and the signature is not checked, because the point is the inventory."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from qready import __version__
from qready.core.catalog import FAMILIES, Algorithm, Primitive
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

_MAX_LINE = 255
_MAX_PREAMBLE_LINES = 32
_MAX_PACKET = 35000
_NAME = re.compile(r"[\x21-\x7e]{1,64}")

#post-quantum hybrids named in the OpenSSH 9.9 and 10.0 release notes
PQ_KEX = {
    "mlkem768x25519-sha256": "X25519MLKEM768",
    "sntrup761x25519-sha512": "sntrup761x25519",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519",
}
#RFC 9142 table 12
WEAK_KEX = {
    "rsa1024-sha1": "MUST NOT",
    "diffie-hellman-group1-sha1": "SHOULD NOT",
    "diffie-hellman-group-exchange-sha1": "SHOULD NOT",
}
_WEAK_GSS = re.compile(r"gss-(?:group1|group14|gex)-sha1-.+")


def weak_kex(name: str) -> str | None:
    """The RFC 9142 verdict for a method it deprecates, else None."""
    if name in WEAK_KEX:
        return WEAK_KEX[name]
    return "SHOULD NOT" if _WEAK_GSS.fullmatch(name) else None
#markers that share the kex list but are not algorithms
PSEUDO_KEX = re.compile(r"ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com")


#ecdh methods the probe can run, in the order it prefers them
ECDH_KEX = {
    "curve25519-sha256": None,
    "curve25519-sha256@libssh.org": None,
    "ecdh-sha2-nistp256": ec.SECP256R1(),
    "ecdh-sha2-nistp384": ec.SECP384R1(),
    "ecdh-sha2-nistp521": ec.SECP521R1(),
}
#host key types whose size the name does not tell
SIZED_HOST_KEYS = ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-dss")
_CURVE_BITS = {"nistp256": 256, "nistp384": 384, "nistp521": 521}
_MAX_HOST_KEY = 16384
_MAX_MODULUS_BITS = 16384


@dataclass(frozen=True)
class HostKey:
    kind: str
    bits: int | None
    fingerprint: str


@dataclass(frozen=True)
class KexInit:
    software: str
    kex: list[str]
    host_keys: list[str]
    lists: tuple[list[str], ...] = ()
    host_key: HostKey | None = None
    host_key_error: str | None = None


def _line(sock: socket.socket, deadline: Deadline) -> bytes:
    out = bytearray()
    while not out.endswith(b"\n"):
        if len(out) >= _MAX_LINE:
            raise ProtocolError("identification line too long")
        out += recv_exact(sock, 1, deadline)
    return bytes(out)


def parse_identification(line: bytes) -> str:
    text = line.rstrip(b"\r\n")
    if not re.fullmatch(rb"SSH-(2\.0|1\.99)-[\x21-\x2c\x2e-\x7e]+( [\x20-\x7e]*)?", text):
        raise ProtocolError("not an SSH 2.0 server")
    return text.split(b"-", 2)[2].split(b" ", 1)[0].decode("ascii")


def _names(r: Reader) -> list[str]:
    raw = r.vector(4)
    if not raw:
        return []
    try:
        names = raw.decode("ascii").split(",")
    except UnicodeDecodeError as exc:
        raise ProtocolError("algorithm names must be ASCII") from exc
    if not all(_NAME.fullmatch(n) for n in names):
        raise ProtocolError("malformed algorithm name list")
    return names


def parse_kexinit(payload: bytes, software: str) -> KexInit:
    r = Reader(payload)
    if r.u8() != 20:
        raise ProtocolError("first packet is not SSH_MSG_KEXINIT")
    r.take(16)
    lists = [_names(r) for _ in range(10)]
    if not lists[0] or not lists[1]:
        #RFC 4253 section 7.1: both lists must name at least one algorithm
        raise ProtocolError("empty key exchange or host key list")
    r.u8()
    r.u32()
    if not r.done:
        raise ProtocolError("trailing bytes after KEXINIT")
    return KexInit(software=software, kex=lists[0], host_keys=lists[1], lists=tuple(lists))


def read_packet(sock: socket.socket, deadline: Deadline) -> bytes:
    length = int.from_bytes(recv_exact(sock, 4, deadline), "big")
    if not 12 <= length <= _MAX_PACKET - 4:
        raise ProtocolError("invalid packet length")
    packet = recv_exact(sock, length, deadline)
    padding = packet[0]
    if padding < 4 or padding >= length - 1:
        raise ProtocolError("invalid padding length")
    return packet[1 : length - padding]


def packet(payload: bytes) -> bytes:
    """Unencrypted binary packet: block size 8, at least 4 bytes of padding (RFC 4253 6)."""
    pad = 8 - (5 + len(payload)) % 8
    pad += 8 if pad < 4 else 0
    body = bytes([pad]) + payload + os.urandom(pad)
    return len(body).to_bytes(4, "big") + body


def _string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _name_list(names: list[str]) -> bytes:
    return _string(",".join(names).encode("ascii"))


def client_kexinit(server: KexInit, kex: str, host_key: str) -> bytes:
    #one kex and one host key type, so the server has nothing left to choose; the cipher,
    #mac and compression lists are the server's own, so every direction has a match
    lists = [[kex], [host_key], *server.lists[2:8], [], []]
    return b"\x14" + os.urandom(16) + b"".join(_name_list(x) for x in lists) + b"\x00" * 5


def _ephemeral(kex: str) -> bytes:
    curve = ECDH_KEX[kex]
    if curve is None:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    point = ec.generate_private_key(curve).public_key()
    return point.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _mpint(r: Reader) -> int:
    raw = r.vector(4)
    value = int.from_bytes(raw, "big", signed=True)
    if value <= 0 or value.bit_length() > _MAX_MODULUS_BITS:
        raise ProtocolError("invalid integer in the host key")
    return value


def parse_host_key(blob: bytes) -> HostKey:
    """Type and size of a public host key blob (RFC 4253 6.6, RFC 5656 3.1, RFC 8709)."""
    r = Reader(blob)
    try:
        kind = r.vector(4).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("host key type must be ASCII") from exc
    bits: int | None
    if kind == "ssh-rsa":
        _mpint(r)
        bits = _mpint(r).bit_length()
    elif kind == "ssh-dss":
        bits = _mpint(r).bit_length()
        for _ in range(3):
            _mpint(r)
    elif kind.startswith("ecdsa-sha2-"):
        curve = r.vector(4).decode("ascii", "replace")
        if curve != kind.removeprefix("ecdsa-sha2-"):
            raise ProtocolError("ECDSA host key names two different curves")
        bits = _CURVE_BITS.get(curve)
        r.vector(4)
    elif kind in {"ssh-ed25519", "ssh-ed448"}:
        bits = 256 if kind == "ssh-ed25519" else 456
        r.vector(4)
    else:
        raise ProtocolError(f"unexpected host key type {kind[:40]!r}")
    if not r.done:
        raise ProtocolError("trailing bytes in the host key")
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return HostKey(kind=kind, bits=bits, fingerprint=f"SHA256:{digest}")


def parse_ecdh_reply(payload: bytes) -> HostKey:
    r = Reader(payload)
    if r.u8() != 31:
        raise ProtocolError("expected SSH_MSG_KEX_ECDH_REPLY")
    blob = r.vector(4)
    if not blob or len(blob) > _MAX_HOST_KEY:
        raise ProtocolError("invalid host key length")
    r.vector(4)
    r.vector(4)
    if not r.done:
        raise ProtocolError("trailing bytes after KEX_ECDH_REPLY")
    return parse_host_key(blob)


def _read_reply(sock: socket.socket, deadline: Deadline) -> HostKey:
    for _ in range(4):
        payload = read_packet(sock, deadline)
        if not payload:
            raise ProtocolError("empty packet")
        if payload[0] == 1:
            raise ProbeError("server closed the key exchange (SSH_MSG_DISCONNECT)")
        if payload[0] in (2, 4):
            #ignore and debug messages may come at any time
            continue
        return parse_ecdh_reply(payload)
    raise ProtocolError("no key exchange reply from the server")


def _host_key(sock: socket.socket, server: KexInit, deadline: Deadline) -> HostKey | None:
    wanted = next((h for h in SIZED_HOST_KEYS if h in server.host_keys), None)
    if wanted is None:
        #every other host key type names its size
        return None
    kex = next((k for k in ECDH_KEX if k in server.kex), None)
    if kex is None:
        raise ProbeError("no ECDH key exchange offered, which qready needs to read it")
    send_all(sock, packet(client_kexinit(server, kex, wanted)), deadline)
    send_all(sock, packet(b"\x1e" + _string(_ephemeral(kex))), deadline)
    key = _read_reply(sock, deadline)
    expected = "ssh-dss" if wanted == "ssh-dss" else "ssh-rsa"
    if key.kind != expected:
        raise ProtocolError(f"server sent a {key.kind} key when {wanted} was agreed")
    return key


def probe(target: Target, timeout: float, *, host_key: bool = True) -> KexInit:
    deadline = Deadline(timeout)
    with connect(target.host, target.port, deadline) as sock:
        send_all(sock, f"SSH-2.0-qready_{__version__}\r\n".encode("ascii"), deadline)
        for _ in range(_MAX_PREAMBLE_LINES):
            line = _line(sock, deadline)
            if line.startswith(b"SSH-"):
                software = parse_identification(line)
                break
        else:
            raise ProtocolError("no identification line from the server")
        server = parse_kexinit(read_packet(sock, deadline), software)
        if not host_key:
            return server
        try:
            key = _host_key(sock, server, deadline)
        except ProbeError as exc:
            return replace(server, host_key_error=str(exc))
        return replace(server, host_key=key)


def kex_algorithm(name: str) -> Algorithm | None:
    if name in PQ_KEX:
        fam = PQ_KEX[name]
        return Algorithm(FAMILIES[fam], variant="768" if fam == "X25519MLKEM768" else None)
    base = name.removesuffix("@libssh.org")
    if base in {"curve25519-sha256", "curve448-sha512"}:
        return Algorithm(FAMILIES["ECDH"], curve="X25519" if "25519" in base else "X448")
    if m := re.fullmatch(r"ecdh-sha2-nistp(256|384|521)", base):
        return Algorithm(FAMILIES["ECDH"], curve=f"P-{m.group(1)}")
    if m := re.fullmatch(r"rsa(1024|2048)-sha(1|256)", base):
        return Algorithm(
            FAMILIES["RSA"], key_size=int(m.group(1)), primitive_override=Primitive.PKE
        )
    groups = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
    if m := re.fullmatch(r"diffie-hellman-group(\d+)-sha(1|256|512)", base):
        return Algorithm(FAMILIES["DH"], key_size=groups.get(m.group(1)))
    if base.startswith("diffie-hellman-group-exchange-"):
        return Algorithm(FAMILIES["DH"])
    return None


def host_key_algorithm(name: str) -> Algorithm | None:
    base = name.removesuffix("-cert-v01@openssh.com").removeprefix("sk-")
    base = base.removesuffix("@openssh.com")
    sig = Primitive.SIGNATURE
    if base in {"ssh-ed25519", "ssh-ed448"}:
        return Algorithm(FAMILIES["EdDSA"], curve="Ed25519" if "25519" in base else "Ed448")
    if m := re.fullmatch(r"ecdsa-sha2-nistp(256|384|521)", base):
        hashed = {"256": "SHA-256", "384": "SHA-384", "521": "SHA-512"}[m.group(1)]
        return Algorithm(FAMILIES["ECDSA"], curve=f"P-{m.group(1)}", hash=hashed)
    if m := re.fullmatch(r"rsa-sha2-(256|512)", base):
        return Algorithm(FAMILIES["RSA"], hash=f"SHA-{m.group(1)}", primitive_override=sig)
    if base == "ssh-rsa":
        return Algorithm(FAMILIES["RSA"], hash="SHA-1", primitive_override=sig)
    if base == "ssh-dss":
        return Algorithm(FAMILIES["DSA"], key_size=1024, hash="SHA-1")
    return None
