"""SSH probe. Reads the server identification line (RFC 4253 section 4.2) and its
SSH_MSG_KEXINIT (section 7.1), then closes. No key exchange is started, so the host key
itself is never seen: only the algorithms the server is willing to use."""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass

from qready import __version__
from qready.core.catalog import FAMILIES, Algorithm, Primitive
from qready.probes.net import (
    Deadline,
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


@dataclass(frozen=True)
class KexInit:
    software: str
    kex: list[str]
    host_keys: list[str]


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
    return KexInit(software=software, kex=lists[0], host_keys=lists[1])


def read_packet(sock: socket.socket, deadline: Deadline) -> bytes:
    length = int.from_bytes(recv_exact(sock, 4, deadline), "big")
    if not 12 <= length <= _MAX_PACKET - 4:
        raise ProtocolError("invalid packet length")
    packet = recv_exact(sock, length, deadline)
    padding = packet[0]
    if padding < 4 or padding >= length - 1:
        raise ProtocolError("invalid padding length")
    return packet[1 : length - padding]


def probe(target: Target, timeout: float) -> KexInit:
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
        return parse_kexinit(read_packet(sock, deadline), software)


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
