"""Bounded socket I/O: every read has a byte limit and the whole exchange has a deadline."""

from __future__ import annotations

import socket
import time
from collections.abc import Iterator
from contextlib import contextmanager


class ProbeError(Exception):
    """The endpoint could not be reached or answered with something we do not accept."""


class ProtocolError(ProbeError):
    pass


class Deadline:
    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise ProbeError("timed out")
        return left


MAX_ADDRESSES = 4


def _open(host: str, port: int, deadline: Deadline) -> socket.socket:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise ProbeError(f"cannot resolve {host}") from exc
    last = "no address"
    #one deadline for every address, so a long dns answer cannot stretch the budget
    for family, kind, proto, _, addr in infos[:MAX_ADDRESSES]:
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(deadline.remaining())
            sock.connect(addr)
        except TimeoutError:
            sock.close()
            last = "timed out while connecting"
        except ProbeError:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            last = f"cannot connect: {exc.strerror or type(exc).__name__}"
        else:
            return sock
    raise ProbeError(last)


@contextmanager
def connect(host: str, port: int, deadline: Deadline) -> Iterator[socket.socket]:
    sock = _open(host, port, deadline)
    try:
        yield sock
    finally:
        sock.close()


def recv_exact(sock: socket.socket, n: int, deadline: Deadline) -> bytes:
    chunks: list[bytes] = []
    need = n
    while need:
        sock.settimeout(deadline.remaining())
        try:
            chunk = sock.recv(min(need, 65536))
        except TimeoutError as exc:
            raise ProbeError("timed out while reading") from exc
        except OSError as exc:
            raise ProbeError(f"connection error: {exc.strerror or type(exc).__name__}") from exc
        if not chunk:
            raise ProtocolError("connection closed by the server")
        chunks.append(chunk)
        need -= len(chunk)
    return b"".join(chunks)


def send_all(sock: socket.socket, data: bytes, deadline: Deadline) -> None:
    sock.settimeout(deadline.remaining())
    try:
        sock.sendall(data)
    except OSError as exc:
        raise ProbeError(f"connection error: {exc.strerror or type(exc).__name__}") from exc


class Reader:
    """Bounds-checked big-endian reader over one message."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self._pos + n > len(self._data):
            raise ProtocolError("truncated message")
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def vector(self, length_bytes: int) -> bytes:
        return self.take(int.from_bytes(self.take(length_bytes), "big"))

    @property
    def done(self) -> bool:
        return self._pos == len(self._data)
