"""Parsing of probe targets. Only single, explicitly named endpoints are accepted."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from qready.probes.starttls import IMPLICIT_TLS_PORTS, STARTTLS_PORTS

MAX_TARGETS = 64
DEFAULT_PORTS = {
    "tls": 443,
    "ssh": 22,
    **STARTTLS_PORTS,
    **IMPLICIT_TLS_PORTS,
}

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


class TargetError(ValueError):
    pass


@dataclass(frozen=True, order=True)
class Target:
    scheme: str
    host: str
    port: int

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


def _host(raw: str) -> str:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        return addr.compressed
    name = raw.lower().removesuffix(".")
    #ascii names only: no ranges, globs, cidr blocks or idna guessing
    if not name or len(name) > 253 or not all(_LABEL.fullmatch(p) for p in name.split(".")):
        raise TargetError(f"invalid host name {raw!r}")
    if re.fullmatch(r"[0-9.]+", name):
        raise TargetError(f"invalid IPv4 address {raw!r}")
    return name


def parse_target(text: str) -> Target:
    """scheme://host[:port] for the schemes in DEFAULT_PORTS, or a bare host[:port] (TLS).
    IPv6 goes in brackets: tls://[2001:db8::1]:8443."""
    raw = text.strip()
    if not raw or len(raw) > 300:
        raise TargetError(f"invalid target {text!r}")
    scheme, sep, rest = raw.partition("://")
    if not sep:
        scheme, rest = "tls", raw
    scheme = scheme.lower()
    if scheme not in DEFAULT_PORTS:
        known = ", ".join(f"{s}://" for s in DEFAULT_PORTS)
        raise TargetError(f"unsupported scheme {scheme!r} (use one of {known})")
    if any(c in rest for c in "/?#@*,"):
        raise TargetError(f"invalid target {text!r}: give one host, not a path or a range")
    port: str | None = None
    if rest.startswith("["):
        host, bracket, tail = rest[1:].partition("]")
        if not bracket or (tail and not tail.startswith(":")):
            raise TargetError(f"invalid target {text!r}")
        port = tail[1:] if tail else None
        if ":" not in host:
            raise TargetError(f"brackets are only for IPv6 addresses: {text!r}")
    elif rest.count(":") == 1:
        host, port = rest.split(":")
    elif ":" in rest:
        raise TargetError(f"put IPv6 addresses in brackets: {text!r}")
    else:
        host = rest
    number = DEFAULT_PORTS[scheme]
    if port is not None:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise TargetError(f"invalid port in {text!r}")
        number = int(port)
    return Target(scheme, _host(host), number)


def parse_targets(texts: list[str]) -> list[Target]:
    targets = sorted({parse_target(t) for t in texts})
    if not targets:
        raise TargetError("no targets given")
    if len(targets) > MAX_TARGETS:
        raise TargetError(f"{len(targets)} targets given, the limit is {MAX_TARGETS}")
    return targets
