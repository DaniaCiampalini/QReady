"""Small, bounded readers for the TLS and SSH settings of common server configuration files.

They read only the directives that decide protocol versions, cipher suites, key exchange
groups and SSH algorithms. Includes are not followed: each included file is scanned on its own
when it is inside the scanned tree.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from qready.scanners.config.tls import VERSIONS, Setting, TlsSettings

MAX_STATEMENTS = 20000
MAX_DEPTH = 32


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Statement:
    words: tuple[str, ...]
    line: int
    block: bool = False
    section: int = 0


def _versions(names: list[str]) -> set[str]:
    canon = {v.lower(): v for v in VERSIONS}
    canon["tlsv1.0"] = "TLSv1"
    return {canon[n.lower()] for n in names if n.lower() in canon}


def version_range(low: str | None, high: str | None) -> set[str] | None:
    """The versions between low and high. A missing or unusable bound (DTLS versions, None)
    falls back to TLSv1.2 and TLSv1.3, the floor and ceiling of current servers and OpenSSL 3;
    None when neither bound names a TLS or SSL version."""
    order = list(VERSIONS)
    lo_name = next(iter(_versions([low])), None) if low else None
    hi_name = next(iter(_versions([high])), None) if high else None
    if lo_name is None and hi_name is None:
        return None
    lo = order.index(lo_name) if lo_name else order.index("TLSv1.2")
    hi = order.index(hi_name) if hi_name else len(order) - 1
    return set(order[lo : hi + 1])


def _index(name: str | None, default: int) -> int:
    found = _versions([name]) if name else set()
    return list(VERSIONS).index(next(iter(found))) if found else default


def _with_range(cur: TlsSettings, low: str | None, high: str | None, line: int) -> TlsSettings:
    bounds = version_range(low, high)
    if bounds is None:
        return cur
    if cur.protocols is None:
        return replace(cur, protocols=(bounds, line))
    #a MinProtocol or MaxProtocol after the protocol list narrows what it enabled
    lo, hi = _index(low, 0), _index(high, len(VERSIONS) - 1)
    narrowed = {v for v in cur.protocols[0] if lo <= list(VERSIONS).index(v) <= hi}
    return replace(cur, protocols=(narrowed, line))


# nginx ---------------------------------------------------------------------------------------


def nginx_statements(text: str) -> Iterator[Statement | str]:
    """Yields statements, block headers (block=True) and the string "}" for block ends."""
    words: list[str] = []
    word: list[str] = []
    line = 1
    start = 1
    quote = ""
    count = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\n":
            line += 1
        if quote:
            if ch == "\\" and i + 1 < len(text):
                if text[i + 1] == "\n":
                    line += 1
                word.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
                words.append("".join(word))
                word = []
            else:
                word.append(ch)
        elif ch in "\"'" and not word:
            quote = ch
            if not words:
                start = line
        elif ch == "#" and not word:
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif ch.isspace() or ch in ";{}":
            if word:
                words.append("".join(word))
                word = []
            if ch in ";{":
                count += 1
                if count > MAX_STATEMENTS:
                    raise ConfigError("too many statements")
                if words:
                    yield Statement(tuple(words), start, block=ch == "{")
                words = []
            elif ch == "}":
                words = []
                yield "}"
        else:
            if not words and not word:
                start = line
            word.append(ch)
        i += 1


def _nginx_apply(cur: TlsSettings, words: tuple[str, ...], line: int) -> TlsSettings:
    name = words[0].lower()
    args = words[1:]
    if name == "ssl_protocols" and args:
        return replace(cur, protocols=(_versions(list(args)), line))
    if name == "ssl_ciphers" and args:
        return replace(cur, ciphers=Setting(args[0], line))
    if name == "ssl_ecdh_curve" and args:
        return replace(cur, groups=Setting(args[0], line))
    if name == "ssl_conf_command" and len(args) >= 2:
        key = args[0].lower()
        if key in {"groups", "curves"}:
            return replace(cur, groups=Setting(args[1], line))
        if key == "cipherstring":
            return replace(cur, ciphers=Setting(args[1], line))
        if key in {"minprotocol", "maxprotocol"}:
            low = args[1] if key == "minprotocol" else None
            high = args[1] if key == "maxprotocol" else None
            return _with_range(cur, low, high, line)
    return cur


def _nginx_tls(words: tuple[str, ...]) -> bool:
    name = words[0].lower()
    if name == "listen":
        return "ssl" in words[1:] or "quic" in words[1:]
    return name.startswith("ssl_") and name not in {"ssl_session_cache", "ssl_session_timeout"}


@dataclass
class _Frame:
    settings: TlsSettings
    kind: str
    uses_tls: bool = False
    emitted: int = 0
    named: bool = False


def parse_nginx(text: str) -> list[TlsSettings]:
    """One TlsSettings per server block that uses TLS, with http- and stream-level settings
    inherited. An http, stream or mail block that sets TLS directives but holds no TLS server
    in this file (the usual layout, with servers in sites-enabled/) is reported on its own."""
    stack = [_Frame(TlsSettings("top level"), "")]
    out: list[TlsSettings] = []
    servers = 0
    for item in nginx_statements(text):
        if item == "}":
            if len(stack) == 1:
                continue
            frame = stack.pop()
            if frame.kind == "server" and frame.uses_tls:
                out.append(frame.settings)
            elif frame.uses_tls and frame.kind in {"http", "stream", "mail"}:
                if len(out) == frame.emitted and frame.settings.configured():
                    out.append(replace(frame.settings, label=frame.kind))
            elif frame.uses_tls:
                stack[-1].uses_tls = True
            continue
        if not isinstance(item, Statement):
            continue
        frame = stack[-1]
        if item.block:
            if len(stack) >= MAX_DEPTH:
                raise ConfigError("blocks nested too deeply")
            head = item.words[0].lower()
            child = frame.settings
            if head == "server":
                servers += 1
                child = replace(child, label=f"server {servers}", line=item.line)
            elif head in {"http", "stream", "mail"}:
                child = replace(child, line=item.line)
            stack.append(_Frame(child, head, emitted=len(out)))
            continue
        name = item.words[0].lower()
        if frame.kind == "server" and len(item.words) > 1:
            #a stable label keeps finding ids stable when blocks move
            if name == "server_name" and item.words[1] not in {"_", '""', ""}:
                frame.settings = replace(frame.settings, label=f"server {item.words[1]}")
                frame.named = True
            elif name == "ssl_certificate" and not frame.named:
                frame.settings = replace(frame.settings, label=f"server with {item.words[1]}")
        frame.settings = _nginx_apply(frame.settings, item.words, item.line)
        frame.uses_tls = frame.uses_tls or _nginx_tls(item.words)
    top = stack[0]
    if top.uses_tls and top.settings.configured() and not out:
        out.append(top.settings)
    return out


# Apache httpd --------------------------------------------------------------------------------


def _lines(text: str) -> list[str]:
    #only newline ends a line; str.splitlines also splits on form feeds and unicode separators
    return [line.removesuffix("\r") for line in text.split("\n")]


def _logical_lines(text: str) -> Iterator[tuple[str, int]]:
    buf = ""
    start = 0
    for number, raw in enumerate(_lines(text), 1):
        if not buf:
            start = number
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield buf + raw, start
        buf = ""
    if buf:
        yield buf, start


def _apache_words(line: str) -> list[str]:
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', line)]


def apache_protocols(args: list[str], line: int) -> tuple[set[str], int]:
    enabled: set[str] = set()
    for arg in args:
        sign, name = (arg[0], arg[1:]) if arg[:1] in "+-" else ("", arg)
        names = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] if name.lower() == "all" else [name]
        chosen = _versions(names)
        if sign == "-":
            enabled -= chosen
        elif sign == "+":
            enabled |= chosen
        else:
            #mod_ssl: an unsigned protocol replaces whatever came before it
            enabled = set(chosen)
    return enabled, line


def parse_apache(text: str) -> list[TlsSettings]:
    top = TlsSettings("server config")
    top_tls = False
    hosts: list[TlsSettings] = []
    current: TlsSettings | None = None
    current_tls = False
    count = 0
    for raw, line in _logical_lines(text):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        count += 1
        if count > MAX_STATEMENTS:
            raise ConfigError("too many statements")
        lower = stripped.lower()
        if lower.startswith("<virtualhost"):
            address = stripped[len("<VirtualHost") :].strip(" >")
            current, current_tls = replace(top, label=f"VirtualHost {address}", line=line), False
            continue
        if lower.startswith("</virtualhost"):
            if current is not None and current_tls:
                hosts.append(current)
            current = None
            continue
        words = _apache_words(stripped)
        name = words[0].lower()
        args = words[1:]
        target = current if current is not None else top
        updated = target
        if name == "sslprotocol" and args:
            updated = replace(target, protocols=apache_protocols(args, line))
        elif name == "sslciphersuite" and args:
            if len(args) >= 2 and args[0].lower() == "tlsv1.3":
                continue
            updated = replace(target, ciphers=Setting(args[-1], line))
        elif name == "sslopensslconfcmd" and len(args) >= 2:
            key = args[0].lower()
            if key in {"curves", "groups"}:
                updated = replace(target, groups=Setting(args[1], line))
            elif key == "cipherstring":
                updated = replace(target, ciphers=Setting(args[1], line))
        if name == "servername" and current is not None and args:
            updated = replace(target, label=f"{target.label} {args[0]}")
        elif name == "sslopensslconfcmd" and len(args) >= 2 and args[0].lower() in {
            "minprotocol",
            "maxprotocol",
        }:
            low = args[1] if args[0].lower() == "minprotocol" else None
            high = args[1] if args[0].lower() == "maxprotocol" else None
            updated = _with_range(target, low, high, line)
        off = name == "sslengine" and [a.lower() for a in args[:1]] == ["off"]
        uses_tls = name.startswith("ssl") and not off
        if current is not None:
            current, current_tls = updated, current_tls or uses_tls
        else:
            top, top_tls = updated, top_tls or uses_tls
    if top_tls and top.configured():
        hosts.insert(0, top)
    return hosts


# HAProxy -------------------------------------------------------------------------------------


def _haproxy_options(cur: TlsSettings, words: list[str], line: int, prefix: str) -> TlsSettings:
    low = high = None
    removed: set[str] = set()
    forced = None
    i = 0
    while i < len(words):
        word = words[i].lower()
        value = words[i + 1] if i + 1 < len(words) else None
        if word == f"{prefix}ciphers" and value:
            cur = replace(cur, ciphers=Setting(value, line))
            i += 1
        elif word == f"{prefix}curves" and value:
            cur = replace(cur, groups=Setting(value, line))
            i += 1
        elif word == "ssl-min-ver" and value:
            low = value
            i += 1
        elif word == "ssl-max-ver" and value:
            high = value
            i += 1
        elif m := re.fullmatch(r"no-(sslv3|tlsv1[0-3])", word):
            removed |= _versions([_haproxy_version(m.group(1))])
        elif m := re.fullmatch(r"force-(sslv3|tlsv1[0-3])", word):
            forced = _haproxy_version(m.group(1))
        i += 1
    if forced:
        cur = replace(cur, protocols=(_versions([forced]), line))
    elif low or high or removed:
        base = version_range(low or "TLSv1.2", high) or version_range("TLSv1.2", None) or set()
        cur = replace(cur, protocols=(base - removed, line))
    return cur


def _haproxy_version(flag: str) -> str:
    return "SSLv3" if flag == "sslv3" else f"TLSv1.{flag[-1]}".replace("TLSv1.0", "TLSv1")


_HAPROXY_SECTIONS = {"global", "defaults", "frontend", "listen", "backend"}


def parse_haproxy(text: str) -> list[TlsSettings]:
    defaults = TlsSettings("global")
    out: list[TlsSettings] = []
    section = ""
    count = 0
    for number, raw in enumerate(_lines(text), 1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        count += 1
        if count > MAX_STATEMENTS:
            raise ConfigError("too many statements")
        words = stripped.split()
        head = words[0].lower()
        if not raw[:1].isspace() and head in _HAPROXY_SECTIONS:
            section = " ".join(words[:2])
            continue
        if head == "ssl-default-bind-ciphers" and len(words) > 1:
            defaults = replace(defaults, ciphers=Setting(words[1], number))
        elif head == "ssl-default-bind-curves" and len(words) > 1:
            defaults = replace(defaults, groups=Setting(words[1], number))
        elif head == "ssl-default-bind-options":
            defaults = _haproxy_options(defaults, words[1:], number, "")
        elif head == "bind" and "ssl" in (w.lower() for w in words):
            address = words[1] if len(words) > 1 else ""
            label = f"{section} bind {address}".strip()
            own = _haproxy_options(replace(defaults, label=label, line=number), words[2:],
                                   number, "")
            out.append(own)
    if defaults.configured():
        out.insert(0, defaults)
    return out


# OpenSSL configuration -----------------------------------------------------------------------


def parse_openssl_cnf(text: str) -> list[TlsSettings]:
    out: list[TlsSettings] = []
    current = TlsSettings("default section")
    low = high = None
    proto_line = 0

    def close() -> None:
        nonlocal current
        current = _with_range(current, low, high, proto_line)
        if current.configured():
            out.append(current)

    for number, raw in enumerate(_lines(text), 1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        if m := re.fullmatch(r"\[\s*([^\]]+?)\s*\]", stripped):
            close()
            current, low, high = TlsSettings(f"[{m.group(1)}]", line=number), None, None
            continue
        key, sep, value = stripped.partition("=")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip().strip('"')
        if key in {"groups", "curves"}:
            current = replace(current, groups=Setting(value, number))
        elif key == "cipherstring":
            current = replace(current, ciphers=Setting(value, number))
        elif key == "minprotocol":
            low, proto_line = value, number
        elif key == "maxprotocol":
            high, proto_line = value, number
    close()
    return out


# OpenSSH -------------------------------------------------------------------------------------

SSH_KEYS = {
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
    "ciphers",
    "macs",
}


def parse_ssh(text: str) -> list[Statement]:
    """Algorithm directives, numbered by the Host or Match block they are in (0 before any)."""
    out = []
    section = 0
    for number, raw in enumerate(_lines(text), 1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        m = re.match(r"(\S+?)(?:\s*=\s*|\s+)(.+)", stripped)
        if m is None:
            continue
        key = m.group(1).lower()
        if key in {"host", "match"}:
            section += 1
        elif key in SSH_KEYS:
            value = m.group(2).strip().strip('"')
            out.append(Statement((key, value), number, section=section))
        if len(out) > MAX_STATEMENTS:
            raise ConfigError("too many statements")
    return out
