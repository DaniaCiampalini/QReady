"""Rating of TLS settings read from a configuration file, whatever the server."""

from __future__ import annotations

import re
import ssl
from dataclasses import dataclass, field
from functools import lru_cache

from qready.core.catalog import FAMILIES, Algorithm, Primitive, QuantumStatus
from qready.core.models import Category, Severity

VERSIONS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
LEGACY = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")


@dataclass
class Setting:
    value: str
    line: int


@dataclass
class TlsSettings:
    """TLS settings of one server block, virtual host, frontend or OpenSSL section. A field
    left at None was not set, so the server's own default applies."""

    label: str
    protocols: tuple[set[str], int] | None = None
    ciphers: Setting | None = None
    groups: Setting | None = None
    line: int = 1

    def configured(self) -> bool:
        return any(x is not None for x in (self.protocols, self.ciphers, self.groups))


@dataclass
class Verdict:
    rule: str
    category: Category
    severity: Severity | None
    reason: str
    line: int
    algorithm: Algorithm | None = None
    evidence: str = ""
    extra: dict[str, str] = field(default_factory=dict)


#OpenSSL group names (SSL_CTX_set1_groups_list) and their aliases
_GROUPS: dict[str, tuple[str, str | None, str | None]] = {
    "x25519mlkem768": ("X25519MLKEM768", "768", None),
    "secp256r1mlkem768": ("SecP256r1MLKEM768", "768", None),
    "secp384r1mlkem1024": ("SecP384r1MLKEM1024", "1024", None),
    "mlkem512": ("ML-KEM", "512", None),
    "mlkem768": ("ML-KEM", "768", None),
    "mlkem1024": ("ML-KEM", "1024", None),
    "x25519": ("ECDH", None, "X25519"),
    "x448": ("ECDH", None, "X448"),
    "prime256v1": ("ECDH", None, "P-256"),
    "secp256r1": ("ECDH", None, "P-256"),
    "p256": ("ECDH", None, "P-256"),
    "secp384r1": ("ECDH", None, "P-384"),
    "p384": ("ECDH", None, "P-384"),
    "secp521r1": ("ECDH", None, "P-521"),
    "p521": ("ECDH", None, "P-521"),
}


def group_algorithm(name: str) -> Algorithm | None:
    key = name.strip().lower()
    #ML-KEM-768, mlkem_768 and P-256 name the same groups as mlkem768 and p256
    flat = key.replace("-", "").replace("_", "")
    if m := re.fullmatch(r"ffdhe(2048|3072|4096|6144|8192)", key):
        return Algorithm(FAMILIES["DH"], key_size=int(m.group(1)))
    if key.startswith("brainpool"):
        return Algorithm(FAMILIES["ECDH"], curve=name.strip())
    if flat not in _GROUPS:
        return None
    family, variant, curve = _GROUPS[flat]
    return Algorithm(FAMILIES[family], variant=variant, curve=curve)


def split_groups(value: str) -> list[str]:
    """OpenSSL 3.5 lists may use ':' and '/' separators, '?' (ignore if unknown), '*' (send a
    key share) and '-' (remove from the default); the names are what matter here."""
    out = []
    for raw in re.split(r"[:/,\s]+", value.strip()):
        name = raw.lstrip("?*")
        if name and not name.startswith("-"):
            out.append(name)
    return out


_WEAK_TOKENS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|[-_])(RC4|ARCFOUR)([-_]|$)|^RC4$", re.I), "RC4"),
    (re.compile(r"(DES-CBC3|3DES|DES-EDE)", re.I), "3DES"),
    (re.compile(r"(^|[-_])DES(?![-_](CBC3|EDE))([-_]CBC)?([-_]|$)", re.I), "DES"),
    (re.compile(r"(^|[-_])e?NULL([-_]|$)", re.I), "no encryption (NULL)"),
    (re.compile(r"^(EXP|EXPORT)([-_]|$)|EXPORT", re.I), "export-grade"),
    (re.compile(r"^(aNULL|ADH|AECDH)([-_]|$)", re.I), "anonymous key exchange (aNULL)"),
    (re.compile(r"^MD5$|-MD5$|^RC2", re.I), "MD5 or RC2"),
]


MAX_CIPHER_STRING = 4096
#keywords that pulled 3DES in on OpenSSL 1.1.x and older, unless excluded
_OLD_3DES = {"ALL", "MEDIUM", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT"}
_EXCLUDES_3DES = {"3DES", "MEDIUM", "DES-CBC3-SHA", "SWEET32"}


def _labels(name: str) -> list[str]:
    return [label for pattern, label in _WEAK_TOKENS if pattern.search(name)]


def weak_tokens(cipher_string: str) -> list[str]:
    """Weak ciphers the string enables by name, read in order as OpenSSL does: '!' removes a
    family for good, '-' removes it until it is added again."""
    found: list[str] = []
    banned: set[str] = set()
    for token in re.split(r"[:,\s]+", cipher_string.strip()):
        if not token or token.startswith("@"):
            continue
        sign, name = (token[0], token[1:]) if token[0] in "!-+" else ("", token)
        #combined tokens such as RC4+RSA name a family too
        labels = _labels(name.split("+", 1)[0])
        if sign in ("!", "-"):
            for label in labels:
                if label in found:
                    found.remove(label)
                if sign == "!":
                    banned.add(label)
            continue
        for label in labels:
            if label not in found and label not in banned:
                found.append(label)
    return found


def old_openssl_3des(cipher_string: str) -> bool:
    tokens = [t for t in re.split(r"[:,\s]+", cipher_string.strip()) if t]
    enabled = any(t.upper() in _OLD_3DES for t in tokens)
    excluded = any(t[0] in "!-" and t[1:].upper() in _EXCLUDES_3DES for t in tokens if t)
    return enabled and not excluded


@lru_cache(maxsize=256)
def expand_ciphers(cipher_string: str) -> tuple[tuple[str, str, str, str], ...] | None:
    """(name, key exchange, cipher, authentication) for each TLS 1.2-and-older suite the
    running OpenSSL enables for this string, or None if OpenSSL rejects it or it is too long."""
    if len(cipher_string) > MAX_CIPHER_STRING:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.set_ciphers(f"{cipher_string}:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        return None
    return tuple(
        (c["name"], str(c.get("kea") or ""), str(c.get("symmetric") or ""), str(c.get("auth")))
        for c in ctx.get_ciphers()
        if c.get("protocol") != "TLSv1.3"
    )


_EXPANDED_WEAK = {
    "rc4": "RC4",
    "des-cbc": "DES",
    "des-ede3-cbc": "3DES",
    "": "no encryption (NULL)",
}


def protocol_verdicts(settings: TlsSettings) -> list[Verdict]:
    if settings.protocols is None:
        return []
    enabled, line = settings.protocols
    out = []
    legacy = [v for v in LEGACY if v in enabled]
    if legacy:
        out.append(
            Verdict(
                "tls-config-protocol",
                Category.CLASSICALLY_BROKEN,
                Severity.CRITICAL,
                f"enables {', '.join(legacy)}, deprecated by RFC 8996; allow only TLSv1.2 "
                "and TLSv1.3",
                line,
                evidence=" ".join(v for v in VERSIONS if v in enabled),
            )
        )
    if "TLSv1.3" not in enabled:
        out.append(
            Verdict(
                "tls-config-protocol",
                Category.QUANTUM_KEY_ESTABLISHMENT,
                None,
                "TLSv1.3 is not enabled, and hybrid post-quantum key exchange needs it",
                line,
                algorithm=Algorithm(FAMILIES["ECDH"]),
                evidence=" ".join(v for v in VERSIONS if v in enabled) or "no protocol",
            )
        )
    return out


def group_verdicts(settings: TlsSettings) -> list[Verdict]:
    groups = settings.groups
    if groups is None or groups.value.strip().lower() in {"auto", "default", ""}:
        if not settings.configured():
            return []
        return [
            Verdict(
                "tls-config-groups",
                Category.QUANTUM_UNSPECIFIED,
                Severity.LOW,
                "key exchange groups are not set, so the TLS library default applies: "
                "OpenSSL 3.5 and later offer X25519MLKEM768 first, older versions offer "
                "only classical groups; set the groups explicitly",
                groups.line if groups else settings.line,
                evidence=groups.value if groups else "not set",
            )
        ]
    names = split_groups(groups.value)
    algos = [(n, group_algorithm(n)) for n in names]
    known = [(n, a) for n, a in algos if a is not None]
    pq = [n for n, a in known if a.status is QuantumStatus.QUANTUM_RESISTANT]
    if pq:
        best = next(a for n, a in known if n == pq[0])
        first = names[0] if names else pq[0]
        note = "" if first in pq else f"; it is listed after {first}, so put it first"
        return [
            Verdict(
                "tls-config-groups",
                Category.INVENTORY,
                None,
                f"offers {', '.join(pq)}{note}",
                groups.line,
                algorithm=best,
                evidence=groups.value,
            )
        ]
    if not known:
        return [
            Verdict(
                "tls-config-groups",
                Category.QUANTUM_UNSPECIFIED,
                Severity.MEDIUM,
                "no key exchange group recognised; review manually",
                groups.line,
                evidence=groups.value,
            )
        ]
    return [
        Verdict(
            "tls-config-groups",
            Category.QUANTUM_KEY_ESTABLISHMENT,
            None,
            "no hybrid post-quantum group is offered; add X25519MLKEM768 first "
            "(OpenSSL 3.5 or later)",
            groups.line,
            algorithm=known[0][1],
            evidence=groups.value,
        )
    ]


def cipher_verdicts(settings: TlsSettings) -> list[Verdict]:
    ciphers = settings.ciphers
    if ciphers is None:
        return []
    if settings.protocols is not None and settings.protocols[0] == {"TLSv1.3"}:
        #the cipher list only applies to TLS 1.2 and older
        return []
    out: list[Verdict] = []
    weak = weak_tokens(ciphers.value)
    expanded = expand_ciphers(ciphers.value)
    for _, _kea, sym, auth in expanded or ():
        label = _EXPANDED_WEAK.get(sym)
        if auth == "auth-null":
            label = "anonymous key exchange (aNULL)"
        if label and label not in weak:
            weak.append(label)
    for label in weak:
        out.append(
            Verdict(
                "tls-config-cipher",
                Category.CLASSICALLY_BROKEN,
                Severity.CRITICAL,
                f"enables {label} cipher suites; remove them",
                ciphers.line,
                evidence=ciphers.value,
                extra={"weakness": label},
            )
        )
    if old_openssl_3des(ciphers.value) and "3DES" not in weak:
        out.append(
            Verdict(
                "tls-config-cipher",
                Category.CLASSICALLY_BROKEN,
                Severity.MEDIUM,
                "enables 3DES on OpenSSL 1.1.x and older, where ALL and MEDIUM still include it; "
                "add !3DES",
                ciphers.line,
                evidence=ciphers.value,
                extra={"weakness": "3DES on old OpenSSL"},
            )
        )
    if expanded is None and not weak:
        why = "is too long" if len(ciphers.value) > MAX_CIPHER_STRING else (
            f"matches nothing in {ssl.OPENSSL_VERSION}"
        )
        out.append(
            Verdict(
                "tls-config-cipher",
                Category.QUANTUM_UNSPECIFIED,
                Severity.MEDIUM,
                f"the cipher string {why}; review manually",
                ciphers.line,
                evidence=ciphers.value,
            )
        )
    rsa_kx = [name for name, kea, _sym, _auth in expanded or () if kea == "kx-rsa"]
    if rsa_kx:
        out.append(
            Verdict(
                "tls-config-cipher",
                Category.QUANTUM_KEY_ESTABLISHMENT,
                None,
                f"enables RSA key transport ({', '.join(rsa_kx[:3])}"
                + (", ..." if len(rsa_kx) > 3 else "")
                + "): no forward secrecy, so recorded traffic can be decrypted with the "
                "server key today or by a quantum computer later; allow only ECDHE suites",
                ciphers.line,
                algorithm=Algorithm(FAMILIES["RSA"], primitive_override=Primitive.PKE),
                evidence=ciphers.value,
            )
        )
    return out


def verdicts(settings: TlsSettings) -> list[Verdict]:
    return protocol_verdicts(settings) + group_verdicts(settings) + cipher_verdicts(settings)
