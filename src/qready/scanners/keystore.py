"""Java keystores (JKS and JCEKS) and PKCS#12 files.

JKS and JCEKS store certificates unencrypted, so they are read without the store password;
private keys stay encrypted and are reported as encrypted keys. PKCS#12 files usually encrypt
the certificates too, so they are opened only when they have no password or an empty one,
and only after their key derivation iteration counts have been checked.
"""

from __future__ import annotations

import contextlib
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

from qready.core.catalog import Algorithm
from qready.core.fs import SourceFile
from qready.core.models import (
    AlgorithmRecord,
    AssetType,
    Category,
    Finding,
    KeyInfo,
    Location,
    Severity,
    clip,
    fingerprint,
)
from qready.scanners.base import ScanContext
from qready.scanners.certs import _spki_fingerprint, certificate_finding, key_algorithm

JKS_MAGIC = 0xFEEDFEED
JCEKS_MAGIC = 0xCECECECE
MAX_ENTRIES = 10000
MAX_CHAIN = 64
MAX_ALIAS = 200
#openssl writes 2048 and the jdk 10000; far more only makes a scan hang
MAX_ITERATIONS = 1_000_000
_EXTENSIONS = (".jks", ".jceks", ".keystore", ".truststore", ".ks", ".p12", ".pfx")
_NAMES = {"cacerts", "jssecacerts"}


class KeystoreError(ValueError):
    pass


class IterationLimitError(KeystoreError):
    def __init__(self, count: int) -> None:
        super().__init__(f"PKCS#12 iteration count {count} is above {MAX_ITERATIONS}")
        self.count = count


@dataclass(frozen=True)
class Entry:
    alias: str
    kind: str
    certificates: tuple[bytes, ...]


@dataclass(frozen=True)
class Keystore:
    entries: list[Entry]
    unread: int = 0


def _printable(text: str) -> str:
    #aliases end up in reports and terminals, so no control characters
    return "".join(c if c.isprintable() else "?" for c in text)[:MAX_ALIAS]


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise KeystoreError("truncated keystore")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def utf(self) -> str:
        #java modified utf-8
        return _printable(self.take(self.u16()).decode("utf-8", errors="replace"))


def _certificate(r: _Reader, version: int) -> bytes:
    if version == 2:
        kind = r.utf()
        if kind != "X.509":
            raise KeystoreError(f"unsupported certificate type {kind!r}")
    return r.take(r.u32())


def parse_jks(data: bytes) -> Keystore:
    """Entries of a JKS or JCEKS store, in the layout of sun.security.provider.JavaKeyStore.
    Reading stops at a JCEKS secret key entry, which is a serialized Java object, and the
    entries left are counted as unread."""
    r = _Reader(data)
    magic = r.u32()
    if magic not in (JKS_MAGIC, JCEKS_MAGIC):
        raise KeystoreError("not a JKS or JCEKS keystore")
    version = r.u32()
    if version not in (1, 2):
        raise KeystoreError(f"unsupported keystore version {version}")
    count = r.u32()
    if count > MAX_ENTRIES:
        raise KeystoreError("too many keystore entries")
    entries = []
    for index in range(count):
        tag = r.u32()
        alias = r.utf()
        r.take(8)
        if tag == 1:
            r.take(r.u32())
            chain = r.u32()
            if chain > MAX_CHAIN:
                raise KeystoreError("certificate chain too long")
            certs = tuple(_certificate(r, version) for _ in range(chain))
            entries.append(Entry(alias, "private key", certs))
        elif tag == 2:
            entries.append(Entry(alias, "trusted certificate", (_certificate(r, version),)))
        elif tag == 3 and magic == JCEKS_MAGIC:
            entries.append(Entry(alias, "secret key", ()))
            return Keystore(entries, unread=count - index - 1)
        else:
            raise KeystoreError(f"unknown keystore entry tag {tag}")
    return Keystore(entries)


def is_jks(data: bytes) -> bool:
    return len(data) >= 4 and int.from_bytes(data[:4], "big") in (JKS_MAGIC, JCEKS_MAGIC)


def looks_like_pfx(data: bytes) -> bool:
    #PFX ::= SEQUENCE { version INTEGER (3), ... }
    if len(data) < 8 or data[0] != 0x30:
        return False
    skip = 2 + (data[1] & 0x7F if data[1] & 0x80 else 0)
    return data[skip : skip + 3] == b"\x02\x01\x03"


def _der_items(data: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    """(tag, content start, content end) of each element between start and end."""
    pos = start
    while pos < end:
        if pos + 2 > end:
            raise KeystoreError("truncated DER")
        tag, first = data[pos], data[pos + 1]
        pos += 2
        if first & 0x80:
            size = first & 0x7F
            if size == 0 or size > 4 or pos + size > end:
                raise KeystoreError("bad DER length")
            length = int.from_bytes(data[pos : pos + size], "big")
            pos += size
        else:
            length = first
        if pos + length > end:
            raise KeystoreError("truncated DER")
        yield tag, pos, pos + length
        pos += length


def max_iterations(data: bytes, budget: int = 20000) -> int:
    """Largest iteration count in a PKCS#12 file: an INTEGER right after a salt (OCTET STRING)
    in the same SEQUENCE, as in PBKDF2-params, pkcs-12PbeParams and MacData. OCTET STRINGs
    that hold DER are walked too, because the bags are wrapped in them."""
    found = 0
    visited = 0

    def walk(start: int, end: int, depth: int) -> None:
        nonlocal found, visited
        if depth > 24:
            raise KeystoreError("DER nested too deeply")
        previous = -1
        for tag, lo, hi in _der_items(data, start, end):
            visited += 1
            if visited > budget:
                raise KeystoreError("too many DER elements")
            if tag == 0x02 and previous == 0x04 and hi - lo <= 8:
                found = max(found, int.from_bytes(data[lo:hi], "big"))
            if tag & 0x20:
                walk(lo, hi, depth + 1)
            elif tag == 0x04 and hi - lo > 2 and data[lo] == 0x30:
                with contextlib.suppress(KeystoreError):
                    walk(lo, hi, depth + 1)
            previous = tag

    walk(0, len(data), 0)
    return found


@dataclass(frozen=True)
class Pkcs12:
    certificates: list[tuple[str, bytes]]
    key: Any


def open_pkcs12(data: bytes) -> Pkcs12 | None:
    """Certificates and key of a PKCS#12 file that opens without a password, else None."""
    count = max_iterations(data)
    if count > MAX_ITERATIONS:
        raise IterationLimitError(count)
    for password in (None, b""):
        try:
            store = pkcs12.load_pkcs12(data, password)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue
        certs = []
        for i, c in enumerate([store.cert, *store.additional_certs]):
            if c is None:
                continue
            name = c.friendly_name.decode("utf-8", "replace") if c.friendly_name else f"cert{i}"
            certs.append((_printable(name), c.certificate.public_bytes(Encoding.DER)))
        return Pkcs12(certs, store.key)
    return None


class KeystoreScanner:
    name = "keystore"

    def wants(self, source: SourceFile, data: bytes) -> bool:
        name = source.rel.lower().rsplit("/", 1)[-1]
        return name.endswith(_EXTENSIONS) or name in _NAMES or is_jks(data)

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        if is_jks(data):
            store = parse_jks(data)
            certs = [
                (e.alias if n == 0 else f"{e.alias}/{n}", der)
                for e in store.entries
                for n, der in enumerate(e.certificates)
            ]
            yield from self._certificates(certs, source, ctx)
            for entry in store.entries:
                if entry.kind == "private key":
                    yield self._key(source, ctx, entry.alias, entry.certificates, encrypted=True)
            if store.unread:
                plural = "entry" if store.unread == 1 else "entries"
                yield self._note(
                    source,
                    ctx,
                    "keystore-partial",
                    f"{store.unread} {plural} after the secret key entry were not read; list "
                    "them with keytool -list",
                )
            return
        if not looks_like_pfx(data):
            return
        try:
            opened = open_pkcs12(data)
        except IterationLimitError as exc:
            yield self._note(
                source,
                ctx,
                "keystore-unread",
                f"PKCS#12 key derivation asks for {exc.count:,} iterations (qready stops at "
                f"{MAX_ITERATIONS:,}), so the file was not opened; check it with openssl pkcs12",
            )
            return
        if opened is None:
            yield self._note(
                source,
                ctx,
                "keystore-locked",
                "PKCS#12 file is password protected, so its certificates were not read; "
                "check its keys and certificates with keytool or openssl pkcs12",
            )
            return
        yield from self._certificates(opened.certificates, source, ctx)
        if opened.key is not None:
            yield self._key(source, ctx, "key", (), encrypted=False, key=opened.key)

    def _certificates(
        self, certs: list[tuple[str, bytes]], source: SourceFile, ctx: ScanContext
    ) -> Iterator[Finding]:
        seen: set[bytes] = set()
        for alias, der in certs:
            #a ca certificate repeated in several chains is one asset
            if der in seen:
                continue
            seen.add(der)
            rel = f"{source.rel}#{alias}"
            try:
                cert = x509.load_der_x509_certificate(der)
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    found = certificate_finding(
                        cert,
                        rel=rel,
                        path=ctx.display_path(rel),
                        line=None,
                        ctx=ctx,
                        scanner=self.name,
                    )
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            yield found

    def _key(
        self,
        source: SourceFile,
        ctx: ScanContext,
        alias: str,
        chain: tuple[bytes, ...],
        *,
        encrypted: bool,
        key: Any = None,
    ) -> Finding:
        algo: Algorithm | None = None
        fp: str | None = None
        try:
            if key is not None:
                algo = key_algorithm(key)
                fp = _spki_fingerprint(key.public_key())
            elif chain:
                public = x509.load_der_x509_certificate(chain[0]).public_key()
                algo = key_algorithm(public)
                fp = _spki_fingerprint(public)
        except (ValueError, TypeError, UnsupportedAlgorithm, AttributeError):
            pass
        rel = f"{source.rel}#{alias}"
        state = "encrypted" if encrypted else "unencrypted"
        name = algo.name if algo else "unknown algorithm"
        return Finding(
            id=fingerprint("privkey", rel, fp or alias),
            rule_id="key-private",
            scanner=self.name,
            category=Category.EXPOSED_PRIVATE_KEY,
            severity=Severity.HIGH if encrypted else Severity.CRITICAL,
            reason=f"{state} {name} private key in a keystore in the scanned tree; rotate it "
            "and move it to a secret store",
            asset_type=AssetType.KEY,
            algorithm=AlgorithmRecord.of(algo) if algo else None,
            location=Location(path=ctx.display_path(rel)),
            evidence=clip(f"keystore private key entry ({state}, {name}); key not recorded"),
            key=KeyInfo(kind="private", encrypted=encrypted, fingerprint_sha256=fp),
        )

    def _note(self, source: SourceFile, ctx: ScanContext, rule: str, reason: str) -> Finding:
        return Finding(
            id=fingerprint(rule, source.rel),
            rule_id=rule,
            scanner=self.name,
            category=Category.QUANTUM_UNSPECIFIED,
            severity=Severity.LOW,
            reason=reason,
            asset_type=AssetType.CERTIFICATE,
            algorithm=None,
            location=Location(path=ctx.display_path(source.rel)),
            evidence=source.rel.rsplit("/", 1)[-1],
        )
