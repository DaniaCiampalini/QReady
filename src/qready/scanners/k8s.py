"""Kubernetes Secret manifests. Certificates and keys there are base64 in `data` (or plain
text in `stringData`), so the certificate scanner never sees them as PEM."""

from __future__ import annotations

import binascii
import itertools
import re
from collections.abc import Iterable, Iterator
from typing import Any

import yaml

from qready.core.fs import SourceFile
from qready.core.models import Finding
from qready.scanners.base import ScanContext
from qready.scanners.certs import CertificateScanner

MAX_DOCUMENTS = 1000
MAX_VALUE = 1024 * 1024
_KEY_SUFFIXES = (".crt", ".pem", ".cer", ".key", ".pub")
_KEY_NAMES = {"ssh-privatekey", "ssh-publickey", "certificate", "cert", "ca", "key"}
_MATERIAL = (b"-----BEGIN ", b"ssh-", b"ecdsa-sha2-")

_Loader: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _secrets(doc: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(doc, dict):
        return
    if doc.get("kind") == "Secret":
        yield doc
    elif doc.get("kind") == "List" and isinstance(doc.get("items"), list):
        for item in doc["items"][:MAX_DOCUMENTS]:
            if isinstance(item, dict) and item.get("kind") == "Secret":
                yield item


def secret_values(doc: dict[str, Any]) -> Iterator[tuple[str, bytes]]:
    """(key, decoded bytes) for every `data` entry that holds certificate or key material.
    `stringData` is plain text in the file itself, where the certificate scanner reads it."""
    entries = doc.get("data")
    if not isinstance(entries, dict):
        return
    for key, value in entries.items():
        if not isinstance(key, str) or not isinstance(value, str) or len(value) > MAX_VALUE * 2:
            continue
        #kubernetes accepts line-wrapped base64, like go's decoder
        compact = re.sub(r"\s+", "", value)
        try:
            raw = binascii.a2b_base64(compact.encode("ascii"), strict_mode=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            continue
        named = key.lower().endswith(_KEY_SUFFIXES) or key.lower() in _KEY_NAMES
        if len(raw) <= MAX_VALUE and (named or raw.lstrip().startswith(_MATERIAL)):
            yield key, raw


class KubernetesSecretScanner:
    name = "k8s"

    def __init__(self) -> None:
        self._certs = CertificateScanner()

    def wants(self, source: SourceFile, data: bytes) -> bool:
        return source.rel.lower().endswith((".yaml", ".yml")) and b"Secret" in data

    def scan(self, source: SourceFile, data: bytes, ctx: ScanContext) -> Iterable[Finding]:
        if b"{{" in data:
            #helm and other templates are not yaml until rendered
            return
        try:
            docs = list(itertools.islice(yaml.load_all(data, Loader=_Loader), MAX_DOCUMENTS))
        except yaml.YAMLError:
            return
        for doc in docs:
            for secret in _secrets(doc):
                meta = secret.get("metadata")
                if not isinstance(meta, dict):
                    meta = {}
                ns = str(meta.get("namespace") or "default")
                name = str(meta.get("name") or "unnamed")
                for key, raw in secret_values(secret):
                    inner = SourceFile(
                        rel=f"{source.rel}#{ns}/{name}/{key}", path=source.path, size=len(raw)
                    )
                    for found in self._certs.scan(inner, raw, ctx):
                        yield found.model_copy(update={"scanner": self.name})
