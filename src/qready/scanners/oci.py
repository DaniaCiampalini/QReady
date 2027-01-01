"""Container images in OCI image layout, as a directory or an uncompressed tar archive.

Spec: https://github.com/opencontainers/image-spec/blob/main/image-layout.md
Blobs live at blobs/<alg>/<encoded> and their content MUST match the digest, so
every blob is hashed while it is read and a layer whose digest does not match
contributes no findings. Nothing is extracted to disk: layer members are read
into memory one at a time with TarFile.extractfile.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Protocol

from qready.core.fs import LimitExceededError
from qready.core.policy import ScanLimits

DIGEST = re.compile(r"^(sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$")
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
MAX_JSON_BYTES = 4 * 1024**2
MAX_INDEX_DEPTH = 3
MAX_MANIFESTS = 1024
MAX_DESCRIPTORS = 4096
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


class ImageError(ValueError):
    pass


class DigestMismatchError(ImageError):
    """Content does not match its digest: the image was corrupted or modified."""


class BlobStore(Protocol):
    def open(self, digest: str) -> IO[bytes]: ...

    def read_file(self, name: str, limit: int) -> bytes: ...


def _blob_path(digest: str) -> str:
    if not DIGEST.fullmatch(digest):
        raise ImageError(f"invalid digest {digest!r}")
    alg, encoded = digest.split(":", 1)
    return f"blobs/{alg}/{encoded}"


class DirStore:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve(strict=True)

    def _open(self, rel: str) -> IO[bytes]:
        path = self.root / rel
        for parent in [path, *path.parents]:
            if parent == self.root:
                break
            if parent.is_symlink():
                raise ImageError(f"{rel} goes through a symlink")
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise ImageError(f"{rel} is not a regular file")
        return os.fdopen(fd, "rb")

    def open(self, digest: str) -> IO[bytes]:
        try:
            return self._open(_blob_path(digest))
        except FileNotFoundError as exc:
            raise ImageError(f"blob {digest} is missing") from exc

    def read_file(self, name: str, limit: int) -> bytes:
        try:
            with self._open(name) as f:
                data = f.read(limit + 1)
        except FileNotFoundError as exc:
            raise ImageError(f"{name} is missing") from exc
        if len(data) > limit:
            raise ImageError(f"{name} is larger than {limit} bytes")
        return data


def safe_member_name(name: str) -> str | None:
    """Normalised relative path, or None for absolute paths and parent references."""
    if not name or len(name) > 4096 or "\x00" in name:
        return None
    norm = posixpath.normpath(name.replace("\\", "/"))
    if norm in {".", ""} or norm.startswith(("/", "../")) or norm == ".." or ":" in norm[:3]:
        return None
    return norm.removeprefix("./")


class TarStore:
    """An OCI layout packed in an uncompressed tar, e.g. `podman save --format oci-archive`."""

    def __init__(self, path: Path, max_members: int = 100_000) -> None:
        try:
            self._tar = tarfile.open(path, mode="r:")  # noqa: SIM115
        except tarfile.ReadError as exc:
            raise ImageError(f"{path} is not an uncompressed tar archive") from exc
        self._members: dict[str, tarfile.TarInfo] = {}
        for count, member in enumerate(self._tar, start=1):
            if count > max_members:
                raise ImageError(f"archive has more than {max_members} members")
            name = safe_member_name(member.name)
            if name is None or not member.isreg():
                continue
            if name in self._members:
                #two members with one name would let a later copy shadow the verified one
                raise ImageError(f"archive contains {name} twice")
            self._members[name] = member

    def close(self) -> None:
        self._tar.close()

    def _open(self, name: str) -> IO[bytes]:
        member = self._members.get(name)
        if member is None:
            raise ImageError(f"{name} is missing from the archive")
        f = self._tar.extractfile(member)
        if f is None:
            raise ImageError(f"{name} is not a regular file")
        return f

    def open(self, digest: str) -> IO[bytes]:
        return self._open(_blob_path(digest))

    def read_file(self, name: str, limit: int) -> bytes:
        member = self._members.get(name)
        if member is not None and member.size > limit:
            raise ImageError(f"{name} is larger than {limit} bytes")
        with self._open(name) as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise ImageError(f"{name} is larger than {limit} bytes")
        return data


class HashingReader:
    """Wraps a blob stream, hashes and counts what is read, refuses to go past a limit."""

    def __init__(self, raw: IO[bytes], digest: str, limit: int) -> None:
        alg, self._expected = digest.split(":", 1)
        self._hash = hashlib.new(alg)
        self._raw = raw
        self._limit = limit
        self.count = 0

    def read(self, n: int = -1) -> bytes:
        chunk = self._raw.read(n if n is not None and n >= 0 else 1 << 20)
        self.count += len(chunk)
        if self.count > self._limit:
            raise LimitExceededError(f"blob larger than {self._limit} bytes")
        self._hash.update(chunk)
        return chunk

    def drain(self) -> None:
        while self.read(1 << 20):
            pass

    def verified(self) -> bool:
        return self._hash.hexdigest() == self._expected


def read_json_blob(store: BlobStore, digest: str, size: int | None = None) -> dict[str, Any]:
    limit = MAX_JSON_BYTES if not size else min(size, MAX_JSON_BYTES)
    if size is not None and size > MAX_JSON_BYTES:
        raise ImageError(f"blob {digest} is larger than {MAX_JSON_BYTES} bytes")
    with store.open(digest) as raw:
        reader = HashingReader(raw, digest, limit)
        try:
            data = b"".join(iter(lambda: reader.read(1 << 16), b""))
        except LimitExceededError as exc:
            raise ImageError(f"blob {digest} is larger than its descriptor says") from exc
    if size and len(data) != size:
        raise ImageError(f"blob {digest} is {len(data)} bytes, descriptor says {size}")
    if not reader.verified():
        raise DigestMismatchError(f"blob {digest} does not match its digest")
    try:
        value = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ImageError(f"blob {digest} is not JSON") from exc
    if not isinstance(value, dict):
        raise ImageError(f"blob {digest} is not a JSON object")
    return value


@dataclass(frozen=True)
class LayerRef:
    digest: str
    media_type: str
    size: int


@dataclass
class ImageInfo:
    refs: list[str] = field(default_factory=list)
    manifests: int = 0
    layers: list[LayerRef] = field(default_factory=list)


def _descriptor(raw: object) -> tuple[str, str, int, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ImageError("descriptor is not an object")
    digest, media, size = raw.get("digest"), raw.get("mediaType", ""), raw.get("size", 0)
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ImageError(f"invalid digest in descriptor: {digest!r}")
    if not isinstance(media, str) or not isinstance(size, int) or size < 0:
        raise ImageError(f"invalid descriptor for {digest}")
    annotations = raw.get("annotations") or {}
    return digest, media, size, annotations if isinstance(annotations, dict) else {}


def walk_layout(store: BlobStore, limits: ScanLimits) -> ImageInfo:
    """Follows index.json to every manifest and collects distinct layers in order."""
    try:
        header = json.loads(store.read_file("oci-layout", 4096))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ImageError("oci-layout is not JSON") from exc
    if not isinstance(header, dict) or "imageLayoutVersion" not in header:
        raise ImageError("oci-layout lacks imageLayoutVersion")
    try:
        index = json.loads(store.read_file("index.json", MAX_JSON_BYTES))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ImageError("index.json is not JSON") from exc
    info = ImageInfo()
    seen: set[str] = set()
    #every index or manifest is read once, so repeated descriptors cannot multiply the work
    visited: set[str] = set()

    def visit(node: dict[str, Any], depth: int) -> None:
        if depth > MAX_INDEX_DEPTH:
            raise ImageError("image index nesting is too deep")
        entries = node.get("manifests", []) or []
        if not isinstance(entries, list) or len(entries) > MAX_DESCRIPTORS:
            raise ImageError(f"an index lists more than {MAX_DESCRIPTORS} descriptors")
        for raw in entries:
            digest, media, size, annotations = _descriptor(raw)
            ref = annotations.get("org.opencontainers.image.ref.name")
            if depth == 0 and isinstance(ref, str):
                info.refs.append(ref[:200])
            if media not in INDEX_TYPES and media not in MANIFEST_TYPES:
                #the spec says an unknown mediaType must not cause an error, so it is skipped
                continue
            if digest in visited:
                continue
            visited.add(digest)
            if len(visited) > MAX_MANIFESTS:
                raise ImageError(f"image has more than {MAX_MANIFESTS} indexes and manifests")
            if media in INDEX_TYPES:
                visit(read_json_blob(store, digest, size), depth + 1)
            else:
                manifest = read_json_blob(store, digest, size)
                info.manifests += 1
                layers = manifest.get("layers", []) or []
                if not isinstance(layers, list) or len(layers) > MAX_DESCRIPTORS:
                    raise ImageError(f"a manifest lists more than {MAX_DESCRIPTORS} layers")
                for layer in layers:
                    l_digest, l_media, l_size, _ = _descriptor(layer)
                    if l_digest in seen:
                        continue
                    seen.add(l_digest)
                    if len(seen) > limits.max_layers:
                        raise ImageError(f"image has more than {limits.max_layers} layers")
                    info.layers.append(LayerRef(l_digest, l_media, l_size))

    if not isinstance(index, dict):
        raise ImageError("index.json is not an object")
    visit(index, 0)
    return info


@dataclass
class LayerStats:
    files: int = 0
    skipped_large: int = 0
    skipped_unsafe: int = 0
    unpacked_bytes: int = 0


def iter_layer(
    store: BlobStore, layer: LayerRef, limits: ScanLimits, stats: LayerStats
) -> Iterator[tuple[str, bytes]]:
    """Yields (path, content) for regular files in a layer.

    The digest can only be checked once the whole blob has been read, so this raises
    DigestMismatchError at the end on a mismatch, also when a broken stream stops
    decompression early. Callers buffer what they derive from a layer and keep it only
    if iteration finishes without an error.
    """
    #the docs do not promise that "r|*" detects zstd, so the media type picks the mode
    zstd = layer.media_type.endswith("+zstd")
    if zstd and sys.version_info < (3, 14):
        raise ImageError(f"layer {layer.digest[:19]} is zstd-compressed; this needs Python 3.14")
    raw = store.open(layer.digest)
    reader = HashingReader(raw, layer.digest, limits.max_layer_bytes)
    try:
        try:
            yield from _layer_members(reader, zstd, layer, limits, stats)
            reader.drain()
        except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
            if isinstance(exc, ImageError):
                raise
            #a broken stream usually means tampering; hashing the rest tells which it is
            try:
                reader.drain()
            except LimitExceededError:
                raise exc from None
            if not reader.verified():
                raise DigestMismatchError(
                    f"layer {layer.digest} does not match its digest ({type(exc).__name__})"
                ) from exc
            raise
    finally:
        raw.close()
    if not reader.verified():
        raise DigestMismatchError(f"layer {layer.digest} does not match its digest")


def _layer_members(
    reader: HashingReader, zstd: bool, layer: LayerRef, limits: ScanLimits, stats: LayerStats
) -> Iterator[tuple[str, bytes]]:
    with tarfile.open(  # type: ignore[call-overload]
        fileobj=reader, mode="r|zst" if zstd else "r|*"
    ) as tar:
        for member in tar:
            stats.unpacked_bytes += max(member.size, 0)
            if stats.unpacked_bytes > limits.max_layer_unpacked_bytes:
                raise LimitExceededError(
                    f"layer {layer.digest[:19]} unpacks to more than "
                    f"{limits.max_layer_unpacked_bytes} bytes"
                )
            if not member.isreg():
                continue
            name = safe_member_name(member.name)
            if name is None:
                stats.skipped_unsafe += 1
                continue
            if posixpath.basename(name).startswith(".wh."):
                continue
            if member.size > limits.max_file_bytes:
                stats.skipped_large += 1
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            stats.files += 1
            yield name, f.read(member.size)


def is_oci_layout(path: Path) -> bool:
    if path.is_dir():
        return (path / "oci-layout").is_file() and not (path / "oci-layout").is_symlink()
    if path.is_file() and tarfile.is_tarfile(path):
        try:
            with tarfile.open(path, mode="r:") as tar:
                for count, member in enumerate(tar):
                    if safe_member_name(member.name) == "oci-layout":
                        return True
                    if count > 10_000:
                        return False
        except (tarfile.ReadError, OSError):
            return False
    return False


def open_store(path: Path) -> DirStore | TarStore:
    return DirStore(path) if path.is_dir() else TarStore(path)
