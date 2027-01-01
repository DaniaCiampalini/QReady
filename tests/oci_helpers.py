"""Builds small OCI image layouts for tests, following the image-layout spec."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

LAYER_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
LAYER_TAR = "application/vnd.oci.image.layer.v1.tar"


def layer_tar(files: dict[str, bytes], extra: list[tarfile.TarInfo] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info)
    return buf.getvalue()


def _put(blobs: dict[str, bytes], data: bytes) -> tuple[str, int]:
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    blobs[digest] = data
    return digest, len(data)


def build_layout(
    layers: list[tuple[bytes, str]],
    *,
    ref: str = "example.test/app:1.0",
    corrupt_layer: int | None = None,
    multi_arch: bool = False,
) -> dict[str, bytes]:
    """Returns {relative path: content} of an OCI layout."""
    blobs: dict[str, bytes] = {}
    config_digest, config_size = _put(blobs, b'{"architecture":"amd64","os":"linux"}')
    descriptors = []
    for i, (raw, media) in enumerate(layers):
        data = gzip.compress(raw, mtime=0) if media == LAYER_GZIP else raw
        digest, size = _put(blobs, data)
        if i == corrupt_layer:
            blobs[digest] = data[:-1] + bytes([data[-1] ^ 1])
        descriptors.append({"mediaType": media, "digest": digest, "size": size})
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_size,
        },
        "layers": descriptors,
    }
    m_digest, m_size = _put(blobs, json.dumps(manifest).encode())
    entry = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": m_digest,
        "size": m_size,
    }
    if multi_arch:
        inner = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [entry, entry]}
        i_digest, i_size = _put(blobs, json.dumps(inner).encode())
        entry = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": i_digest,
                 "size": i_size}
    entry["annotations"] = {"org.opencontainers.image.ref.name": ref}
    index = {"schemaVersion": 2, "manifests": [entry, {"mediaType": "application/x-unknown",
             "digest": "sha256:" + "0" * 64, "size": 1}]}
    files = {
        "oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
        "index.json": json.dumps(index).encode(),
    }
    for digest, data in blobs.items():
        alg, encoded = digest.split(":")
        files[f"blobs/{alg}/{encoded}"] = data
    return files


def write_dir(files: dict[str, bytes], root: Path) -> Path:
    for name, data in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def write_tar(
    files: dict[str, bytes], path: Path, extra: list[tarfile.TarInfo] | None = None
) -> Path:
    path.write_bytes(layer_tar(files, extra))
    return path
