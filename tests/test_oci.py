from __future__ import annotations

import gzip
import io
import json
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from qready.app.scan import scan_path
from qready.core.models import Category
from qready.core.policy import Config, ScanLimits
from qready.scanners.oci import ImageError, TarStore, is_oci_layout, safe_member_name
from tests.oci_helpers import LAYER_GZIP, LAYER_TAR, build_layout, layer_tar, write_dir, write_tar

CODE = b"import hashlib\nhashlib.md5(b'x')\n"
BAD_INDEX = json.dumps({"manifests": [{"digest": "md5:x"}]}).encode()


def _paths(result) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.location.path for f in result.findings]


def test_directory_layout(tmp_path: Path) -> None:
    files = build_layout(
        [(layer_tar({"app/main.py": CODE}), LAYER_GZIP), (layer_tar({"x.txt": b"hi"}), LAYER_TAR)]
    )
    root = write_dir(files, tmp_path / "img")
    assert is_oci_layout(root)
    result = scan_path(root, Config())
    assert result.target == "example.test/app:1.0"
    assert result.image is not None
    assert result.image.manifests == 1
    assert len(result.image.layers) == 2
    (path,) = _paths(result)
    assert path.endswith(":/app/main.py")
    assert result.errors == []


def test_tar_layout_and_multi_arch_dedup(tmp_path: Path) -> None:
    files = build_layout([(layer_tar({"main.py": CODE}), LAYER_GZIP)], multi_arch=True)
    archive = write_tar(files, tmp_path / "img.tar")
    assert is_oci_layout(archive)
    result = scan_path(archive, Config())
    assert result.image is not None
    #the same manifest listed twice in the index is read once
    assert result.image.manifests == 1
    assert len(result.image.layers) == 1
    assert len(result.findings) == 1


def test_corrupted_layer_contributes_nothing(tmp_path: Path) -> None:
    files = build_layout(
        [(layer_tar({"a.py": CODE}), LAYER_TAR), (layer_tar({"b.py": CODE}), LAYER_TAR)],
        corrupt_layer=0,
    )
    result = scan_path(write_dir(files, tmp_path / "img"), Config())
    assert [p.split(":/")[1] for p in _paths(result)] == ["b.py"]
    assert len(result.errors) == 1
    assert "does not match its digest" in result.errors[0][1]


def test_deleted_secret_in_lower_layer_is_still_reported(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    files = build_layout(
        [
            (layer_tar({"etc/ssl/server.key": key}), LAYER_GZIP),
            (layer_tar({"etc/ssl/.wh.server.key": b""}), LAYER_GZIP),
        ]
    )
    result = scan_path(write_dir(files, tmp_path / "img"), Config())
    (finding,) = result.findings
    assert finding.category is Category.EXPOSED_PRIVATE_KEY
    assert finding.location.path.endswith(":/etc/ssl/server.key")


def test_hostile_members_are_skipped(tmp_path: Path) -> None:
    link = tarfile.TarInfo("app/link.py")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    dev = tarfile.TarInfo("dev/null")
    dev.type = tarfile.CHRTYPE
    raw = layer_tar({"../escape.py": CODE, "/abs.py": CODE, "ok/./main.py": CODE}, [link, dev])
    result = scan_path(write_dir(build_layout([(raw, LAYER_TAR)]), tmp_path / "img"), Config())
    assert [p.split(":/")[1] for p in _paths(result)] == ["ok/main.py"]
    assert len(result.stats.skipped_special) == 2


def test_layer_limits(tmp_path: Path) -> None:
    big = layer_tar({"a.bin": b"0" * 5000, "main.py": CODE})
    root = write_dir(build_layout([(big, LAYER_GZIP)]), tmp_path / "img")
    capped = Config(scan=ScanLimits(max_layer_unpacked_bytes=1000))
    result = scan_path(root, capped)
    assert result.findings == []
    assert "unpacks to more than" in result.errors[0][1]
    small_files = Config(scan=ScanLimits(max_file_bytes=1000))
    assert len(scan_path(root, small_files).findings) == 1
    two = build_layout(
        [(layer_tar({"a": b"1"}), LAYER_TAR), (layer_tar({"b": b"2"}), LAYER_TAR)]
    )
    two_root = write_dir(two, tmp_path / "img2")
    with pytest.raises(ImageError, match="more than 1 layers"):
        scan_path(two_root, Config(scan=ScanLimits(max_layers=1)))


def test_duplicate_archive_members_are_rejected(tmp_path: Path) -> None:
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    archive = tmp_path / "dup.tar"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in [*files.items(), ("index.json", b"{}")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    archive.write_bytes(buf.getvalue())
    with pytest.raises(ImageError, match="twice"):
        TarStore(archive)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda f: f.update({"oci-layout": b"[]"}), "imageLayoutVersion"),
        (lambda f: f.update({"index.json": b"not json"}), "not JSON"),
        (
            lambda f: f.update({"index.json": BAD_INDEX}),
            "invalid digest",
        ),
    ],
)
def test_malformed_layouts(tmp_path: Path, mutate, message: str) -> None:  # type: ignore[no-untyped-def]
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    mutate(files)
    with pytest.raises(ImageError, match=message):
        scan_path(write_dir(files, tmp_path / "img"), Config())


def test_missing_blob(tmp_path: Path) -> None:
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    manifest_blobs = [k for k, v in files.items() if k.startswith("blobs/") and b'"layers"' in v]
    del files[manifest_blobs[0]]
    with pytest.raises(ImageError, match="missing"):
        scan_path(write_dir(files, tmp_path / "img"), Config())


def test_compressed_outer_archive_is_not_a_layout(tmp_path: Path) -> None:
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    gz = tmp_path / "img.tar.gz"
    gz.write_bytes(gzip.compress(layer_tar(files)))
    assert not is_oci_layout(gz)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a/b.py", "a/b.py"),
        ("./a/./b.py", "a/b.py"),
        ("a/../b.py", "b.py"),
        ("../x", None),
        ("/etc/passwd", None),
        ("..", None),
        ("C:/x", None),
        ("a\x00b", None),
        ("", None),
    ],
)
def test_safe_member_name(name: str, expected: str | None) -> None:
    assert safe_member_name(name) == expected


def test_zstd_layers_need_python_3_14(tmp_path: Path) -> None:
    import sys

    files = build_layout(
        [(layer_tar({"a.py": CODE}), "application/vnd.oci.image.layer.v1.tar+zstd"),
         (layer_tar({"b.py": CODE}), LAYER_TAR)]
    )
    result = scan_path(write_dir(files, tmp_path / "img"), Config())
    if sys.version_info < (3, 14):
        assert "needs Python 3.14" in result.errors[0][1]
        assert [p.split(":/")[1] for p in _paths(result)] == ["b.py"]


def _fanout_layout(n: int) -> dict[str, bytes]:
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    index = json.loads(files["index.json"])
    entry = index["manifests"][0]
    index["manifests"] = [entry] * n
    files["index.json"] = json.dumps(index).encode()
    return files


def test_repeated_descriptors_are_read_once(tmp_path: Path) -> None:
    import time

    root = write_dir(_fanout_layout(4000), tmp_path / "img")
    start = time.perf_counter()
    result = scan_path(root, Config())
    assert time.perf_counter() - start < 5
    assert result.image is not None
    assert result.image.manifests == 1
    assert len(result.findings) == 1


def test_descriptor_count_and_size_limits(tmp_path: Path) -> None:
    with pytest.raises(ImageError, match="more than 4096 descriptors"):
        scan_path(write_dir(_fanout_layout(4097), tmp_path / "wide"), Config())
    files = build_layout([(layer_tar({"a.py": CODE}), LAYER_TAR)])
    index = json.loads(files["index.json"])
    index["manifests"][0]["size"] += 1
    files["index.json"] = json.dumps(index).encode()
    with pytest.raises(ImageError, match="descriptor says"):
        scan_path(write_dir(files, tmp_path / "size"), Config())


def test_corrupted_layer_does_not_count_files(tmp_path: Path) -> None:
    files = build_layout(
        [
            (layer_tar({"a.py": CODE, "b.py": CODE}), LAYER_TAR),
            (layer_tar({"c.py": CODE}), LAYER_TAR),
        ],
        corrupt_layer=0,
    )
    result = scan_path(write_dir(files, tmp_path / "img"), Config())
    assert result.stats.files == 1
    assert result.integrity_failures == 1


def test_finding_ids_survive_an_image_rebuild(tmp_path: Path) -> None:
    first = build_layout([(layer_tar({"app/main.py": CODE}), LAYER_GZIP)])
    rebuilt = build_layout(
        [(layer_tar({"app/main.py": CODE, "app/new.txt": b"changed layer"}), LAYER_GZIP)]
    )
    a = scan_path(write_dir(first, tmp_path / "a"), Config())
    b = scan_path(write_dir(rebuilt, tmp_path / "b"), Config())
    assert a.image is not None
    assert b.image is not None
    assert a.image.layers[0].digest != b.image.layers[0].digest
    assert [f.id for f in a.findings] == [f.id for f in b.findings]
    assert a.findings[0].location.path != b.findings[0].location.path


def _single_gzip_layer(tmp_path: Path, files: dict[str, bytes], name: str = "img") -> Path:
    return write_dir(build_layout([(layer_tar(files), LAYER_GZIP)]), tmp_path / name)


def _layer_blob(root: Path) -> Path:
    index = json.loads((root / "index.json").read_bytes())
    manifest_digest = index["manifests"][0]["digest"].split(":")[1]
    manifest = json.loads((root / "blobs" / "sha256" / manifest_digest).read_bytes())
    return root / "blobs" / "sha256" / manifest["layers"][0]["digest"].split(":")[1]


@pytest.mark.parametrize("damage", ["truncate", "flip"])
def test_broken_streams_are_reported_as_digest_mismatch(tmp_path: Path, damage: str) -> None:
    root = _single_gzip_layer(tmp_path, {"a.py": CODE, "pad.bin": bytes(range(256)) * 400})
    blob = _layer_blob(root)
    data = bytearray(blob.read_bytes())
    if damage == "truncate":
        del data[len(data) // 2 :]
    else:
        data[len(data) // 3] ^= 0xFF
    blob.write_bytes(bytes(data))
    result = scan_path(root, Config())
    assert result.findings == []
    assert result.integrity_failures == 1
    assert result.unscanned_layers
