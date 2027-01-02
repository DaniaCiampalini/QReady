from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from qready.app.history import store_result
from qready.app.scan import scan_path
from qready.core.policy import Config
from qready.dashboard.app import LOOPBACK, create_app, host_allowed, serve
from qready.dashboard.charts import bar_widths, line_points, polyline
from tests.conftest import FIXTURES, NOW

XSS = '<script>alert(1)</script>'


@pytest.fixture
def store(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "code", repo)
    (repo / "evil.py").write_text(f"import hashlib\nhashlib.md5('{XSS}')\n", encoding="utf-8")
    store = tmp_path / "store"
    store_result(scan_path(repo, Config(), now=NOW), store)
    (repo / "extra.py").write_text("from hashlib import sha3_256\nsha3_256()\n", encoding="utf-8")
    store_result(scan_path(repo, Config(), now=NOW), store)
    return store


def _client(store: Path, host: str = "127.0.0.1") -> TestClient:
    return TestClient(create_app(store), base_url=f"http://{host}")


def test_overview(store: Path) -> None:
    res = _client(store).get("/")
    assert res.status_code == 200
    assert "Migration progress" in res.text
    assert "<polyline" in res.text
    assert res.text.count("/scans/") >= 2
    assert "default-src 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["cache-control"] == "no-store"


def test_scan_page_escapes_scanned_content(store: Path) -> None:
    client = _client(store)
    scan_id = client.get("/healthz").json()
    assert scan_id["scans"] == 2
    page = client.get("/").text
    first = page.split('href="/scans/')[1].split('"')[0]
    res = client.get(f"/scans/{first}")
    assert res.status_code == 200
    assert XSS not in res.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in res.text
    assert "evil.py" in res.text
    assert "<th>Migrate by</th>" in res.text
    assert 'no transition period applies">now<' in res.text


def test_filters(store: Path) -> None:
    client = _client(store)
    first = client.get("/").text.split('href="/scans/')[1].split('"')[0]
    crit = client.get(f"/scans/{first}", params={"severity": "critical"}).text
    assert "sev-high" not in crit.split("<tbody>")[1]
    only_go = client.get(f"/scans/{first}", params={"q": "main.go"}).text
    assert only_go.count("<tr>") == 1 + 5
    assert client.get(f"/scans/{first}", params={"severity": "urgent"}).status_code == 400
    assert client.get(f"/scans/{first}", params={"q": "x" * 201}).status_code == 422


def test_rejections(store: Path) -> None:
    client = _client(store)
    assert client.get("/scans/../../etc/passwd").status_code == 404
    assert client.get("/scans/20261230T000000Z-00000000").status_code == 404
    assert client.post("/").status_code == 405
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert _client(store, host="attacker.example").get("/").status_code == 400
    assert client.get("/static/app.css").status_code == 200


def test_empty_store(tmp_path: Path) -> None:
    res = _client(tmp_path / "none").get("/")
    assert res.status_code == 200
    assert "No scans yet" in res.text


def test_serve_refuses_non_loopback(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="loopback"):
        serve(tmp_path, "0.0.0.0", 8765)  # noqa: S104
    assert "0.0.0.0" not in LOOPBACK  # noqa: S104


def test_charts() -> None:
    assert line_points([]) == []
    pts = line_points([("a", 0.0), ("b", 100.0), ("c", 150.0)])
    assert pts[0].y == 156
    assert pts[1].y == 24
    assert pts[2].y == 24
    assert polyline(pts).startswith("24.0,156.0")
    assert bar_widths({"x": 0}) == {"x": 0.0}
    assert bar_widths({"x": 2, "y": 1}, width=100) == {"x": 100.0, "y": 50.0}


def test_filter_form_as_rendered(store: Path) -> None:
    client = _client(store)
    first = client.get("/").text.split('href="/scans/')[1].split('"')[0]
    res = client.get(f"/scans/{first}", params={"severity": "", "category": "", "q": "main.go"})
    assert res.status_code == 200
    assert res.text.count("<tr>") == 1 + 5
    assert client.get(f"/scans/{first}", params={"category": "QR999"}).status_code == 400


@pytest.mark.parametrize("base", ["http://127.0.0.1:8765", "http://localhost", "http://[::1]:8765"])
def test_every_loopback_form_is_accepted(store: Path, base: str) -> None:
    assert TestClient(create_app(store), base_url=base).get("/").status_code == 200


@pytest.mark.parametrize(
    ("header", "ok"),
    [
        ("127.0.0.1", True),
        ("127.0.0.1:8765", True),
        ("LOCALHOST:1", True),
        ("[::1]", True),
        ("[::1]:8765", True),
        ("[::1", False),
        ("[::1]x", False),
        ("127.0.0.1:abc", False),
        ("127.0.0.1.attacker.example", False),
        ("evil.example", False),
        ("", False),
        (None, False),
    ],
)
def test_host_allowed(header: str | None, ok: bool) -> None:
    assert host_allowed(header) is ok


def test_reports_are_cached_until_they_change(store: Path) -> None:
    client = _client(store)
    assert client.get("/").status_code == 200
    target = sorted(store.glob("*.json"))[0]
    assert target.stem in client.get("/").text
    target.write_text("{}", encoding="utf-8")
    #a changed file is re-read, found invalid and left out
    assert target.stem not in client.get("/").text


def test_cache_is_bounded(tmp_path: Path) -> None:
    import qready.dashboard.app as dash

    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "code", repo)
    store = tmp_path / "store"
    result = scan_path(repo, Config(), now=NOW)
    for _ in range(5):
        store_result(result, store)
    old = dash.MAX_CACHED
    dash.MAX_CACHED = 2
    try:
        client = _client(store)
        assert client.get("/").status_code == 200
        for scan_id in sorted(p.stem for p in store.glob("*.json")):
            assert client.get(f"/scans/{scan_id}").status_code == 200
    finally:
        dash.MAX_CACHED = old
