"""Local read-only dashboard over stored scans.

Bound to loopback, GET only, server-rendered with autoescaping, strict CSP and no
third-party or inline scripts. See docs/adr/0004-dashboard.md.
"""

from __future__ import annotations

import threading
from collections import Counter, OrderedDict
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from qready import __version__
from qready.app.history import HistoryError, StoredScan, list_scans, load_scan, scan_file
from qready.core.models import CATEGORY_TITLES, Category, Severity
from qready.dashboard.charts import bar_widths, line_points, polyline

HERE = Path(__file__).parent
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_TREND = 60
MAX_CACHED = MAX_TREND + 20
PAGE_SIZE = 500
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def host_allowed(header: str | None) -> bool:
    """True for a Host header naming a loopback address, with or without a port.

    Starlette's TrustedHostMiddleware splits on the first colon, which turns
    "[::1]:8765" into "[", so IPv6 is parsed here instead.
    """
    if not header or len(header) > 255:
        return False
    value = header.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return False
        host, rest = value[1:end], value[end + 1 :]
    else:
        host, _, port = value.partition(":")
        rest = f":{port}" if port else ""
    if rest and not (rest.startswith(":") and rest[1:].isdigit()):
        return False
    return host in LOOPBACK


def _enum_or_none[E: (Severity, Category)](kind: type[E], raw: str | None) -> E | None:
    #the filter form sends an empty value for "any"
    if not raw:
        return None
    return kind(raw)


def resistant_share(scan: StoredScan) -> float:
    rated = [f for f in scan.findings if f.algorithm is not None]
    if not rated:
        return 0.0
    good = sum(1 for f in rated if f.algorithm and f.algorithm.status == "quantum-resistant")
    return 100.0 * good / len(rated)


def create_app(store: Path) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="qready dashboard")
    #sync routes run in a threadpool, so the cache is guarded and bounded
    cache: OrderedDict[str, tuple[tuple[int, int], StoredScan]] = OrderedDict()
    lock = threading.Lock()

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        #rejects requests whose Host header is not loopback, which defeats dns rebinding
        if not host_allowed(request.headers.get("host")):
            response: Response = PlainTextResponse("Invalid host header", status_code=400)
        else:
            response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(version=__version__, severities=[s.value for s in Severity])

    def render(request: Request, name: str, status: int = 200, **context: Any) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request, name=name, context=context, status_code=status
        )

    def cached(scan_id: str) -> StoredScan:
        st = scan_file(store, scan_id).stat()
        key = (st.st_mtime_ns, st.st_size)
        with lock:
            hit = cache.get(scan_id)
            if hit is not None and hit[0] == key:
                cache.move_to_end(scan_id)
                return hit[1]
        scan = load_scan(store, scan_id)
        with lock:
            cache[scan_id] = (key, scan)
            cache.move_to_end(scan_id)
            while len(cache) > MAX_CACHED:
                cache.popitem(last=False)
        return scan

    def recent() -> list[tuple[str, StoredScan]]:
        loaded = []
        ids = list_scans(store)[-MAX_TREND:]
        for scan_id in ids:
            try:
                loaded.append((scan_id, cached(scan_id)))
            except (HistoryError, OSError):
                continue
        return loaded

    @app.get("/", response_class=HTMLResponse)
    def index(
        request: Request, target: str | None = None
    ) -> HTMLResponse:
        scans = recent()
        if not scans:
            return render(request, "empty.html", store=str(store))
        #newest scan of each target, newest target first
        inventory: dict[str, tuple[str, StoredScan]] = {}
        for sid, s in reversed(scans):
            inventory.setdefault(s.target, (sid, s))
        #an unknown or oversized name gets the same page as any other bad link
        if target is not None and (len(target) > 500 or target not in inventory):
            return render(request, "badrequest.html", status=400)
        selected = target if target is not None else scans[-1][1].target
        history = [(sid, s) for sid, s in scans if s.target == selected]
        trend = line_points([(sid[:15], resistant_share(s)) for sid, s in history])
        latest_id, latest = history[-1]
        status = Counter(f.algorithm.status for f in latest.findings if f.algorithm)
        return render(
            request,
            "index.html",
            scans=list(reversed(history)),
            inventory=list(inventory.values()),
            selected=selected,
            latest_id=latest_id,
            latest=latest,
            share=resistant_share(latest),
            trend=trend,
            trend_line=polyline(trend),
            status_counts=dict(status.most_common()),
            status_bars=bar_widths(dict(status)),
            shares={sid: resistant_share(s) for sid, s in scans},
        )

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def scan(
        request: Request,
        scan_id: str,
        severity: Annotated[str | None, Query(max_length=20)] = None,
        category: Annotated[str | None, Query(max_length=10)] = None,
        q: Annotated[str, Query(max_length=200)] = "",
    ) -> HTMLResponse:
        try:
            stored = cached(scan_id)
        except (HistoryError, OSError):
            return render(request, "missing.html", status=404)
        try:
            sev = _enum_or_none(Severity, severity)
            cat = _enum_or_none(Category, category)
        except ValueError:
            return render(request, "badrequest.html", status=400)
        needle = q.lower()
        rows = [
            f
            for f in stored.findings
            if (sev is None or f.severity is sev)
            and (cat is None or f.category is cat)
            and (not needle or needle in f.location.path.lower() or needle in f.reason.lower())
        ]
        new = set(stored.new_findings or [])
        return render(
            request,
            "scan.html",
            scan_id=scan_id,
            scan=stored,
            rows=rows[:PAGE_SIZE],
            total=len(rows),
            new=new,
            filters={"severity": sev, "category": cat, "q": q},
            categories={c.value: CATEGORY_TITLES[c] for c in Category},
        )

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok", "scans": len(list_scans(store))})

    return app


def serve(store: Path, host: str, port: int) -> None:
    if host not in LOOPBACK:
        raise ValueError("the dashboard only binds to loopback (127.0.0.1, ::1 or localhost)")
    import uvicorn

    uvicorn.run(
        create_app(store),
        host=host,
        port=port,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        log_level="warning",
        limit_concurrency=32,
    )
