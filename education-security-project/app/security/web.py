"""Browser protections for every response: security headers, a strict Content-Security-Policy and a same-origin check for changes."""
import base64
import hashlib
import re
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

from app import config
from app.security import kpi_metrics, watchdog_correlator as wd

_REPO = config.ROOT.parent
PAGES = {"/lms": _REPO / "LMS" / "ui" / "index.html", "/hub": _REPO / "CollabHub" / "ui" / "index.html", "/lab": config.ROOT / "app" / "ui" / "index.html"}
ALLOWED_ORIGINS = ["http://127.0.0.1:8000", "http://localhost:8000"]
_BASE = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "


@lru_cache
def _hashes(page: Path, _changed: float) -> str:
    """CSP hashes of the page's own script blocks; any other inline script or on... handler is refused by the browser."""
    html = page.read_text(encoding="utf-8").replace("\r\n", "\n")
    return " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()}'" for s in re.findall(r"<script>(.*?)</script>", html, re.S))


def csp(path: str) -> str:
    if path in ("/docs", "/redoc"):           # FastAPI's own API pages load their viewer from a CDN
        return ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
                "font-src https://fonts.gstatic.com; img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly; worker-src blob:; object-src 'none'; frame-ancestors 'none'")
    page = PAGES.get(path.rstrip("/"))
    return f"{_BASE}script-src 'self' {_hashes(page, page.stat().st_mtime) if page and page.exists() else ''}".strip()


def cross_site(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin is None:                        # browsers always send Origin with a cross-site POST; scripts and tests may leave it out
        return request.headers.get("sec-fetch-site") == "cross-site"
    own = {request.headers.get("host"), request.headers.get("x-forwarded-host")}
    return origin not in ALLOWED_ORIGINS and urlsplit(origin).netloc not in own


def _kpi(request: Request, text: str, t0: float) -> dict | None:
    """This check is always on, so its result counts for the protected mode."""
    app = {"lms": "lms", "hub": "hub"}.get((request.url.path.split("/") + ["", "", ""])[2])
    host = request.client.host if request.client else "?"
    try:
        return kpi_metrics.tamper(app, kpi_metrics.MODES[1], "WD-CROSS-SITE-WRITE", text, host, (time.perf_counter() - t0) * 1000, request.url.path.endswith("/chat"), record=host != kpi_metrics.LAB_CLIENT) if app else None
    except Exception as e:  # noqa: BLE001
        print("KPI not recorded:", type(e).__name__, e)


def _app_of(path: str):
    return {"lms": "lms", "hub": "hub"}.get((path.split("/") + ["", "", ""])[2])


def _is_https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").split(",")[0].strip() == "https"


async def protect(request: Request, call_next):
    t0 = time.perf_counter()
    host = request.client.host if request.client else "?"
    app = _app_of(request.url.path)
    if wd.lockout_enabled() and app and wd.correlator.locked(host):      # throttle a Watchdog-locked client
        blk = wd.correlator.block_payload(host, app, host)
        response = JSONResponse({"detail": blk["detail"], "metrics": blk["metrics"]}, 429, blk["headers"])
    elif request.method in ("POST", "PUT", "PATCH", "DELETE") and cross_site(request):
        text = "This change was requested by another website and was refused."
        response = JSONResponse({"detail": text, "metrics": _kpi(request, text, t0)}, 403, {"X-Watchdog": "WD-CROSS-SITE-WRITE"})
    else:
        response = await call_next(request)
    # feed the sliding-window correlator: repeated 401/403 from one client is a burst anomaly (opt-in).
    # The attack-lab self-test sends its own probes; they are the benchmark, not live traffic, so skip them.
    if (wd.correlation_enabled() and app and host != kpi_metrics.LAB_CLIENT
            and response.status_code in (401, 403) and "X-Watchdog" not in response.headers):
        try:
            wd.correlator.record("denied", client=host, session="", app=app, who=host, detail=f"HTTP {response.status_code}")
        except Exception as e:  # noqa: BLE001  monitoring must never break the response
            print("Watchdog correlate skipped:", type(e).__name__, e)
    if hasattr(request.state, "gate_ms"):
        response.headers["Server-Timing"] = f"guard;dur={request.state.gate_ms:.3f}"
    response.headers["Content-Security-Policy"] = csp(request.url.path)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if _is_https(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
