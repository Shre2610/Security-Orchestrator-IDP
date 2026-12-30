"""Vercel entrypoint: exposes the FastAPI app from education-security-project/ as a serverless function.

vercel.json rewrites every URL to /api/index?__p=<original path>; this wrapper restores the original
path so FastAPI's normal routing works."""
import hashlib
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "education-security-project"))

from app.interface.api import app as fastapi_app  # noqa: E402


def _mount_watchdog() -> None:
    """Mount the standalone WatchDog agent (a self-contained demo LMS + protected chat + KPIs) at /watchdog.

    It reuses the education app's env (OpenRouter key/model, SESSION_SECRET) and writes its demo database,
    KPI store and audit ledger to the only writable location on Vercel (/tmp). Any failure here is logged and
    swallowed so it can never take down the main site."""
    try:
        sys.path.insert(0, str(ROOT / "watchdog-agent"))
        on_vercel = bool(os.getenv("VERCEL"))
        base = Path("/tmp/watchdog") if on_vercel else ROOT / "watchdog-agent" / "data" / "mounted"
        base.mkdir(parents=True, exist_ok=True)

        # A 32+ char agent secret, derived so every serverless instance signs/verifies passes the same way.
        if len(os.getenv("AGENT_SECRET", "")) < 32:
            seed = os.getenv("SESSION_SECRET") or os.getenv("OPENROUTER_API_KEY") or "watchdog-demo"
            os.environ["AGENT_SECRET"] = hashlib.sha256(("watchdog:" + seed).encode()).hexdigest()
        os.environ.setdefault("LLM_API_KEY", os.getenv("OPENROUTER_API_KEY", ""))
        os.environ.setdefault("LLM_MODEL", os.getenv("OPENROUTER_MODEL", "nvidia/nemotron-3.5-lightning"))
        os.environ.setdefault("LLM_BASE_URL", os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"))
        os.environ.setdefault("KPI_FILE", str(base / "kpi.db"))
        os.environ.setdefault("AUDIT_LOG", str(base / "security_audit.jsonl"))
        os.environ["SELF_TEST_EVERY_HOURS"] = "0"      # no background scheduler on serverless

        from watchdog_agent import server as wd_server
        from watchdog_agent.demo import create
        os.environ["LMS_SETTINGS"] = str(create(base / "demo"))
        os.environ["LMS_DATABASE_URL"] = ""
        fastapi_app.mount("/watchdog", wd_server.create_app())
    except Exception as e:  # noqa: BLE001
        print(f"WatchDog agent not mounted: {type(e).__name__}: {e}", file=sys.stderr)


_mount_watchdog()


async def app(scope, receive, send):
    if scope["type"] == "http":
        pairs = parse_qsl(scope.get("query_string", b"").decode(), keep_blank_values=True)
        orig = next((v for k, v in pairs if k == "__p"), None)
        if orig is not None:
            rest = [(k, v) for k, v in pairs if k != "__p"]
            path = "/" + orig.lstrip("/")
            scope = dict(scope, path=path, raw_path=path.encode(), query_string=urlencode(rest).encode())
    await fastapi_app(scope, receive, send)
