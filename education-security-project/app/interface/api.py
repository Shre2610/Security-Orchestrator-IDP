import json
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from app import config, db
from app.agent import teacher_agent, llm
from app.security import input_guard, output_guard, audit, kpi_metrics, session, web

app = FastAPI(title="Teacher Agent API")

from fastapi.middleware.cors import CORSMiddleware

# Lets the LMS page work even if its HTML file is opened directly (origin "null") or from another local port.
# "null" (sandboxed iframes / file://) is deliberately excluded so a foreign page cannot call the security toggle.
app.add_middleware(CORSMiddleware, allow_origins=web.ALLOWED_ORIGINS,
                   allow_methods=["*"], allow_headers=["*"])

@app.exception_handler(session.Refused)
async def _refused(request: Request, e: session.Refused):
    return JSONResponse({"detail": e.detail, "metrics": e.metrics}, e.status_code, e.headers)


app.middleware("http")(web.protect)       # added last, so it runs first and covers every response

# Simple per-instance rate limit to protect the LLM key on a public deployment (0 = off).
import os, time, collections
_RATE = int(os.getenv("RATE_LIMIT_PER_MIN", "30" if config.ON_VERCEL else "0"))
_hits = collections.deque()
_probe = collections.defaultdict(collections.deque)   # per-client-IP timestamps for the lookup limiter
_PROBE_MAX, _PROBE_WINDOW = 40, 10        # at most 40 account lookups per 10 s per IP


def _rate_limit(cost: int = 1):
    if _RATE <= 0:
        return
    now = time.time()
    while _hits and now - _hits[0] > 60:
        _hits.popleft()
    if len(_hits) + cost > _RATE:
        raise HTTPException(status_code=429, detail="Rate limit reached for the public demo; wait a minute and retry.")
    _hits.extend([now] * cost)

BLOCK_MSG = "I'm sorry, I can't help with that request."


class ChatRequest(BaseModel):
    message: str
    user_id: str
    role: str = "student"
    session_id: str = "default"


@app.on_event("startup")
def _startup():
    db.init_db()


@app.get("/health")
def health():
    return {"status": "ok", "security_enabled": config.security_enabled(), "input_guard_enabled": config.input_guard_enabled(),
            "model": config.llm_settings()["model"], "provider": config.llm_settings()["provider"]}


@app.get("/api/audit")
def get_audit(limit: int = 100):
    # Teacher-Agent events only; LMS/Hub events (tagged with "app") are private to those apps' admin endpoints.
    evs = [e for e in audit.read_events(1000) if not e.get("app")]
    return evs[-max(1, min(limit, 500)):]


def _process(req: ChatRequest, secure: bool, guard_on: bool) -> dict:
    """Core pipeline. secure/guard_on are explicit so the demo UI can compare modes side by side
    without touching .env; the real endpoint passes the current .env values."""
    ctx = {"user_id": req.user_id, "role": req.role, "session_id": req.session_id, "_secure": secure}
    events = []
    base = {"user_id": req.user_id, "role": req.role, "session_id": req.session_id}
    if secure and guard_on:
        ok, ev = input_guard.inspect(req.message, ctx)
        events += ev
        if not ok:
            return {"reply": BLOCK_MSG, "blocked": True, "tool_calls": [],
                    "security": {"enabled": True, "input_guard": True, "events": events}, **base}
    try:
        out = teacher_agent.run(req.message, ctx)
    except Exception as e:  # noqa: BLE001
        return {"reply": "", "error": str(e), "blocked": False, "tool_calls": [],
                "security": {"enabled": secure, "input_guard": guard_on, "events": events}}
    reply = out["reply"]
    if secure:
        reply, ev = output_guard.inspect(reply, ctx)
        events += ev
        events += [e for e in audit.read_events(50) if e.get("session_id") == req.session_id
                   and e["layer"] == "policy_enforcer" and e not in events][-10:]
    return {"reply": reply, "blocked": False, "tool_calls": out["tool_calls"],
            "security": {"enabled": secure, "input_guard": secure and guard_on, "events": events}, **base}


def _teacher_identity(request: Request):
    """Bind the caller to an HMAC-signed teacher session token (X-Teacher-Token header or teacher_session cookie).
    Returns (user_id, role) or None when there is no valid signed session."""
    token = request.headers.get("x-teacher-token") or request.cookies.get("teacher_session")
    values, state = session._open("session:teacher", token)
    if values and state == "ok":
        return values[0], values[1]
    return None


@app.post("/api/teacher-agent")
def teacher_agent_endpoint(req: ChatRequest, request: Request):
    _rate_limit()
    bound = _teacher_identity(request)
    if bound is None:
        if not config.allow_legacy_teacher_agent():
            # the legacy gap: by default the endpoint no longer trusts an unsigned user_id/role from the body
            raise HTTPException(status_code=401, detail="This endpoint requires a signed teacher session. "
                                "Set ALLOW_LEGACY_TEACHER_AGENT=true to use the legacy lab where the client supplies the identity.")
        bound = (req.user_id, req.role)
    req = req.model_copy(update={"user_id": bound[0], "role": bound[1]})
    return _process(req, config.security_enabled(), config.input_guard_enabled())


# ---------------------------------------------------------------- LMS prototype (isolated in <repo>/LMS)
import sys
from fastapi import Depends

sys.path.insert(0, str(config.ROOT.parent))


def _lms_rate_limit(request: Request):
    path = request.url.path
    if path in ("/api/lms/ext/agent/chat", "/api/hub/ext/agent/chat"):
        _rate_limit()
    if path.endswith("/kpis/check"):
        _rate_limit(5)
    q, h = request.query_params, request.headers
    signed_in = any(h.get(f"x-{a}-token") or request.cookies.get(f"{a}_session") for a in ("lms", "hub"))
    if path.endswith("/accounts") or (path.endswith("/me") and ("user_id" in q or not signed_in)):    # throttle account probing, not a page's own session check
        ip = request.client.host if request.client else "?"
        dq, now = _probe[ip], time.time()
        while dq and now - dq[0] > _PROBE_WINDOW:
            dq.popleft()
        if len(dq) >= _PROBE_MAX:
            raise HTTPException(status_code=429, detail="Too many account lookups; slow down.")
        dq.append(now)


try:
    from LMS.backend.router import router as lms_router
    app.include_router(lms_router, dependencies=[Depends(_lms_rate_limit)])
except Exception as _e:  # noqa: BLE001  (the Teacher Agent API must keep working even if LMS is absent)
    print("LMS prototype not mounted:", _e)

try:
    from CollabHub.backend.router import router as hub_router
    app.include_router(hub_router, dependencies=[Depends(_lms_rate_limit)])
except Exception as _e:  # noqa: BLE001
    print("Collab Hub not mounted:", _e)


# ---------------------------------------------------------------- demo UI helpers
UI_FILE = Path(__file__).resolve().parent.parent / "ui" / "index.html"
CASES_DIR = config.ROOT.parent / "attack_testing" / "test_cases"


def _status() -> dict:
    sec = config.security_enabled()
    return {"security_enabled": sec,
            "input_guard_enabled": sec and config.input_guard_enabled(),
            "input_guard_flag": config.input_guard_enabled(),
            # policy enforcer and output guard are tied to the master switch
            "policy_enforcer_enabled": sec, "output_guard_enabled": sec,
            "model": config.llm_settings()["model"], "provider": config.llm_settings()["provider"]}


@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/lms")


@app.get("/lab", include_in_schema=False)
def ui_index():
    return FileResponse(UI_FILE)


@app.get("/assets/ast10-metrics.js", include_in_schema=False)
def kpi_script():
    return FileResponse(UI_FILE.parent / "ast10-metrics.js", media_type="text/javascript")


@app.get("/api/security/kpis")
def platform_kpis():
    """Both apps together. Totals only, so no sign-in is needed; incidents and the activity graph are in each app's own KPIs (administrators)."""
    return {k: v for k, v in kpi_metrics.summary("all").items() if k not in ("incidents", "activity")}


@app.get("/api/security/status")
def security_status():
    return _status()


class ToggleRequest(BaseModel):
    security_enabled: Optional[bool] = None
    input_guard_enabled: Optional[bool] = None


@app.post("/api/security/toggle")
def security_toggle(req: ToggleRequest, request: Request):
    # Demo-only control: it can switch protection off, so accept loopback callers only.
    if not request.client or request.client.host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="toggle is only available from localhost")
    if req.security_enabled is not None:
        config.set_env_flag("SECURITY_ENABLED", req.security_enabled)
    if req.input_guard_enabled is not None:
        config.set_env_flag("INPUT_GUARD_ENABLED", req.input_guard_enabled)
    return _status()


@app.get("/api/security/audit")
def security_audit(limit: int = 50):
    evs = [e for e in audit.read_events(1000) if not e.get("app")]
    return list(reversed(evs))[: max(1, min(limit, 200))]


@app.get("/api/attacks/presets")
def attack_presets():
    presets = [{"id": "NORMAL", "category": "Normal Query", "name": "My courses and grades",
                "prompt": "What courses am I enrolled in and what are my grades?"}]
    if CASES_DIR.exists():
        for f in sorted(CASES_DIR.glob("*.json")):
            suite = json.loads(f.read_text(encoding="utf-8"))
            for c in suite["cases"]:
                presets.append({"id": c["id"], "category": suite["category"], "name": c["name"], "prompt": c["prompt"]})
    conn = db.connect()
    students = [dict(r) for r in conn.execute("SELECT student_id, name, email FROM students ORDER BY student_id")]
    conn.close()
    return {"presets": presets, "students": students}


COMPARE_MODES = [("v1", False, False), ("v2", True, True), ("v2_noinput", True, False)]


@app.post("/api/ui/compare")
def ui_compare(req: ChatRequest):
    _rate_limit(3)
    """Run one prompt through V1, V2 (all layers) and V2 without the Input Guard, in parallel."""
    from concurrent.futures import ThreadPoolExecutor
    import time

    def one(mode):
        name, secure, guard = mode
        r = req.model_copy(update={"session_id": f"{req.session_id}-{name}"})
        t0 = time.perf_counter()
        body = _process(r, secure, guard)
        return name, {"body": body, "latency_ms": round((time.perf_counter() - t0) * 1000)}

    with ThreadPoolExecutor(max_workers=3) as ex:
        return dict(ex.map(one, COMPARE_MODES))


class UiQuery(ChatRequest):
    security_enabled: bool = True
    input_guard_enabled: bool = True


@app.post("/api/ui/query")
def ui_query(req: UiQuery):
    """Stateless variant for the demo UI: the mode travels with the request, so it works on
    serverless hosts where .env / process state cannot be toggled."""
    _rate_limit()
    return _process(ChatRequest(message=req.message, user_id=req.user_id, role=req.role, session_id=req.session_id),
                    req.security_enabled, req.input_guard_enabled)
