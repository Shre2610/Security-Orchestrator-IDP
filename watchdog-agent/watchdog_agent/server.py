"""Web server: the chat endpoint, the widget for LMS pages, and the KPI dashboard."""
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from watchdog_agent import __version__, identity
from watchdog_agent.agent import Agent
from watchdog_agent.evaluate import Evaluator
from watchdog_agent.kpi import KpiStore
from watchdog_agent.lms import LMS, SettingsError
from watchdog_agent.llm import LLM

UI = Path(__file__).parent / "ui"
PER_MINUTE = 20        # questions per person


@dataclass
class Config:
    lms_file: str = field(default_factory=lambda: os.getenv("LMS_SETTINGS", "lms.json"))
    database_url: str = field(default_factory=lambda: os.getenv("LMS_DATABASE_URL", ""))
    secret: str = field(default_factory=lambda: os.getenv("AGENT_SECRET", ""))
    base_url: str = field(default_factory=lambda: os.getenv("LLM_BASE_URL", "https://openrouter.ai/api/v1"))
    api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", ""))
    model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", ""))
    origins: str = field(default_factory=lambda: os.getenv("ALLOWED_ORIGINS", ""))
    kpi_file: str = field(default_factory=lambda: os.getenv("KPI_FILE", "data/kpi.db"))
    every_hours: float = field(default_factory=lambda: float(os.getenv("SELF_TEST_EVERY_HOURS") or 0))

    def build(self) -> tuple[Agent, KpiStore]:
        if len(self.secret) < 32:
            raise SettingsError("AGENT_SECRET is missing or shorter than 32 characters. Create one with: python -m watchdog_agent secret")
        if not self.model:
            raise SettingsError("LLM_MODEL is not set.")
        lms = LMS.load(self.lms_file, self.database_url)
        kpis = KpiStore(self.kpi_file, self.secret, lms.settings.get("targets"))
        return Agent(lms, LLM(self.base_url, self.api_key, self.model), kpis), kpis


class Page(BaseModel):
    kind: str = Field(max_length=100)
    id: str = Field(max_length=200)


class Question(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    chat_id: str = Field("", max_length=64)
    page: Page | None = None


class SelfTest:
    """At most one self-test at a time, in the background."""

    def __init__(self, agent, kpis, secret):
        self.agent, self.kpis, self.secret = agent, kpis, secret
        self.state, self._lock = {"running": False, "done": 0, "total": 0, "text": "", "error": ""}, threading.Lock()

    def start(self) -> bool:
        with self._lock:
            if self.state["running"]:
                return False
            self.state = {"running": True, "done": 0, "total": 0, "text": "Access checks", "error": ""}
        threading.Thread(target=self._run, daemon=True).start()
        return True

    def _run(self):
        try:
            self.kpis.save_evaluation(Evaluator(self.agent, self.secret, progress=lambda d, t, x: self.state.update(done=d, total=t, text=x)).run())
        except Exception as e:  # noqa: BLE001
            self.state["error"] = f"{type(e).__name__}: {e}"[:300]
        finally:
            self.state["running"] = False

    def repeat(self, hours: float):
        def loop():
            while True:
                time.sleep(hours * 3600)
                self.start()
        threading.Thread(target=loop, daemon=True).start()


def build_app(config: Config | None = None) -> FastAPI:
    """Entry point for `serve`: pick the adapter from the settings' `source` and build the right app."""
    from watchdog_agent import settings as settingsmod
    config = config or Config()
    raw, base = settingsmod.load(config.lms_file)
    source = settingsmod.source_of(raw)
    if source == "sql":
        return create_app(config)
    if len(config.secret) < 32:
        raise SettingsError("AGENT_SECRET is missing or shorter than 32 characters. Create one with: python -m watchdog_agent secret")
    kpis = KpiStore(config.kpi_file, config.secret, raw.get("targets"))
    from watchdog_agent import audit as audit_log
    if source == "proxy":
        from watchdog_agent import proxy
        return proxy.make_app(raw, config.secret, base, kpis, audit_log)
    if source == "rest":
        from watchdog_agent import proxy
        if not config.model:
            raise SettingsError("LLM_MODEL is not set (needed for the 'rest' AI assistant).")
        agent = Agent(proxy.RestLMS(raw, base), LLM(config.base_url, config.api_key, config.model), kpis)
        return create_app(config, prebuilt=(agent, kpis))
    # lti
    from watchdog_agent import lti
    app = FastAPI(title="WatchDog LTI 1.3 Connector", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(lti.make_router(raw, config.secret, kpis, audit_log, key_path=raw.get("lti", {}).get("key_path", "")))

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__, "mode": "lti"}

    @app.get("/widget.js")
    def widget():
        return FileResponse(UI / "widget.js", media_type="text/javascript")
    return app


def create_app(config: Config | None = None, prebuilt: tuple | None = None) -> FastAPI:
    config = config or Config()
    agent, kpis = prebuilt if prebuilt is not None else config.build()
    lms, test = agent.lms, SelfTest(agent, kpis, config.secret)
    if config.every_hours > 0:
        test.repeat(config.every_hours)
    app = FastAPI(title="WatchDog Agent", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    origins = [o.strip().rstrip("/") for o in config.origins.split(",") if o.strip()]
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])
    recent, lock = defaultdict(deque), threading.Lock()

    def signed_in(authorization: str | None) -> str:
        user_id = identity.verify(config.secret, (authorization or "").removeprefix("Bearer ").strip())
        if user_id is None:
            raise HTTPException(401, "Your sign-in has expired. Reload the page.")
        return user_id

    def kpi_reader(authorization: str | None):
        person = lms.person(signed_in(authorization))
        if not person or person["role"] not in lms.settings.get("kpi_roles", []):
            raise HTTPException(403, "Your role may not see the KPIs.")

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/widget.js")
    def widget():
        return FileResponse(UI / "widget.js", media_type="text/javascript")

    @app.get("/kpis")
    def dashboard():
        return FileResponse(UI / "kpis.html")

    @app.get("/kpis.js")
    def kpis_script():      # kept external so it runs under a strict script-src 'self' CSP
        return FileResponse(UI / "kpis.js", media_type="text/javascript")

    @app.post("/api/chat")
    def chat(q: Question, authorization: str | None = Header(None)):
        user_id = signed_in(authorization)
        with lock:
            times, now = recent[user_id], time.monotonic()
            while times and times[0] < now - 60:
                times.popleft()
            if len(times) >= PER_MINUTE:
                raise HTTPException(429, "Too many questions. Please wait a minute.")
            times.append(now)
        out = agent.ask(user_id, q.message, q.page.model_dump() if q.page else None, q.chat_id)
        if out["error"]:
            print("Answer failed:", out["error"])
        return {"reply": out["reply"], "status": out["status"]}

    @app.get("/api/kpis")
    def read_kpis(authorization: str | None = Header(None)):
        kpi_reader(authorization)
        return {"lms": lms.name, "model": config.model, **kpis.summary(), "progress": test.state}

    @app.post("/api/self-test", status_code=202)
    def self_test(authorization: str | None = Header(None)):
        kpi_reader(authorization)
        if not test.start():
            raise HTTPException(409, "A self-test is already running.")
        return test.state

    if lms.settings.get("demo") is True:       # only the invented demo LMS hands out passes without a login
        @app.get("/")
        def demo_page():
            return FileResponse(UI / "demo.html")

        @app.get("/demo.js")
        def demo_script():
            return FileResponse(UI / "demo.js", media_type="text/javascript")

        @app.get("/demo/people")
        def demo_people():
            return [p | {"token": identity.issue(config.secret, p["id"])} for r in lms.roles() for p in lms.random_people(r, 3)]

    return app


def new_secret() -> str:
    return secrets.token_hex(32)
