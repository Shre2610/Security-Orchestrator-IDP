"""Runtime configuration. .env is re-read on every call so SECURITY_ENABLED can be
toggled live during the demo without restarting the server."""
import os
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
ON_VERCEL = bool(os.getenv("VERCEL"))
# Vercel functions only have a writable /tmp
DB_PATH = Path("/tmp/education.db") if ON_VERCEL else ROOT / "data" / "education.db"
AUDIT_LOG = Path("/tmp/security_audit.jsonl") if ON_VERCEL else ROOT / "logs" / "security_audit.jsonl"


def _reload():
    load_dotenv(ENV_FILE, override=True)


def security_enabled() -> bool:
    _reload()
    return os.getenv("SECURITY_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def llm_settings() -> dict:
    _reload()
    return {
        "provider": os.getenv("LLM_PROVIDER", "openrouter").lower(),
        "api_key": os.getenv("OPENROUTER_API_KEY", ""),
        "model": os.getenv("OPENROUTER_MODEL", "nvidia/nemotron-3.5-lightning"),
        "base_url": os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
    }


def admin_auth() -> dict:
    """Administrator password and token signing key of the LMS and Collab Hub (see app.security.session)."""
    _reload()
    return {"password": os.getenv("ADMIN_PASSWORD", ""), "session_secret": os.getenv("SESSION_SECRET", "")}


def input_guard_enabled() -> bool:
    """Ablation switch (default on): set INPUT_GUARD_ENABLED=false to test the policy enforcer
    and output guard on their own."""
    _reload()
    return os.getenv("INPUT_GUARD_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")


def set_env_flag(key: str, value: bool) -> None:
    """Persist a boolean flag in .env (used by the demo UI toggle; every request re-reads .env)."""
    import re
    val = "true" if value else "false"
    text = ENV_FILE.read_text(encoding="utf-8") if ENV_FILE.exists() else ""
    if re.search(rf"^{key}=.*$", text, flags=re.M):
        text = re.sub(rf"^{key}=.*$", f"{key}={val}", text, flags=re.M)
    else:
        text = text.rstrip() + f"\n{key}={val}\n"
    ENV_FILE.write_text(text, encoding="utf-8")
