"""Settings loading and static validation for all four integration modes.

`source` selects the adapter:
  * "sql"   - Adapter 1: direct read-only SQL (lms.py). Unchanged; validated by LMS itself.
  * "rest"  - Adapter 2: the AI assistant reads the host LMS through its REST endpoints (proxy.RestLMS).
  * "proxy" - Adapter 2: the reverse-proxy security gateway in front of an external HTTP LMS (proxy.py).
  * "lti"   - Adapter 3: a 1EdTech LTI 1.3 launch connector (lti.py).

Validation here is static only - it never opens a network connection - so `check` is safe to run anywhere."""
import json
from pathlib import Path

from watchdog_agent.lms import SettingsError

SOURCES = ("sql", "rest", "proxy", "lti")


def load(path) -> tuple[dict, Path]:
    path = Path(path)
    if not path.is_file():
        raise SettingsError(f"LMS settings file not found: {path.resolve()}")
    try:
        return json.loads(path.read_text(encoding="utf-8")), path.parent
    except json.JSONDecodeError as e:
        raise SettingsError(f"{path} is not valid JSON: {e}") from e


def source_of(settings: dict) -> str:
    src = (settings.get("source") or "sql").lower()
    if src not in SOURCES:
        raise SettingsError(f"'source' must be one of {SOURCES}, not {src!r}.")
    return src


def check(settings: dict, base: Path = Path(".")) -> list[dict]:
    """Static checks for the chosen source. Returns [{ok, check}]. Raises SettingsError on a fatal schema problem."""
    source = source_of(settings)
    if source == "sql":
        from watchdog_agent.lms import LMS
        LMS(settings, base)                                   # its own _validate() runs
        return [{"ok": True, "check": "Adapter 1 (SQL) settings and access rules are valid"}]
    if source in ("rest", "proxy"):
        from watchdog_agent import proxy
        return proxy.validate(settings, base)
    from watchdog_agent import lti
    return lti.validate(settings)
