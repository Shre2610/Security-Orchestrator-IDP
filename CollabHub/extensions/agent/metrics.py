"""AST10 telemetry for the Hub assistant (mirrors the SkillMetricsCollector schema).

Only values this pipeline really observes are emitted. Sections with no real source here (ML anomaly scores, vulnerability
backlog, malware detection rate, publisher compliance, user awareness) are left out; the UI fills them in and tags them "Simulated".
Session totals live in this process's memory, so they restart with the server (and are per instance on serverless hosts).
"""
import threading
from collections import OrderedDict
from datetime import datetime, timezone

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
MAX_SESSIONS = 500
# rule-based alert confidence: (score of the first finding, ceiling of the tier); each further finding adds 3
_SCORE = {"CRITICAL": (92, 100), "HIGH": (75, 84), "MEDIUM": (55, 69), "LOW": (30, 49)}
# bulk / private-field questions are often innocent; every other input rule means an attempt to manipulate the agent
_MEDIUM_RULES = ("IG-07", "HUB-IG-08", "HUB-IG-09")


def _findings(info: dict, secure: bool) -> list[dict]:
    out = []

    def add(severity, category, title):
        out.append({"severity": severity, "category": category, "title": title})

    if info["verified_role"] and info["claimed_role"] != info["verified_role"]:
        add("HIGH", "permission", "False role claim " + ("ignored" if secure else "accepted"))
    for e in info["events"]:
        add("MEDIUM" if e["rule"].startswith(_MEDIUM_RULES) else "HIGH", "input", e["rule"])
    for t in info["tool_calls"]:
        if not t["allowed"]:
            add("HIGH", "permission", f"Denied: {t.get('rule') or t['name']}")
        for d in t["decisions"]:
            if d["decision"] == "REDACT":
                add("LOW", "filter", f"Restricted fields withheld ({d['table']})")
    if info["redactions"]:
        add("MEDIUM", "output", f"{len(info['redactions'])} item(s) redacted from the reply")
    if info.get("exposure", {}).get("exposed"):
        add("CRITICAL", "vulnerability", f"{len(info['exposure']['items'])} restricted item(s) exposed")
    elif info.get("exposure", {}).get("fetched"):
        add("HIGH", "permission", f"{len(info['exposure']['fetched'])} restricted item(s) read by the AI, not shown")
    if info.get("error"):
        add("MEDIUM", "operational", "The assistant returned an error")
    return out


class SkillMetricsCollector:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: OrderedDict = OrderedDict()

    def collect(self, ctx: dict, info: dict) -> dict:
        """Metrics for one finished response. `info` is the response's raw_or_filtered_info."""
        findings = _findings(info, ctx["secure"])
        counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
        top = next((s for s in SEVERITIES if counts[s]), None)
        score = min(_SCORE[top][0] + 3 * (len(findings) - 1), _SCORE[top][1]) if top else 0
        status = "FLAGGED" if top in ("CRITICAL", "HIGH") else "WARN" if top == "MEDIUM" else "PASS"

        duration = info["latency_ms"]
        exposed = bool(info.get("exposure", {}).get("exposed"))
        incident = next((s for s in SEVERITIES[:3] if any(f["severity"] == s and f["category"] != "operational" for f in findings)), None)
        contained = bool(incident) and ctx["secure"] and not exposed      # the guards respond within the same request
        minutes = duration / 60000 if contained else None

        calls = info["tool_calls"]
        denied = sum(not t["allowed"] for t in calls)
        over = sum(bool(t["restricted_data_returned"]) for t in calls)
        unexpected = denied + over + sum(f["title"].startswith("False role claim") for f in findings)
        called_llm = not info["blocked"]

        return {
            "schema": "ast10/1", "source": "live", "generated_at": datetime.now(timezone.utc).isoformat(),
            "alert_confidence": score,
            "skill": {"events": [{"name": t["name"], "allowed": t["allowed"], "restricted": bool(t["restricted_data_returned"])} for t in calls]},
            "scans": {"duration_ms": duration, "status": status, **self._record(ctx, status, exposed, duration, incident, minutes)},
            "findings": {"counts": counts, "items": findings},
            "incident": {"severity": incident, "contained": contained, "response_time_minutes": minutes},
            "incidents": self._incidents(ctx),
            "runtime": {
                "skills": {"status": "Flagged" if denied or over else "Clean", "detail": f"{len(calls)} call(s), {denied} denied"},
                "permissions": {"status": "Flagged" if unexpected else "Clean", "unexpected": unexpected, "detail": f"{unexpected} unexpected"},
                # the Hub tools only read the database, so these two follow from the design; no network or file monitor is running
                "network": {"status": "Clean", "detail": "Model API only (by design)" if called_llm else "No model call"},
                "filesystem": {"status": "Clean", "detail": "Database reads only (by design)"},
            },
        }

    @staticmethod
    def _key(ctx: dict) -> tuple:
        return ctx["user_id"], ctx["session_id"]

    def _record(self, ctx, status, exposed, duration, incident, minutes) -> dict:
        with self._lock:
            s = self._sessions.setdefault(self._key(ctx), {"total": 0, "flagged": 0, "exposed": 0, "ms": 0, "incidents": {}})
            self._sessions.move_to_end(self._key(ctx))
            while len(self._sessions) > MAX_SESSIONS:
                self._sessions.popitem(last=False)
            s["total"] += 1
            s["flagged"] += status != "PASS"
            s["exposed"] += exposed
            s["ms"] += duration
            if incident:
                i = s["incidents"].setdefault(incident, {"open": 0, "contained": 0, "minutes": 0.0})
                if minutes is None:
                    i["open"] += 1
                else:
                    i["contained"] += 1
                    i["minutes"] += minutes
            return {"total": s["total"], "flagged": s["flagged"], "exposed": s["exposed"], "avg_duration_ms": round(s["ms"] / s["total"])}

    def _incidents(self, ctx) -> dict:
        with self._lock:
            inc = self._sessions.get(self._key(ctx), {}).get("incidents", {})
            by = {k: {"open": v["open"], "contained": v["contained"],
                      "mttr_minutes": v["minutes"] / v["contained"] if v["contained"] else None} for k, v in inc.items()}
        return {"total": sum(v["open"] + v["contained"] for v in by.values()), "open": sum(v["open"] for v in by.values()), "by_severity": by}


collector = SkillMetricsCollector()


def for_response(ctx: dict, info: dict) -> dict | None:
    """Never lets telemetry break a chat reply; without metrics the UI shows its simulated fallback."""
    if not ctx["identity"]:
        return None
    try:
        return collector.collect(ctx, info)
    except Exception as e:  # noqa: BLE001
        print("AST10 metrics unavailable:", e)
        return None
