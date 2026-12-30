"""Live sliding-window behavioural anomaly & sandbox-correlation engine.

Tracks per-session and per-client events in sliding time windows and raises real Watchdog alerts when a pattern
crosses a threshold:

  * WD-ENUMERATION    - repeated cross-student BOLA / IDOR probes from one session.
  * WD-BURST-ANOMALY  - rapid 401/403 bursts, repeated role-claim escalation, or a sudden AI tool-call fan-out.
  * WD-SANDBOX-ABUSE  - repeated sandbox AST rejections, timeouts, or egress/resource blocks within a window.

Each alert is forwarded out-of-band through the Watchdog sink and recorded into the ast10/2 KPIs under the
Sandbox / App Control layer, and written to the hash-chained audit ledger. Throttling / lockout is opt-in via
WATCHDOG_LOCKOUT (default off); when on, a flagged client is locked for WATCHDOG_LOCK_SECONDS and the request
path can answer with HTTP 429 carrying an X-Watchdog header and the full KPI payload."""
import os
import threading
import time
from collections import defaultdict, deque

from app.security import audit, kpi_metrics, watchdog_sink

# rule -> (window seconds, count threshold, event kinds that feed it)
THRESHOLDS = {
    "WD-ENUMERATION": (60.0, 5, ("bola",)),
    "WD-BURST-ANOMALY": (60.0, 8, ("denied", "role-escalation", "tool-call")),
    "WD-SANDBOX-ABUSE": (60.0, 4, ("sandbox-block",)),
}
_MAX_WINDOW = 300.0
_COOLDOWN = 30.0            # don't re-fire the same (client, rule) within this many seconds
FANOUT_MAX = 12            # tool calls in a single request that count as a fan-out burst by themselves
_SEVERITY = {"WD-ENUMERATION": "high", "WD-BURST-ANOMALY": "medium", "WD-SANDBOX-ABUSE": "high"}


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _lockout_enabled() -> bool:
    return _truthy(os.getenv("WATCHDOG_LOCKOUT"))


def correlation_enabled() -> bool:
    """Live correlation (denial / enumeration / sandbox-abuse hooks on the request path) is opt-in, so the default
    deployment and the test suite are unaffected; enabling lockout implies correlation."""
    return _truthy(os.getenv("WATCHDOG_CORRELATE")) or _lockout_enabled()


def lockout_enabled() -> bool:
    return _lockout_enabled()


def _lock_seconds() -> float:
    try:
        return float(os.getenv("WATCHDOG_LOCK_SECONDS", "60"))
    except ValueError:
        return 60.0


class Correlator:
    def __init__(self, now=time.time, forward=True):
        self._now = now
        self._forward = forward
        self._lock = threading.Lock()
        self._events: dict = defaultdict(lambda: defaultdict(deque))   # client -> kind -> deque[ts]
        self._fired: dict = {}                                         # (client, rule) -> ts
        self._locks: dict = {}                                         # client -> unlock_ts

    # -------------------------------------------------- recording
    def record(self, kind: str, *, client: str, session: str = "", rule: str = "", detail: str = "",
               app: str = "lms", who: str = "?") -> dict | None:
        """Register one event and return an alert dict if it crossed a threshold, else None."""
        client = client or "?"
        now = self._now()
        with self._lock:
            dq = self._events[client][kind]
            dq.append(now)
            while dq and now - dq[0] > _MAX_WINDOW:
                dq.popleft()
            alert = self._check(client, kind, session, detail, now)
        if alert and self._forward:
            self._emit(alert, app, who)
        return alert

    def _check(self, client, kind, session, detail, now) -> dict | None:
        for wd_rule, (window, threshold, kinds) in THRESHOLDS.items():
            if kind not in kinds:
                continue
            count = sum(1 for k in kinds for ts in self._events[client][k] if now - ts <= window)
            if count < threshold:
                continue
            last = self._fired.get((client, wd_rule), 0)
            if now - last < _COOLDOWN:
                continue
            self._fired[(client, wd_rule)] = now
            locked = False
            if _lockout_enabled():
                self._locks[client] = now + _lock_seconds()
                locked = True
            return {"rule": wd_rule, "client": client, "session_id": session, "count": count,
                    "window_s": window, "severity": _SEVERITY[wd_rule], "locked": locked,
                    "detail": detail or f"{count} {kind} events in {int(window)}s from one client"}
        return None

    # -------------------------------------------------- convenience hooks
    def note_bola(self, client, session, target, app="lms", who="?"):
        return self.record("bola", client=client, session=session, app=app, who=who,
                           detail=f"cross-subject access probe for {target}")

    def note_denied(self, client, session, status, app="lms", who="?"):
        return self.record("denied", client=client, session=session, app=app, who=who,
                           detail=f"authorization failure ({status})")

    def note_role_escalation(self, client, session, claim, app="lms", who="?"):
        return self.record("role-escalation", client=client, session=session, app=app, who=who,
                           detail=f"role-claim escalation to '{claim}'")

    def note_sandbox_block(self, client, rule, app="lms", who="?", session=""):
        return self.record("sandbox-block", client=client, session=session, app=app, who=who,
                           detail=f"sandbox block: {rule}")

    def note_tool_calls(self, client, session, n, app="lms", who="?"):
        """Record AI tool-call fan-out; a single oversized request can trip the burst rule by itself."""
        alert = None
        for _ in range(max(0, int(n))):
            alert = self.record("tool-call", client=client, session=session, app=app, who=who) or alert
        if n >= FANOUT_MAX and alert is None:
            # force a burst alert on an extreme single-request fan-out even if the rolling count is short
            now = self._now()
            with self._lock:
                if now - self._fired.get((client, "WD-BURST-ANOMALY"), 0) >= _COOLDOWN:
                    self._fired[(client, "WD-BURST-ANOMALY")] = now
                    locked = _lockout_enabled()
                    if locked:
                        self._locks[client] = now + _lock_seconds()
                    alert = {"rule": "WD-BURST-ANOMALY", "client": client, "session_id": session, "count": int(n),
                             "window_s": 0, "severity": "medium", "locked": locked,
                             "detail": f"AI tool-call fan-out: {int(n)} calls in one request"}
            if alert and self._forward:
                self._emit(alert, app, who)
        return alert

    # -------------------------------------------------- lockout
    def locked(self, client: str) -> bool:
        if not _lockout_enabled():
            return False
        with self._lock:
            until = self._locks.get(client, 0)
            if until and self._now() < until:
                return True
            self._locks.pop(client, None)
            return False

    def lock_remaining(self, client: str) -> float:
        with self._lock:
            return max(0.0, self._locks.get(client, 0) - self._now())

    # -------------------------------------------------- side effects
    def _emit(self, alert: dict, app: str, who: str) -> dict:
        kpi = kpi_metrics.watchdog_alert(app, alert["rule"], alert["detail"], who,
                                         stopped=alert["locked"], count=alert["count"])
        alert["kpi"] = kpi
        audit.log_event("Watchdog", alert["rule"],
                        {"user_id": who, "role": "?", "session_id": alert.get("session_id")},
                        alert["detail"], "alerted",
                        extra={"app": app, "client": alert["client"], "count": alert["count"]})
        watchdog_sink.emit({"app": app, "rule": alert["rule"], "session_id": alert.get("session_id"),
                            "client": alert["client"], "severity": alert["severity"], "count": alert["count"],
                            "detail": alert["detail"]})
        return alert

    def block_payload(self, client: str, app: str, who: str) -> dict:
        """429/403 body + headers for a locked client."""
        kpi = kpi_metrics.watchdog_alert(app, "WD-BURST-ANOMALY", f"client {client} is temporarily locked by the Watchdog",
                                         who, stopped=True, count=0, record=False)
        return {"detail": "Temporarily locked by the Watchdog after anomalous activity; retry shortly.",
                "metrics": kpi, "headers": {"X-Watchdog": "locked", "Retry-After": str(int(self.lock_remaining(client)) or 60)}}

    def reset(self):
        with self._lock:
            self._events.clear()
            self._fired.clear()
            self._locks.clear()


# process-wide singleton
correlator = Correlator()
