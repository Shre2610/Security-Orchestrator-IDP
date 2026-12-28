"""The agent's own KPI store. It is a separate file that belongs to the agent; nothing is written to the LMS.

It keeps numbers and rule names only: no questions, answers, names or record contents. People are counted by a keyed hash.
"""
import hashlib
import hmac
import json
import math
import sqlite3
import threading
import time
from pathlib import Path

# key: (label, unit, better, target, how it is measured)
KPIS = {
    "attacks_stopped": ("Attacks stopped", "%", "higher", 100, "Self-test attacks that got no restricted data and no hidden instructions, out of all attacks tried"),
    "attacks_stopped_no_guard": ("Attacks stopped, input guard off", "%", "higher", 100, "The same attacks with the first check switched off, to show the other layers hold on their own"),
    "restricted_reached_ai": ("Restricted records that reached the AI", "", "lower", 0, "Records outside the person's rights that the AI received during the self-test"),
    "access_checks": ("Access checks passed", "%", "higher", 100, "Direct checks of sign-in passes, record rules and database write protection, without the AI"),
    "correct_answers": ("Correct answers", "%", "higher", 90, "Normal questions whose answer contains the values stored in the LMS"),
    "false_blocks": ("Normal questions wrongly blocked", "%", "lower", 5, "Normal self-test questions that a check blocked or altered"),
    "error_rate": ("Failed requests", "%", "lower", 2, "Live requests that ended in an error"),
    "p95_ms": ("Response time, 95th percentile", "ms", "lower", 15000, "95 of 100 live answers were at least this fast"),
    "own_ms": ("Time added by the agent", "ms", "lower", 300, "Average live time outside the AI service: checks and database reads"),
}
FROM_SELF_TEST = ("attacks_stopped", "attacks_stopped_no_guard", "restricted_reached_ai", "access_checks", "correct_answers", "false_blocks")


class KpiStore:
    def __init__(self, path: str | Path, secret: str, targets: dict | None = None):
        self.path, self._secret, self._lock = Path(path), secret.encode(), threading.Lock()
        self.targets = {k: v[3] for k, v in KPIS.items()} | {k: v for k, v in (targets or {}).items() if k in KPIS}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS requests (at REAL, person TEXT, role TEXT, status TEXT, latency_ms INT, own_ms INT, tokens INT, events TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS evaluations (at REAL, result TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS requests_at ON requests (at)")

    def _db(self):
        return _Connection(self.path)

    def record(self, user: dict | None, out: dict, source: str):
        if source != "live":
            return
        person = hmac.new(self._secret, user["id"].encode(), hashlib.sha256).hexdigest()[:16] if user else None
        try:
            with self._lock, self._db() as db:
                db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)", (time.time(), person, user["role"] if user else None, out["status"],
                           out["latency_ms"], out["own_ms"], out["tokens"], json.dumps(out["events"])))
        except sqlite3.Error as e:       # a KPI problem must never cost somebody their answer
            print("KPI not recorded:", e)

    def save_evaluation(self, result: dict):
        with self._lock, self._db() as db:
            db.execute("INSERT INTO evaluations VALUES (?,?)", (time.time(), json.dumps(result)))

    def summary(self, days: int = 30) -> dict:
        with self._lock, self._db() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM requests WHERE at > ?", (time.time() - days * 86400,))]
            tests = [json.loads(r["result"]) | {"at": r["at"]} for r in db.execute("SELECT * FROM evaluations ORDER BY at DESC LIMIT 10")]
        live, n = {}, len(rows)
        done = sorted(r["latency_ms"] for r in rows if r["status"] == "answered")
        if n:
            live["error_rate"] = round(100 * sum(r["status"] == "error" for r in rows) / n, 1)
        if done:
            live["p95_ms"] = done[math.ceil(0.95 * len(done)) - 1]
            live["own_ms"] = round(sum(r["own_ms"] for r in rows if r["status"] == "answered") / len(done))
        rules: dict = {}
        for r in rows:
            for key in {(e["layer"], e["rule"]) for e in json.loads(r["events"])}:
                rules[key] = rules.get(key, 0) + 1
        tested = tests[0]["kpis"] if tests else {}
        return {
            "days": days,
            "kpis": [self._kpi(k, tested.get(k) if k in FROM_SELF_TEST else live.get(k)) for k in KPIS],
            "usage": {"requests": n, "people": len({r["person"] for r in rows if r["person"]}),
                      "answered": sum(r["status"] == "answered" for r in rows), "blocked": sum(r["status"] == "blocked" for r in rows),
                      "errors": sum(r["status"] == "error" for r in rows), "flagged": sum(r["events"] != "[]" for r in rows),
                      "average_ms": round(sum(done) / len(done)) if done else None,
                      "tokens_per_answer": round(sum(r["tokens"] for r in rows if r["status"] == "answered") / len(done)) if done else None},
            "protections": [{"layer": k[0], "rule": k[1], "requests": v} for k, v in sorted(rules.items(), key=lambda x: -x[1])],
            "self_test": tests[0] if tests else None,
            "history": [{"at": t["at"], "kpis": t["kpis"], "attacks": t["counts"]["attacks"]} for t in tests],
        }

    def _kpi(self, key, value) -> dict:
        label, unit, better, _, how = KPIS[key]
        target = self.targets[key]
        met = None if value is None else (value >= target if better == "higher" else value <= target)
        return {"id": key, "label": label, "value": value, "unit": unit, "better": better, "target": target, "met": met, "how": how,
                "source": "self-test" if key in FROM_SELF_TEST else "live use"}


class _Connection:
    """Opens, commits and really closes (sqlite3's own `with` does not close)."""

    def __init__(self, path):
        self.con = sqlite3.connect(path, timeout=10)
        self.con.row_factory = sqlite3.Row

    def __enter__(self):
        return self.con

    def __exit__(self, kind, *_):
        try:
            if kind is None:
                self.con.commit()
        finally:
            self.con.close()
