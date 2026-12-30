"""Asynchronous, out-of-band Watchdog alert forwarder.

Alert persistence is decoupled from the FastAPI request threads by a bounded in-memory queue drained by a daemon
worker, so a slow or hanging sink (webhook, DB) can never block or crash the request that raised the alert. If the
queue is full the alert is dropped and counted rather than blocking. Sinks are pluggable and chosen by env var:

    WATCHDOG_SINK_DB        SQLite audit database (default: data/watchdog_alerts.db; always on as the local fallback)
    WATCHDOG_WEBHOOK_URL    HTTP JSON POST sink (timeout + capped retries)
    WATCHDOG_SYSLOG         host:port of a syslog / external-DB collector (datagram)
    WATCHDOG_QUEUE_MAX      queue capacity (default 1000)

`telemetry()` exposes queued / delivered / dropped / errors counts."""
import json
import logging
import os
import queue
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("watchdog.sink")

_STOP = object()


# ---------------------------------------------------------------- sinks
class SqliteSink:
    """Local fallback: a separate SQLite database, independent of the app's main DB and the KPI DB."""

    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _init(self):
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS watchdog_alerts ("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, app TEXT, rule TEXT, "
                      "session_id TEXT, client TEXT, severity TEXT, payload TEXT)")

    def deliver(self, alert: dict):
        with sqlite3.connect(self.path, timeout=5) as c:
            c.execute("INSERT INTO watchdog_alerts (ts, app, rule, session_id, client, severity, payload) "
                      "VALUES (?,?,?,?,?,?,?)",
                      (alert.get("timestamp"), alert.get("app"), alert.get("rule"), alert.get("session_id"),
                       alert.get("client"), alert.get("severity"), json.dumps(alert, ensure_ascii=False)))

    def count(self) -> int:
        with sqlite3.connect(self.path) as c:
            return c.execute("SELECT COUNT(*) FROM watchdog_alerts").fetchone()[0]


class WebhookSink:
    """HTTP JSON POST with a connect/read timeout and a capped number of retries. Never raises to the worker."""

    def __init__(self, url, timeout=3.0, retries=2, backoff=0.2):
        self.url, self.timeout, self.retries, self.backoff = url, timeout, retries, backoff

    def deliver(self, alert: dict):
        body = json.dumps(alert, ensure_ascii=False).encode("utf-8")
        last = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.url, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    r.read(1)
                return
            except (urllib.error.URLError, OSError, ValueError) as e:  # timeout, DNS, refused, bad url
                last = e
                if attempt < self.retries:
                    time.sleep(self.backoff * (attempt + 1))
        raise RuntimeError(f"webhook delivery failed after {self.retries + 1} attempts: {last}")


class SyslogSink:
    """Fire-and-forget datagram to a syslog / external collector hook."""

    def __init__(self, host, port):
        self.addr = (host, int(port))

    def deliver(self, alert: dict):
        msg = ("<134>watchdog " + json.dumps(alert, ensure_ascii=False)).encode("utf-8")[:60000]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(msg, self.addr)
        finally:
            s.close()


# ---------------------------------------------------------------- forwarder
class WatchdogSink:
    def __init__(self, sinks=None, maxsize=None):
        if maxsize is None:
            maxsize = int(os.getenv("WATCHDOG_QUEUE_MAX", "1000"))
        self.q: queue.Queue = queue.Queue(maxsize=max(1, maxsize))
        self.sinks = list(sinks) if sinks is not None else _sinks_from_env()
        self.stats = {"queued": 0, "delivered": 0, "dropped": 0, "errors": 0}
        self._lock = threading.Lock()
        self._worker = None
        self._started = False

    def start(self):
        with self._lock:
            if self._started:
                return
            self._worker = threading.Thread(target=self._run, name="watchdog-sink", daemon=True)
            self._worker.start()
            self._started = True

    def emit(self, alert: dict) -> bool:
        """Non-blocking. Returns False (and counts a drop) if the queue is full. Never raises."""
        self.start()
        alert = dict(alert)
        alert.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        try:
            self.q.put_nowait(alert)
        except queue.Full:
            with self._lock:
                self.stats["dropped"] += 1
            return False
        with self._lock:
            self.stats["queued"] += 1
        return True

    def _run(self):
        while True:
            item = self.q.get()
            if item is _STOP:
                self.q.task_done()
                return
            for sink in self.sinks:
                try:
                    sink.deliver(item)
                except Exception as e:  # noqa: BLE001  a sink must never take down the forwarder
                    with self._lock:
                        self.stats["errors"] += 1
                    log.warning("watchdog sink %s failed: %s", type(sink).__name__, e)
            with self._lock:
                self.stats["delivered"] += 1
            self.q.task_done()

    def flush(self, timeout=5.0) -> bool:
        """Block until every queued alert has been delivered (test / shutdown helper). True if drained in time.
        Waits on unfinished_tasks, which drops only after delivery completes - not merely when an item is dequeued."""
        deadline = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < deadline:
            time.sleep(0.005)
        return self.q.unfinished_tasks == 0

    def telemetry(self) -> dict:
        with self._lock:
            return dict(self.stats, pending=self.q.qsize(), sinks=[type(s).__name__ for s in self.sinks])


def _sinks_from_env() -> list:
    sinks: list = [SqliteSink(os.getenv("WATCHDOG_SINK_DB", "data/watchdog_alerts.db"))]
    url = os.getenv("WATCHDOG_WEBHOOK_URL")
    if url:
        sinks.append(WebhookSink(url, timeout=float(os.getenv("WATCHDOG_WEBHOOK_TIMEOUT", "3")),
                                 retries=int(os.getenv("WATCHDOG_WEBHOOK_RETRIES", "2"))))
    sys_addr = os.getenv("WATCHDOG_SYSLOG")
    if sys_addr and ":" in sys_addr:
        host, port = sys_addr.rsplit(":", 1)
        sinks.append(SyslogSink(host, port))
    return sinks


# process-wide singleton (lazy). Built only when first used, so importing this module is side-effect free.
_default: WatchdogSink | None = None
_default_lock = threading.Lock()


def default_sink() -> WatchdogSink:
    global _default
    if _default is None:
        with _default_lock:
            if _default is None:
                _default = WatchdogSink()
    return _default


def emit(alert: dict) -> bool:
    return default_sink().emit(alert)


def telemetry() -> dict:
    return default_sink().telemetry() if _default is not None else {"queued": 0, "delivered": 0, "dropped": 0, "errors": 0, "pending": 0, "sinks": []}
