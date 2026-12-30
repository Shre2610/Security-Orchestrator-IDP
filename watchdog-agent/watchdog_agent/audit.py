"""Tamper-evident, hash-chained audit ledger for the standalone WatchDog agent.

Self-contained: no dependency on the education-security-project. Every record is one JSON line carrying a
monotonic `seq_no`, the previous line's `prev_hash`, and `entry_hash = HMAC-SHA256(key, canonical_json)`, keyed
from AGENT_SECRET. Deleting, editing, reordering or inserting any line breaks the chain, which `verify_chain()`
reports exactly. String fields are stripped of CR/LF and ANSI escapes and scrubbed of credentials before hashing.
The chain resumes from the last valid line on restart."""
import hashlib
import hmac
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

_lock = threading.Lock()
_state: dict = {}
GENESIS = "0" * 64
_HASH_FIELDS = ("seq_no", "prev_hash", "entry_hash")
_FALLBACK_KEY = hashlib.sha256(b"watchdog-agent-audit-ledger-v1-fallback").digest()


def ledger_path() -> Path:
    return Path(os.getenv("AUDIT_LOG", "data/security_audit.jsonl"))


def _key() -> bytes:
    secret = os.getenv("AUDIT_SECRET") or os.getenv("AGENT_SECRET") or ""
    if secret:
        return hashlib.sha256(b"audit-ledger-v1:" + secret.encode()).digest()
    return _FALLBACK_KEY


# ---------------------------------------------------------------- sanitising + credential scrub
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CTRL = re.compile(r"[\r\n\t\x00-\x08\x0b\x0c\x0e-\x1f]")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_KV_SECRET = re.compile(r"(?i)\b(bearer|token|authorization|api[\s_-]?key|secret|password|passwd|pwd)\b(\s*[:=]\s*|\s+)([^\s,;}'\"]+)")
_COOKIE = re.compile(r"(?i)\b([a-z0-9_-]*(?:session|csrf[_-]?token|auth))=([^;\s,'\"]+)")
_SECRET_ENVS = ("AUDIT_SECRET", "AGENT_SECRET", "LLM_API_KEY", "OPENROUTER_API_KEY", "SESSION_SECRET")
REDACTED = "[REDACTED]"


def _scrub(text: str) -> str:
    text = _ANSI.sub("", str(text))
    text = _CTRL.sub(" ", text)
    for name in _SECRET_ENVS:
        v = os.getenv(name)
        if v and len(v) >= 6:
            text = text.replace(v, REDACTED)
    text = _JWT.sub(REDACTED, text)
    text = _KV_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _COOKIE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    return text


def _clean(value):
    if isinstance(value, str):
        return _scrub(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _canonical(entry: dict) -> str:
    return json.dumps({k: v for k, v in entry.items() if k != "entry_hash"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _entry_hash(entry: dict) -> str:
    return hmac.new(_key(), _canonical(entry).encode("utf-8"), hashlib.sha256).hexdigest()


def _load(path: Path) -> dict:
    st = {"seq": -1, "prev": GENESIS}
    if path.exists():
        last = None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = line.strip()
        if last:
            try:
                row = json.loads(last)
                st = {"seq": int(row["seq_no"]), "prev": row["entry_hash"]}
            except (ValueError, KeyError):
                pass
    return st


def append(event: dict) -> dict:
    path = ledger_path()
    event = _clean(dict(event))
    with _lock:
        key = str(path)
        if key not in _state:
            _state[key] = _load(path)
        st = _state[key]
        entry = {k: v for k, v in event.items() if k not in _HASH_FIELDS}
        entry["seq_no"] = st["seq"] + 1
        entry["prev_hash"] = st["prev"]
        entry["entry_hash"] = _entry_hash(entry)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _state[key] = {"seq": entry["seq_no"], "prev": entry["entry_hash"]}
    return entry


def log_event(layer: str, rule: str, who: str, detail: str, action: str, **extra) -> dict:
    return append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "app": "watchdog", "layer": layer, "rule": rule, "action": action,
        "who": who, "detail": str(detail)[:300], **extra,
    })


def verify_chain(log_path=None) -> dict:
    path = Path(log_path) if log_path is not None else ledger_path()
    if not path.exists():
        return {"valid": True, "total_entries": 0, "first_broken_seq": None, "reason": "empty ledger"}
    prev, expected_seq, total = GENESIS, 0, 0
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines()):
        raw = raw.strip()
        if not raw:
            continue
        total += 1
        try:
            row = json.loads(raw)
        except ValueError:
            return {"valid": False, "total_entries": total, "first_broken_seq": expected_seq, "reason": f"line {lineno + 1} is not valid JSON"}
        if row.get("seq_no") != expected_seq:
            return {"valid": False, "total_entries": total, "first_broken_seq": expected_seq,
                    "reason": f"sequence break: expected seq_no {expected_seq}, found {row.get('seq_no')}"}
        if row.get("prev_hash") != prev:
            return {"valid": False, "total_entries": total, "first_broken_seq": expected_seq,
                    "reason": f"prev_hash mismatch at seq_no {expected_seq} (line reordered, inserted or deleted)"}
        if row.get("entry_hash") != _entry_hash(row):
            return {"valid": False, "total_entries": total, "first_broken_seq": expected_seq,
                    "reason": f"entry_hash mismatch at seq_no {expected_seq} (record was edited)"}
        prev, expected_seq = row["entry_hash"], expected_seq + 1
    return {"valid": True, "total_entries": total, "first_broken_seq": None, "reason": "chain intact"}


def _cli(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="verify-audit", description="Verify the WatchDog audit ledger hash chain.")
    p.add_argument("path", nargs="?", default=None)
    args = p.parse_args(argv)
    result = verify_chain(args.path)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(_cli())
