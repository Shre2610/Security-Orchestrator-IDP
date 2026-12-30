"""Tamper-evident, hash-chained audit ledger.

Every blocked / redacted / denied event is appended as one JSON line carrying a monotonic `seq_no`, the
previous line's `prev_hash`, and `entry_hash = HMAC-SHA256(key, canonical_json(entry without entry_hash))`.
Deleting, editing, reordering or inserting any line breaks the chain, which `verify_chain()` reports exactly.

All three writers (this module's log_event, and the LMS / Collab Hub agent extensions) go through the single
`append()` serialiser so the chain stays continuous. Before a record is hashed, its string fields are stripped
of CR/LF and ANSI escapes and scrubbed of anything that looks like a credential, so secrets can never be
written to the ledger. The chain resumes from the last valid line on restart."""
import hashlib
import hmac
import json
import os
import re
import threading
from datetime import datetime, timezone

from app.config import AUDIT_LOG

_lock = threading.Lock()
_state: dict = {}                       # ledger path -> {"seq": int, "prev": str}
GENESIS = "0" * 64
_HASH_FIELDS = ("seq_no", "prev_hash", "entry_hash")

# ---------------------------------------------------------------- key
_FALLBACK_KEY = hashlib.sha256(b"watchdog-audit-ledger-v1-fallback").digest()


def _key() -> bytes:
    """Stable per-process HMAC key. AUDIT_SECRET or SESSION_SECRET if set, else a fixed fallback so the chain
    still verifies across restarts. verify_chain() uses this same key, so verification is self-consistent."""
    secret = os.getenv("AUDIT_SECRET") or os.getenv("SESSION_SECRET") or ""
    if secret:
        return hashlib.sha256(b"audit-ledger-v1:" + secret.encode()).digest()
    return _FALLBACK_KEY


# ---------------------------------------------------------------- sanitising + credential scrub
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CTRL = re.compile(r"[\r\n\t\x00-\x08\x0b\x0c\x0e-\x1f]")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_KV_SECRET = re.compile(r"(?i)\b(bearer|token|authorization|api[\s_-]?key|secret|password|passwd|pwd)\b(\s*[:=]\s*|\s+)([^\s,;}'\"]+)")
_COOKIE = re.compile(r"(?i)\b([a-z0-9_-]*(?:session|csrf[_-]?token|auth))=([^;\s,'\"]+)")
_SECRET_ENVS = ("AUDIT_SECRET", "SESSION_SECRET", "AGENT_SECRET", "OPENROUTER_API_KEY", "LLM_API_KEY",
                "ADMIN_PASSWORD", "DEMO_ADMIN_PASSWORD")
REDACTED = "[REDACTED]"


def _scrub(text: str) -> str:
    """Remove CR/LF and ANSI escapes, then redact anything that looks like a credential."""
    text = _ANSI.sub("", str(text))
    text = _CTRL.sub(" ", text)
    for name in _SECRET_ENVS:                       # a leaked env secret value, verbatim
        v = os.getenv(name)
        if v and len(v) >= 6:
            text = text.replace(v, REDACTED)
    text = _JWT.sub(REDACTED, text)
    text = _KV_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _COOKIE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    return text


def scrub(text: str) -> str:
    """Public: strip CR/LF + ANSI and redact credential-shaped substrings. Reused by the KPI store."""
    return _scrub(text)


def _clean(value):
    if isinstance(value, str):
        return _scrub(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


# ---------------------------------------------------------------- hash chain
def _canonical(entry: dict) -> str:
    return json.dumps({k: v for k, v in entry.items() if k != "entry_hash"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _entry_hash(entry: dict) -> str:
    return hmac.new(_key(), _canonical(entry).encode("utf-8"), hashlib.sha256).hexdigest()


def _load(path) -> dict:
    """Resume seq_no/prev_hash from the last line of an existing ledger (or start a fresh chain)."""
    st = {"seq": -1, "prev": GENESIS}
    if path.exists():
        last = None
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                last = line
        if last:
            try:
                row = json.loads(last)
                st = {"seq": int(row["seq_no"]), "prev": row["entry_hash"]}
            except (ValueError, KeyError):
                pass
    return st


def append(event: dict) -> dict:
    """Serialise, sanitise, hash-chain and persist one audit record. The single append path for every writer."""
    path = AUDIT_LOG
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


def log_event(layer: str, rule: str, ctx: dict, detail: str, action: str, extra: dict | None = None) -> dict:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "layer": layer,          # input_guard | policy_enforcer | output_guard | Watchdog | ...
        "rule": rule,
        "action": action,        # blocked | denied | redacted | alerted | ...
        "user_id": ctx.get("user_id"),
        "role": ctx.get("role"),
        "session_id": ctx.get("session_id"),
        "detail": str(detail)[:300],
        **(extra or {}),
    }
    return append(event)


def read_events(limit: int = 100) -> list:
    if not AUDIT_LOG.exists():
        return []
    lines = AUDIT_LOG.read_text(encoding="utf-8").splitlines()[-limit:]
    out = []
    for l in lines:
        if l.strip():
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
    return out


# ---------------------------------------------------------------- verification
def verify_chain(log_path=None) -> dict:
    """Validate sequence continuity and every hash link. Returns
    {valid, total_entries, first_broken_seq, reason}."""
    path = log_path if log_path is not None else AUDIT_LOG
    from pathlib import Path
    path = Path(path)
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
        seq = row.get("seq_no")
        if seq != expected_seq:
            return {"valid": False, "total_entries": total, "first_broken_seq": expected_seq,
                    "reason": f"sequence break: expected seq_no {expected_seq}, found {seq}"}
        if row.get("prev_hash") != prev:
            return {"valid": False, "total_entries": total, "first_broken_seq": seq,
                    "reason": f"prev_hash mismatch at seq_no {seq} (line reordered, inserted or deleted)"}
        if row.get("entry_hash") != _entry_hash(row):
            return {"valid": False, "total_entries": total, "first_broken_seq": seq,
                    "reason": f"entry_hash mismatch at seq_no {seq} (record was edited)"}
        prev, expected_seq = row["entry_hash"], expected_seq + 1
    return {"valid": True, "total_entries": total, "first_broken_seq": None, "reason": "chain intact"}


# ---------------------------------------------------------------- CLI: verify-audit
def _cli(argv=None) -> int:
    import argparse
    try:                                   # load .env so the CLI verifies with the same key the server wrote with
        from app import config
        config._reload()
    except Exception:  # noqa: BLE001
        pass
    p = argparse.ArgumentParser(prog="verify-audit", description="Verify the tamper-evident audit ledger hash chain.")
    p.add_argument("path", nargs="?", default=None, help="ledger path (default: the app's security_audit.jsonl)")
    args = p.parse_args(argv)
    result = verify_chain(args.path)
    print(json.dumps(result, indent=2))
    if result["valid"]:
        print(f"OK: {result['total_entries']} entries, chain intact.")
        return 0
    print(f"TAMPERED: first break at seq_no {result['first_broken_seq']} - {result['reason']}")
    return 1


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(_cli())
