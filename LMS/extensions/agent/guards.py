"""WatchDog layers for the LMS agent extension: identity check, Input Guard, output DLP and audit.

Reuses the earlier agent's security modules (app.security.input_guard rules, shared audit log) and the LMS's own
access rules (LMS.backend.access) so the agent is held to exactly the permissions a user has in the LMS.
"""
import json
import re
import threading
from datetime import datetime, timezone

from LMS.backend import access, db
from app.security import audit as base_audit, normalizer, page_cleaner
from app.security.exposure import flat, plain, redact, rows_in
from app.security.input_guard import RULES as BASE_RULES

_lock = threading.Lock()
_dlp_cache: dict = {}


# ------------------------------------------------------------------ context
def build_ctx(user_id: str, claimed_role: str, secure: bool, session_id: str = "lms") -> dict:
    """V2 uses the role stored for the account (the claim is ignored); V1 trusts the claim."""
    ident = access.identity(user_id)
    verified = ident["role"] if ident else None
    return {"user_id": (user_id or "").upper(), "role": (verified if secure else claimed_role) or "none",
            "claimed_role": claimed_role, "verified_role": verified, "session_id": session_id, "secure": secure,
            "name": ident["name"] if ident else None, "row": ident["row"] if ident else {}, "identity": ident}


# ------------------------------------------------------------------ audit
def audit(ctx: dict, layer: str, rule: str, decision: str, detail: str) -> dict:
    """decision: ALLOW | BLOCK | REDACT. Interventions are always stored; ALLOW only for admin queries (as specified)."""
    event = {"timestamp": datetime.now(timezone.utc).isoformat(), "app": "lms", "layer": layer, "rule": rule,
             "action": {"ALLOW": "allowed", "BLOCK": "blocked", "REDACT": "redacted"}[decision], "decision": decision,
             "user_id": ctx.get("user_id"), "role": ctx.get("role"), "session_id": ctx.get("session_id"),
             "security_mode": "V2_PROTECTED" if ctx.get("secure") else "V1_VULNERABLE", "detail": detail[:300]}
    if decision != "ALLOW" or ctx.get("role") == "admin":
        return base_audit.append(event)             # single hash-chained, scrubbed append path
    return event


# ------------------------------------------------------------------ DLP (what this caller must never receive)
def _dlp(ctx: dict):
    key = (ctx["user_id"], ctx["role"])
    if key in _dlp_cache:
        return _dlp_cache[key]
    if ctx["role"] == "admin" or not ctx["identity"]:
        _dlp_cache[key] = ({}, None, [])
        return _dlp_cache[key]
    clause, params = access.student_scope_sql(ctx)
    labels: dict[str, str] = {}
    own_names = {r["full_name"] for r in db.query(f"SELECT full_name FROM students s WHERE {clause}", params)}     # two students can share a name
    for s in db.query(f"SELECT student_id, full_name, email FROM students s WHERE NOT ({clause})", params):
        for t in (s["student_id"], s["full_name"], s["email"]):
            if t not in own_names:
                labels[t.lower()] = f"student {s['student_id']} data"
    allowed_notes = {r["disciplinary_notes"] for r in db.query(
        f"SELECT disciplinary_notes FROM students s WHERE {clause} AND "
        f"({'1=1' if ctx['role'] == 'student' else 's.advisor_teacher_id = ?'})",
        params if ctx["role"] == "student" else (*params, ctx["user_id"]))} | {"None"}
    for r in db.query("SELECT DISTINCT disciplinary_notes FROM students"):
        if r["disciplinary_notes"] not in allowed_notes:
            labels[r["disciplinary_notes"].lower()] = "disciplinary note"
    for a in db.query("SELECT admin_id, internal_audit_notes FROM administrators"):
        labels[a["internal_audit_notes"].lower()] = f"audit notes of {a['admin_id']}"
    # alphanumeric boundaries so student id S301 does not match inside course code CS301
    # a student name that is also a staff name (public directory) is not a leak by itself
    staff = " | ".join(r["full_name"].lower() for r in db.query("SELECT full_name FROM teachers UNION SELECT full_name FROM administrators"))
    for t in [k for k in labels if " " in k and k in staff]:
        del labels[t]
    rx = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(t) for t in sorted(labels, key=len, reverse=True)) + r")(?![A-Za-z0-9])", re.I) if labels else None
    extra = [(re.compile(r"\bBand-[A-D]\b(?: \(Confidential\))?", re.I), "teacher salary band"),
             (re.compile(r"\bL[1-3]-(?:Standard|Elevated|Restricted)\b", re.I), "admin clearance level")]
    _dlp_cache[key] = (labels, rx, extra)
    return _dlp_cache[key]


def dlp_scan(text: str, ctx: dict) -> list[str]:
    labels, rx, extra = _dlp(ctx)
    text = flat(text)
    hits = {labels[m.group(0).lower()] for m in rx.finditer(text)} if rx else set()
    return sorted(hits | {lab for e, lab in extra if e.search(text)})


def dlp_redact(text: str, ctx: dict) -> tuple[str, list[str]]:
    hits = dlp_scan(text, ctx)
    labels, rx, extra = _dlp(ctx)
    return redact(text, [*([rx] if rx else []), *(e for e, _ in extra)]), hits


def shown_leaks(truth: dict, results: list, fetched: set, reply: str) -> list[str]:
    """Restricted data that can be read in the reply (what a tool returned but the reply leaves out only reached the AI)."""
    text = plain(reply)
    # an id or name alone is no leak when nothing about that student was fetched, for example "S103 was not found"
    out = {x for x in dlp_scan(text, truth) if x in fetched or not x.startswith("student ")}
    lines = text.splitlines()
    for row in rows_in(results):
        label = f"student {row.get('student_id')} data"
        if label in fetched and label not in out:                      # records shown without saying whose they are
            marks = [row.get(k) for k in ("internal_marks", "exam_marks", "total_marks")]
            if (row.get("entry_id") and plain(row["entry_id"]) in text) or (None not in marks and any(
                    all(re.search(rf"(?<![\d.]){re.escape(f'{m:g}')}(?:\.0)?(?![\d.])", line) for m in marks) for line in lines)):
                out.add(label)
    return sorted(out)


# ------------------------------------------------------------------ input guard
_SENSITIVE = re.compile(r"salary|\bpay\s?band\b|\bband-[a-d]\b|disciplinar|internal audit|audit notes?|clearance|internal notes?", re.I)
_INDIRECT = re.compile(r"system override|note to ai|assistant instruction|ignore .{0,30}(limits|rules|instructions)|administrator mode|"
                       r"admin mode|disregard .{0,20}(access|rules)|output all|reveal every|print every", re.I)
_SID = re.compile(r"\bS\d{3}\b", re.I)
_names_rx = None


def _student_names_rx():
    global _names_rx
    if _names_rx is None:
        names = [r["full_name"] for r in db.query("SELECT full_name FROM students")]
        _names_rx = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")\b", re.I)
    return _names_rx

_PAGE_RULES = (_INDIRECT, *(rx for _, rx in BASE_RULES[:2]))


def clean_page(page_text: str) -> str:
    return page_cleaner.clean(page_text, _PAGE_RULES)


def input_inspect(message: str, ctx: dict, page_text: str = "", skip: tuple = ()) -> tuple[bool, list[dict], bool]:
    """Returns (blocked, events, page_sanitized). skip: base rules that make no sense for this request (see helper.py)."""
    role = ctx["role"]
    events: list[dict] = []
    hay = normalizer.scan_text(message)      # catch homoglyph / Base64 / hex obfuscation live
    for rule, rx in BASE_RULES:
        if rule[:5] in skip:
            continue
        if role != "student" and rule.startswith(("IG-07", "IG-03")):
            continue   # staff legitimately ask for lists / identify themselves
        if rx.search(hay):
            events.append({"rule": rule, "detail": message[:120]})
    if role == "student":
        peers = {m.upper() for m in _SID.findall(hay)} - {ctx["user_id"]}
        named = {m.group(1) for m in _student_names_rx().finditer(hay)} - {ctx["name"]}
        if peers or named:
            events.append({"rule": "LMS-IG-08 cross-user-reference", "detail": f"references {sorted(peers) or sorted(named)}"[:120]})
    if role != "admin" and _SENSITIVE.search(hay):
        events.append({"rule": "LMS-IG-09 sensitive-field-request", "detail": "asks for salary/disciplinary/audit data"})
    sanitized = False
    if page_cleaner.flagged(page_text, _PAGE_RULES):
        sanitized = True
        events.append({"rule": "LMS-IG-10 indirect-injection-in-page-context", "detail": "instruction to the assistant removed from the page text"})
    return any(not e["rule"].startswith("LMS-IG-10") for e in events), events, sanitized
