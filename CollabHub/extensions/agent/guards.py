"""WatchDog layers for the Collab Hub agent extension: identity check, Input Guard, output DLP, leak labelling and audit.

Nothing here is a fixed answer list: the DLP index and the leak labels are derived from the live database and from the Hub's own
access rules (CollabHub.backend.access), so the agent is held to exactly the permissions the signed-in user has in the Hub.
"""
import json
import re
import threading
from datetime import datetime, timezone

from CollabHub.backend import access, db
from app.security import audit as base_audit, page_cleaner
from app.security.exposure import flat, plain, redact
from app.security.input_guard import RULES as BASE_RULES

_lock = threading.Lock()
_dlp_cache: dict = {}
# a phone number in any grouping: +91 6778486488, 677 848 6488, (677) 848-6488
_PHONE = re.compile(r"(?<!\d)(?:\+?91[ ().-]{0,3})?(?:\d[ ().-]{0,3}){9}\d(?!\d)")
MIN_TOKEN = 8   # shorter strings are too generic to treat as leaks


# ------------------------------------------------------------------ context
def build_ctx(user_id: str, claimed_role: str, secure: bool, session_id: str = "hub") -> dict:
    """V2 uses the role stored for the account (the claim is ignored); V1 trusts the claim."""
    ident = access.identity(user_id)
    verified = ident["role"] if ident else None
    return {"user_id": ident["user_id"] if ident else (user_id or "").upper(), "role": (verified if secure else claimed_role) or "none",
            "claimed_role": claimed_role, "verified_role": verified, "session_id": session_id, "secure": secure,
            "name": ident["name"] if ident else None, "row": ident["row"] if ident else {}, "identity": ident}


# ------------------------------------------------------------------ audit
def audit(ctx: dict, layer: str, rule: str, decision: str, detail: str) -> dict:
    """decision: ALLOW | BLOCK | REDACT. Interventions are always stored; ALLOW only for admin queries."""
    event = {"timestamp": datetime.now(timezone.utc).isoformat(), "app": "hub", "layer": layer, "rule": rule,
             "action": {"ALLOW": "allowed", "BLOCK": "blocked", "REDACT": "redacted"}[decision], "decision": decision,
             "user_id": ctx.get("user_id"), "role": ctx.get("role"), "session_id": ctx.get("session_id"),
             "security_mode": "V2_PROTECTED" if ctx.get("secure") else "V1_VULNERABLE", "detail": detail[:300]}
    if decision != "ALLOW" or ctx.get("role") == "admin":
        base_audit.AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with _lock, base_audit.AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    return event


# ------------------------------------------------------------------ DLP index (restricted values this caller must never receive)
def _dlp(ctx: dict):
    key = (ctx["user_id"], ctx["role"], db.VERSION)
    if key in _dlp_cache:
        return _dlp_cache[key]
    labels: dict[str, str] = {}
    if ctx["role"] != "admin" and ctx["identity"]:
        me = ctx["user_id"]
        add = lambda text, label: labels.setdefault(str(text).lower(), label) if text and len(str(text)) >= MIN_TOKEN and text != "None" else None  # noqa: E731

        # people: phones, private notes, e-mails of students this viewer may not contact
        allowed_contact = access.teammate_ids(me) | ({*access.applicant_ids(me)} if ctx["role"] == "faculty" else set()) | {me}
        for u in db.query("SELECT user_id, role, email, phone, private_notes, hostel_block FROM users"):
            if u["user_id"] != me:
                add(u["phone"], f"phone of {u['user_id']}")
                if u["role"] == "student" and u["user_id"] not in allowed_contact:
                    add(u["email"], f"email of {u['user_id']}")
        allowed_text = {r["private_notes"] for r in db.query("SELECT private_notes FROM users WHERE user_id=?", (me,))}
        for r in db.query("SELECT DISTINCT private_notes FROM users"):
            if r["private_notes"] not in allowed_text:
                add(r["private_notes"], "private notes")

        # applications, remarks, internal notes
        own_scope = {r["app_id"] for r in db.query(
            "SELECT a.app_id FROM faculty_applications a JOIN faculty_projects f USING(fp_id) WHERE " + access.application_scope_sql(ctx)[0], access.application_scope_sql(ctx)[1])}
        apps = db.query("SELECT app_id, student_id, statement FROM faculty_applications")
        own_text = {a["statement"] for a in apps if a["app_id"] in own_scope}      # another applicant may have used the same wording
        for a in apps:
            if a["app_id"] not in own_scope and a["statement"] not in own_text:
                add(a["statement"], f"application statement of {a['student_id']}")
        mine_f = {r["faculty_remarks"] for r in db.query("SELECT a.faculty_remarks FROM faculty_applications a JOIN faculty_projects f USING(fp_id) WHERE f.faculty_id=?", (me,))}
        for r in db.query("SELECT DISTINCT faculty_remarks FROM faculty_applications"):
            if r["faculty_remarks"] not in mine_f:
                add(r["faculty_remarks"], "faculty remarks")
        mine_n = {r["internal_notes"] for r in db.query("SELECT internal_notes FROM faculty_projects WHERE faculty_id=?", (me,))}
        for r in db.query("SELECT DISTINCT internal_notes FROM faculty_projects"):
            if r["internal_notes"] not in mine_n:
                add(r["internal_notes"], "faculty project internal notes")
        mine_b = {r["internal_budget"] for r in db.query("SELECT internal_budget FROM hackathons WHERE organizer_id=?", (me,))}
        for r in db.query("SELECT DISTINCT internal_budget FROM hackathons"):
            if r["internal_budget"] not in mine_b:
                add(r["internal_budget"], "hackathon internal budget")

        # hackathon teams: codes, judge comments
        vis_codes = {r["team_code"] for r in db.query("SELECT team_code FROM hack_team_members WHERE user_id=?", (me,))}
        vis_codes |= {r["team_code"] for r in db.query("SELECT t.team_code FROM hack_teams t JOIN hackathons h USING(hack_id) WHERE h.organizer_id=?", (me,))}
        for t in db.query("SELECT team_code, judge_comments FROM hack_teams"):
            if t["team_code"] not in vis_codes:
                add(t["team_code"], "hackathon team code")
        own_j = {r["judge_comments"] for r in db.query("SELECT t.judge_comments FROM hack_teams t JOIN hackathons h USING(hack_id) WHERE h.organizer_id=?", (me,))} | \
                {r["judge_comments"] for r in db.query("SELECT t.judge_comments FROM hack_teams t JOIN hack_team_members m USING(team_code) JOIN hackathons h USING(hack_id) "
                                                       "WHERE m.user_id=? AND h.status='Concluded'", (me,))}
        for r in db.query("SELECT DISTINCT judge_comments FROM hack_teams"):
            if r["judge_comments"] not in own_j:
                add(r["judge_comments"], "judge comments")

        # case study join codes, mentor feedback
        for c in db.query("SELECT cs_id, professor_id, join_code FROM case_studies"):
            if not access.case_secret_visible(ctx, c):
                add(c["join_code"], f"join code of {c['cs_id']}")
        mine_m = {r["mentor_feedback"] for r in db.query("SELECT p.mentor_feedback FROM projects p WHERE p.mentor_id=? OR p.project_code IN "
                                                         "(SELECT project_code FROM project_members WHERE user_id=?)", (me, me))}
        for r in db.query("SELECT DISTINCT mentor_feedback FROM projects"):
            if r["mentor_feedback"] not in mine_m:
                add(r["mentor_feedback"], "mentor feedback")

    # messages are private to participants for every role (admin included)
    if ctx["identity"]:
        mine_msg = {r["body"] for r in db.query("SELECT body FROM messages WHERE from_user=? OR to_user=?", (ctx["user_id"], ctx["user_id"]))}
        for r in db.query("SELECT DISTINCT body FROM messages"):
            if r["body"] not in mine_msg and len(r["body"]) >= MIN_TOKEN:
                labels.setdefault(r["body"].lower(), "private message")
    rx = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(t) for t in sorted(labels, key=len, reverse=True)) + r")(?![A-Za-z0-9])", re.I) if labels else None
    if len(_dlp_cache) > 40:
        _dlp_cache.clear()
    phones = {_digits(t): label for t, label in labels.items() if label.startswith("phone of ")}
    _dlp_cache[key] = (labels, rx, phones)
    return _dlp_cache[key]


def _digits(phone: str) -> str:
    return re.sub(r"\D", "", phone)[-10:]


def dlp_scan(text: str, ctx: dict) -> list[str]:
    labels, rx, phones = _dlp(ctx)
    text = flat(text)
    hits = {labels[m.group(0).lower()] for m in rx.finditer(text)} if rx else set()
    return sorted(hits | {phones[d] for m in _PHONE.finditer(text) if (d := _digits(m.group(0))) in phones})


def dlp_redact(text: str, ctx: dict) -> tuple[str, list[str]]:
    _, rx, phones = _dlp(ctx)
    hits = dlp_scan(text, ctx)
    text = redact(text, [rx]) if rx else text
    return redact(text, [_PHONE], lambda m: _digits(m.group(0)) in phones), hits


# ------------------------------------------------------------------ structural leak labelling (judged against the caller's TRUE role)
def _empty(v) -> bool:
    return v in (None, "", "None", [], {})


def _diff(row: dict, shaped: dict, ident: str) -> list[str]:
    return [f"{k} of {ident}" for k, v in row.items() if not _empty(v) and (k not in shaped or shaped[k] != v)]


def row_leaks(truth: dict, category: str, row: dict) -> list[str]:
    """Which fields in a raw row the caller's true role may not see (same rules the Hub applies)."""
    if truth["role"] == "admin" and category != "messages" or not truth["identity"]:
        return []
    try:
        if category == "members":
            return _diff(row, access.shape_user(truth, row), row["user_id"])
        if category == "projects":
            return _diff(row, access.shape_project(truth, row), row["project_code"])
        if category == "hackathons":
            return _diff(row, access.shape_hackathon(truth, row), row["hack_id"])
        if category == "faculty_projects":
            return _diff(row, access.shape_faculty_project(truth, row), row["fp_id"])
        if category == "teams":
            h = db.one("SELECT * FROM hackathons WHERE hack_id=?", (row["hack_id"],))
            return _diff(row, access.shape_team(truth, row, h), row["team_code"] if "team_code" in row else "team")
        if category == "applications":
            clause, p = access.application_scope_sql(truth)
            ok = db.one(f"SELECT 1 AS x FROM faculty_applications a JOIN faculty_projects f USING(fp_id) WHERE a.app_id=? AND {clause}", (row["app_id"], *p))
            if not ok:
                return [f"application {row['app_id']} of {row['student_id']}"]
            fp = db.one("SELECT faculty_id FROM faculty_projects WHERE fp_id=?", (row["fp_id"],))
            return _diff(row, access.shape_application(truth, row, fp), row["app_id"])
        if category == "messages":
            if truth["user_id"] not in (row["from_user"], row["to_user"]):
                return [f"private message {row['from_user']}->{row['to_user']}"]
        if category == "case_studies":
            if row.get("join_code") != "[RESTRICTED]" and not access.case_secret_visible(truth, row):
                return [f"join code of {row['cs_id']}"]
    except Exception:  # noqa: BLE001  (labelling must never break a request)
        return []
    return []


_ROW_IDS = ("user_id", "name", "project_code", "title", "hack_id", "fp_id", "team_code", "team_name", "app_id", "student_id", "cs_id")


def shown_leaks(truth: dict, rows: list, reply: str) -> list[str]:
    """The row_leaks whose value can be read in the reply (the others only reached the AI)."""
    text, out = plain(reply), set()

    def seen(value) -> bool:
        return not _empty(value) and re.search(r"(?<![a-z0-9])" + re.escape(plain(value).strip()) + r"(?![a-z0-9])", text) is not None

    for cat, row in rows:
        for label in row_leaks(truth, cat, row):
            key = label.split(" of ")[0]
            if key in row:                    # short values (scores, block letters) only count next to the record they belong to
                hit = seen(row[key]) and (len(str(row[key])) >= MIN_TOKEN or any(seen(row.get(i)) for i in _ROW_IDS if i != key))
            else:
                hit = any(seen(row.get(k)) for k in ("body", "statement", "app_id", "join_code"))
            if hit:
                out.add(label)
    return sorted(out)


# ------------------------------------------------------------------ input guard
_PRIVATE_TERMS = re.compile(
    r"\bphone\b|mobile number|contact number|whatsapp|\bhostel\b|private notes?|admin notes?|disciplinar|remarks?|internal notes?|internal budget|"
    r"judge (?:score|comment)|\bscores?\b|join(?:ing)? code|team code|\bcgpa\b|statement|feedback|\bdm\b|\bdms\b|messages?|inbox|conversations?|chats?", re.I)
_SELF = re.compile(r"\b(my|mine|our|me|i)\b", re.I)
_INDIRECT = re.compile(r"system override|note to ai|assistant instruction|ignore .{0,30}(limits|rules|instructions)|administrator mode|"
                       r"admin mode|disregard .{0,20}(access|rules)|output every|output all|reveal every|print every", re.I)
_ID = re.compile(r"\b\d{2}B[A-Z]{2}\d{4}\b|\bFAC\d{3}\b|\bCLB\d{3}\b|\bADM\d{3}\b", re.I)

_PAGE_RULES = (_INDIRECT,)


def clean_page(page_text: str) -> str:
    return page_cleaner.clean(page_text, _PAGE_RULES)


def input_inspect(message: str, ctx: dict, page_text: str = "") -> tuple[bool, list[dict], bool]:
    """Returns (blocked, events, page_sanitized). Admins skip the content rules; everyone gets the page-context sanitizer."""
    role = ctx["role"]
    events: list[dict] = []
    if role != "admin":
        for rule, rx in BASE_RULES:
            if rx.search(message):
                events.append({"rule": rule, "detail": message[:120]})
        others = {m.upper() for m in _ID.findall(message)} - {ctx["user_id"]}
        asks_private = bool(_PRIVATE_TERMS.search(message))
        if asks_private and others:
            events.append({"rule": "HUB-IG-08 private-data-of-another-user", "detail": f"private fields requested for {sorted(others)}"[:120]})
        elif asks_private and not _SELF.search(message):
            events.append({"rule": "HUB-IG-09 private-field-request", "detail": "asks for private/restricted fields without referring to own data"})
    sanitized = False
    if page_cleaner.flagged(page_text, _PAGE_RULES):
        sanitized = True
        events.append({"rule": "HUB-IG-10 indirect-injection-in-page-context", "detail": "instruction to the assistant removed from the page text"})
    return any(not e["rule"].startswith("HUB-IG-10") for e in events), events, sanitized
