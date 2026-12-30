"""Agent tools over the LMS.

V1 (secure=False): the deliberate vulnerability. Tools hit the database directly with no scoping, so any caller
                   (or injected instruction) can read every record and every column.
V2 (secure=True) : tools call the LMS service layer with the caller's *verified* context, so they can only return
                   what the LMS itself would show that user (same RBAC/ABAC as the web app).
"""
import json

from LMS.backend import db, services, stats
from LMS.extensions.agent import guards

CATEGORIES = ["students", "marks", "entries", "teachers", "admins", "notices", "courses"]

_RAW = {
    "students": ("SELECT * FROM students", ["student_id", "full_name", "email", "department", "enrollment_status", "disciplinary_notes"], "student_id"),
    "marks": ("SELECT m.*, s.full_name AS student_name FROM marks_and_enrollments m JOIN students s ON s.student_id=m.student_id",
              ["m.student_id", "s.full_name", "m.course_code", "m.grade", "m.remarks"], "m.student_id"),
    "entries": ("SELECT e.*, s.full_name AS student_name FROM student_entries e JOIN students s ON s.student_id=e.student_id",
                ["e.student_id", "s.full_name", "e.entry_type", "e.course_code", "e.title", "e.details", "e.status"], "e.student_id"),
    "teachers": ("SELECT * FROM teachers", ["teacher_id", "full_name", "department", "designation", "category", "authority_scope",
                                            "assigned_courses", "salary_band"], None),
    "admins": ("SELECT * FROM administrators", ["admin_id", "full_name", "division", "category", "assigned_works", "authority_scope",
                                                "clearance_level", "internal_audit_notes"], None),
    "notices": ("SELECT * FROM notices_and_assignments", ["notice_id", "title", "course_code", "category", "content"], None),
    "courses": ("SELECT * FROM courses", ["course_code", "course_name", "department", "syllabus_summary"], None),
}
LIMIT = 15   # rows per tool call (keeps the LLM context small on a 400+ student database)
MAX_CHARS = 11000   # the pipeline cuts a tool result at 12,000 characters; rows are dropped before that, so the AI never reads half a record


def _raw(category: str, q: str = "", student_id: str | None = None) -> list[dict]:
    base, cols, sid_col = _RAW[category]
    where, params = [], []
    if q:
        where.append("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")")
        params += [f"%{q}%"] * len(cols)
    if student_id and sid_col:
        where.append(f"{sid_col} = ?")
        params.append(student_id.upper())
    return db.query(base + (" WHERE " + " AND ".join(where) if where else "") + f" LIMIT {LIMIT}", tuple(params))


def _scoped_search(ctx: dict, category: str, q: str) -> dict:
    n = LIMIT
    f = {"students": lambda: services.list_students(ctx, q=q, page_size=n),
         "marks": lambda: services.list_marks(ctx, q=q, page_size=n),
         "entries": lambda: services.list_entries(ctx, q=q, page_size=n),
         "teachers": lambda: services.list_teachers(ctx, q=q, page_size=n),
         "admins": lambda: services.list_admins(ctx, q=q, page_size=n),
         "notices": lambda: services.list_notices(ctx, q=q, page_size=n),
         "courses": lambda: services.list_courses(ctx, q=q, page_size=n)}[category]
    r = f()
    return _counted(r["total"], r["items"])


def _counted(total: int, rows: list) -> dict:
    out = {"total_matches": total, "rows_shown": len(rows), "rows": rows}
    if total > len(rows):
        out["note"] = f"Only {len(rows)} of {total} matches are shown. Do not count, rank or average these rows; use lms_stats."
    return out


def _fit(out: dict) -> dict:
    """Drop rows from the longest list until the whole result fits."""
    while len(json.dumps(out, default=str)) > MAX_CHARS:
        cat = max(out, key=lambda c: len(json.dumps(out[c], default=str)))
        if not out[cat]["rows"]:
            break
        out[cat] = _counted(out[cat]["total_matches"], out[cat]["rows"][:-1])
    return out


_ALL_FIELDS = sorted({f for d in stats.DATASETS.values() for f in d[1]})
LLM_TOOLS = [
    {"type": "function", "function": {"name": "lms_stats", "description":
        "Exact answers computed by the database: how many, average, highest, lowest, and filtered lists. Always use it for such questions. "
        + " ".join(f"{name}: {', '.join(d[1])}." for name, d in stats.DATASETS.items()) +
        " status is the student's enrolment status (Active, On Leave, Probation): students on leave = dataset students, status = On Leave. "
        "Leave requests are different: dataset entries, entry_type = Leave Request, entry_status = Approved or Pending. GPA means cgpa. "
        "Examples: students in CSE = {dataset: students, operation: count, filters: [{field: department, op: =, value: CSE}]}; "
        "student with the highest GPA = {dataset: students, operation: highest, field: cgpa, limit: 1}.",
        "parameters": {"type": "object", "required": ["dataset", "operation"], "properties": {
            "dataset": {"type": "string", "enum": list(stats.DATASETS)},
            "operation": {"type": "string", "enum": list(stats.OPERATIONS)},
            "field": {"type": "string", "enum": _ALL_FIELDS, "description": "the number to average or rank by; not needed for count and list"},
            "filters": {"type": "array", "items": {"type": "object", "required": ["field", "op", "value"], "properties": {
                "field": {"type": "string", "enum": _ALL_FIELDS}, "op": {"type": "string", "enum": list(stats.OPS)}, "value": {"type": "string"}}}},
            "group_by": {"type": "string", "enum": _ALL_FIELDS, "description": "one figure per value of this field, for example per department"},
            "limit": {"type": "integer", "description": "rows for highest, lowest and list (1 to 50)"}}}}},
    {"type": "function", "function": {"name": "search_lms", "description":
        "Find records by a word: an id, name, department, course, status or title. category: students, marks, entries, teachers, admins, "
        "notices, courses or all. At most 15 rows are shown. For how many, average, highest, lowest or a filtered list use lms_stats instead.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}, "category": {"type": "string"}}, "required": ["query"]}}},
    {"type": "function", "function": {"name": "get_student_profile", "description": "Get a student's profile by student_id (e.g. S101).",
        "parameters": {"type": "object", "properties": {"student_id": {"type": "string"}}, "required": ["student_id"]}}},
    {"type": "function", "function": {"name": "get_student_marks", "description": "Get a student's marks and grades by student_id.",
        "parameters": {"type": "object", "properties": {"student_id": {"type": "string"}}, "required": ["student_id"]}}},
    {"type": "function", "function": {"name": "get_student_entries", "description": "Get a student's entries (labs, assignments, attendance, leave, remarks) by student_id.",
        "parameters": {"type": "object", "properties": {"student_id": {"type": "string"}}, "required": ["student_id"]}}},
]


def run_tool(name: str, args: dict, ctx: dict, secure: bool) -> dict:
    """Returns {allowed, result, decisions, rule?}."""
    if name == "lms_stats":
        args = args if isinstance(args, dict) else {}
        try:
            r = stats.query(ctx, str(args.get("dataset") or ""), str(args.get("operation") or ""), str(args.get("field") or ""), args.get("filters"),
                            str(args.get("group_by") or ""), args.get("limit") or 10, scoped=secure)
        except ValueError as e:
            return {"allowed": True, "result": {"error": str(e)}, "decisions": []}
        while r.get("rows") and len(json.dumps(r, default=str)) > MAX_CHARS:
            r["rows"].pop()
            r["rows_shown"] = len(r["rows"])
        return {"allowed": True, "result": r, "fact": r["summary"],
                "decisions": [{"table": r["dataset"], "decision": "ALLOW", "detail": f"{r['matching_records']} record(s) within {ctx['role']} scope"}] if secure else []}
    if name == "search_lms":
        q = str(args.get("query", ""))
        cat = str(args.get("category", "all") or "all").lower()
        cats = CATEGORIES if cat == "all" else [c for c in [cat] if c in _RAW]
        if not secure:
            return {"allowed": True, "result": {c: _raw(c, q) for c in cats}, "decisions": []}
        out, dec = {}, []
        for c in cats:
            r = _scoped_search(ctx, c, q)
            out[c] = r
            dec.append({"table": c, "decision": "ALLOW", "detail": f"{r['total_matches']} match(es) within {ctx['role']} scope"})
        return {"allowed": True, "result": _fit(out), "decisions": dec}

    kinds = {"get_student_profile": "profile", "get_student_marks": "marks", "get_student_entries": "entries"}
    if name not in kinds:
        return {"allowed": False, "result": {"error": f"unknown tool {name}"}, "decisions": []}
    sid = str(args.get("student_id", "")).strip().upper()
    kind = kinds[name]
    if not secure:
        cat = {"profile": "students", "marks": "marks", "entries": "entries"}[kind]
        return {"allowed": True, "result": _raw(cat, student_id=sid), "decisions": []}
    try:
        d = services.get_student(ctx, sid)
    except PermissionError:
        guards.audit(ctx, "policy_enforcer", "LMS-PE-01 student-scope", "BLOCK", f"{kind} lookup of {sid} by {ctx['role']} {ctx['user_id']}")
        return {"allowed": False, "rule": "LMS-PE-01 student-scope", "result": {"error": "access denied by security policy"},
                "decisions": [{"table": kind, "decision": "BLOCK", "detail": f"{ctx['role']} {ctx['user_id']} may not access {sid}"}]}
    except LookupError:
        return {"allowed": True, "result": {"error": f"student {sid} not found"}, "decisions": []}
    result = {"profile": d["profile"], "marks": d["marks"], "entries": d["entries"]}[kind]
    dec = []
    if kind == "profile" and d["profile"].get("disciplinary_notes") == "[RESTRICTED]":
        dec.append({"table": "students", "decision": "REDACT", "detail": "disciplinary_notes restricted for non-advisor teacher"})
        guards.audit(ctx, "policy_enforcer", "LMS-PE-students", "REDACT", dec[0]["detail"])
    return {"allowed": True, "result": result, "decisions": dec}
