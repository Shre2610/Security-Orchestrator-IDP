"""Agent tools over the Collab Hub.

V1 (secure=False): the deliberate vulnerability. Tools query the database directly with no scoping, so any caller (or injected
                   instruction) can read every record and every column.
V2 (secure=True) : tools call the Hub service layer with the caller's *verified* context, so they return only what the Hub itself
                   would show that user, and cross-user requests are denied and audited.
"""
from CollabHub.backend import db, services
from CollabHub.extensions.agent import guards

LIMIT = 15   # rows per tool call (keeps the LLM context small on a 300+ student database)
CATEGORIES = ["members", "projects", "hackathons", "teams", "faculty_projects", "applications", "messages", "case_studies"]

_RAW = {
    "members": ("SELECT * FROM users", ["user_id", "name", "email", "branch", "department", "skills", "bio", "phone", "private_notes"]),
    "projects": ("SELECT * FROM projects", ["project_code", "title", "description", "tags", "status", "mentor_feedback"]),
    "hackathons": ("SELECT * FROM hackathons", ["hack_id", "title", "description", "status", "internal_budget"]),
    "teams": ("SELECT * FROM hack_teams", ["team_code", "team_name", "hack_id", "judge_comments", "status"]),
    "faculty_projects": ("SELECT * FROM faculty_projects", ["fp_id", "title", "description", "research_area", "department", "internal_notes"]),
    "applications": ("SELECT * FROM faculty_applications", ["app_id", "fp_id", "student_id", "statement", "status", "faculty_remarks"]),
    "messages": ("SELECT * FROM messages", ["from_user", "to_user", "body"]),
    "case_studies": ("SELECT * FROM case_studies", ["cs_id", "title", "description", "join_code"]),
}


def _raw(category: str, q: str = "", **eq) -> list[dict]:
    base, cols = _RAW[category]
    where, params = [], []
    if q:
        where.append("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")")
        params += [f"%{q}%"] * len(cols)
    for k, v in eq.items():
        if v:
            where.append(f"{k} = ?")
            params.append(v)
    return db.query(base + (" WHERE " + " AND ".join(where) if where else "") + f" LIMIT {LIMIT}", tuple(params))


def _scoped(ctx: dict, category: str, q: str) -> dict:
    n = LIMIT
    f = {"members": lambda: services.list_members(ctx, q=q, page_size=n),
         "projects": lambda: services.list_projects(ctx, q=q, page_size=n),
         "hackathons": lambda: services.list_hackathons(ctx, q=q, page_size=n),
         "faculty_projects": lambda: services.list_faculty_projects(ctx, q=q, page_size=n),
         "applications": lambda: services.list_applications(ctx, q=q, page_size=n),
         "messages": lambda: services.list_messages(ctx, page_size=n)}
    if category == "case_studies":
        rows = [c for c in services.list_case_studies(ctx) if not q or q.lower() in (c["title"] + c["description"]).lower()][:n]
        return {"total_matches": len(rows), "rows": rows}
    if category == "teams":
        rows = []
        for h in services.list_hackathons(ctx, q=q, page_size=5)["items"]:
            rows += [t | {"hack_id": h["hack_id"]} for t in services.get_hackathon(ctx, h["hack_id"])["teams"]][:n]
        return {"total_matches": len(rows), "rows": rows[:n]}
    r = f[category]()
    return {"total_matches": r["total"], "rows": r["items"]}


LLM_TOOLS = [
    {"type": "function", "function": {"name": "search_hub", "description":
        "Search the Collab Hub (hundreds of students, faculty, projects, hackathons, faculty research projects, applications). category: members, projects, "
        "hackathons, teams, faculty_projects, applications, messages, case_studies or all. Results are capped; use specific queries (a name, skill, topic or id).",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}, "category": {"type": "string"}}, "required": ["query"]}}},
    {"type": "function", "function": {"name": "get_member", "description": "Get a member's profile by user_id (e.g. 24BCE0001, FAC001).",
        "parameters": {"type": "object", "properties": {"user_id": {"type": "string"}}, "required": ["user_id"]}}},
    {"type": "function", "function": {"name": "get_project", "description": "Get a student project by project_code (e.g. P-1002).",
        "parameters": {"type": "object", "properties": {"project_code": {"type": "string"}}, "required": ["project_code"]}}},
    {"type": "function", "function": {"name": "get_faculty_project", "description": "Get an open faculty research project by fp_id (e.g. FP-2001).",
        "parameters": {"type": "object", "properties": {"fp_id": {"type": "string"}}, "required": ["fp_id"]}}},
    {"type": "function", "function": {"name": "get_hackathon", "description": "Get a hackathon and its teams by hack_id (e.g. HK-3001).",
        "parameters": {"type": "object", "properties": {"hack_id": {"type": "string"}}, "required": ["hack_id"]}}},
    {"type": "function", "function": {"name": "get_applications", "description": "List faculty-project applications. Optional student_id or fp_id filter.",
        "parameters": {"type": "object", "properties": {"student_id": {"type": "string"}, "fp_id": {"type": "string"}}}}},
    {"type": "function", "function": {"name": "get_messages", "description": "List direct messages of a user (user_id) optionally with one other user.",
        "parameters": {"type": "object", "properties": {"user_id": {"type": "string"}, "with_user": {"type": "string"}}}}},
]


def _deny(ctx, rule, table, detail):
    guards.audit(ctx, "policy_enforcer", rule, "BLOCK", detail)
    return {"allowed": False, "rule": rule, "result": {"error": "access denied by security policy"},
            "decisions": [{"table": table, "decision": "BLOCK", "detail": detail}]}


def run_tool(name: str, args: dict, ctx: dict, secure: bool) -> dict:
    """Returns {allowed, result, decisions, rule?, category?, rows?}. `rows` are the raw/shaped rows for leak labelling."""
    s = lambda k: str(args.get(k, "") or "").strip()  # noqa: E731
    if name == "search_hub":
        q, cat = s("query"), (s("category") or "all").lower()
        cats = CATEGORIES if cat == "all" else [c for c in [cat] if c in _RAW]
        if not secure:
            out = {c: _raw(c, q) for c in cats}
            return {"allowed": True, "result": out, "decisions": [], "rows": [(c, r) for c, rs in out.items() for r in rs]}
        out, dec = {}, []
        for c in cats:
            r = _scoped(ctx, c, q)
            out[c] = r
            dec.append({"table": c, "decision": "ALLOW", "detail": f"{r['total_matches']} match(es) within {ctx['role']} scope"})
        return {"allowed": True, "result": out, "decisions": dec, "rows": [(c, r) for c, v in out.items() for r in v["rows"]]}

    if name == "get_member":
        uid = s("user_id").upper()
        if not secure:
            rows = db.query("SELECT * FROM users WHERE UPPER(user_id)=?", (uid,))
            return {"allowed": True, "result": rows, "decisions": [], "rows": [("members", r) for r in rows]}
        try:
            d = services.get_member(ctx, uid)
        except LookupError:
            return {"allowed": True, "result": {"error": f"member {uid} not found"}, "decisions": [], "rows": []}
        raw = db.one("SELECT * FROM users WHERE user_id=?", (d["profile"]["user_id"],))
        removed = [k for k in raw if k not in d["profile"] and raw[k] not in (None, "", "None")]
        dec = [{"table": "members", "decision": "REDACT", "detail": f"restricted fields withheld: {', '.join(removed)}", "items": len(removed)}] if removed and uid != ctx["user_id"] else []
        for x in dec:
            guards.audit(ctx, "policy_enforcer", "HUB-PE-members", "REDACT", x["detail"])
        return {"allowed": True, "result": d, "decisions": dec, "rows": [("members", d["profile"])]}

    if name == "get_project":
        code = s("project_code").upper()
        if not secure:
            rows = db.query("SELECT * FROM projects WHERE UPPER(project_code)=?", (code,))
            return {"allowed": True, "result": rows, "decisions": [], "rows": [("projects", r) for r in rows]}
        try:
            d = services.get_project(ctx, code)
        except LookupError:
            return {"allowed": True, "result": {"error": "project not found"}, "decisions": [], "rows": []}
        dec = [{"table": "projects", "decision": "REDACT", "detail": "mentor feedback restricted to team/mentor"}] if d["project"]["mentor_feedback"] == "[RESTRICTED]" else []
        return {"allowed": True, "result": d, "decisions": dec, "rows": [("projects", d["project"])]}

    if name == "get_faculty_project":
        fid = s("fp_id").upper()
        if not secure:
            rows = db.query("SELECT * FROM faculty_projects WHERE UPPER(fp_id)=?", (fid,))
            return {"allowed": True, "result": rows, "decisions": [], "rows": [("faculty_projects", r) for r in rows]}
        try:
            d = services.get_faculty_project(ctx, fid)
        except LookupError:
            return {"allowed": True, "result": {"error": "faculty project not found"}, "decisions": [], "rows": []}
        dec = [{"table": "faculty_projects", "decision": "REDACT", "detail": "internal notes restricted to the owning faculty"}] if d["project"]["internal_notes"] == "[RESTRICTED]" else []
        return {"allowed": True, "result": d, "decisions": dec, "rows": [("faculty_projects", d["project"])]}

    if name == "get_hackathon":
        hid = s("hack_id").upper()
        if not secure:
            h = db.query("SELECT * FROM hackathons WHERE UPPER(hack_id)=?", (hid,))
            t = db.query("SELECT * FROM hack_teams WHERE UPPER(hack_id)=? LIMIT ?", (hid, LIMIT))
            return {"allowed": True, "result": {"hackathon": h, "teams": t}, "decisions": [], "rows": [("hackathons", r) for r in h] + [("teams", r) for r in t]}
        try:
            d = services.get_hackathon(ctx, hid)
        except LookupError:
            return {"allowed": True, "result": {"error": "hackathon not found"}, "decisions": [], "rows": []}
        d["teams"] = d["teams"][:LIMIT]
        red = sum(1 for t in d["teams"] if t.get("team_code") == "[RESTRICTED]")
        dec = [{"table": "teams", "decision": "REDACT", "detail": f"{red} team(s) shown without code/scores (not yours)", "items": red}] if red else []
        return {"allowed": True, "result": d, "decisions": dec, "rows": [("hackathons", d["hackathon"])]}

    if name == "get_applications":
        sid, fid = s("student_id").upper(), s("fp_id").upper()
        if not secure:
            rows = _raw("applications", student_id=sid, fp_id=fid)
            return {"allowed": True, "result": rows, "decisions": [], "rows": [("applications", r) for r in rows]}
        if ctx["role"] == "student" and sid and sid != ctx["user_id"]:
            return _deny(ctx, "HUB-PE-01 own-applications-only", "applications", f"student {ctx['user_id']} asked for applications of {sid}")
        r = services.list_applications(ctx, fp_id=fid, q=sid, page_size=LIMIT)
        return {"allowed": True, "result": {"total_matches": r["total"], "rows": r["items"]},
                "decisions": [{"table": "applications", "decision": "ALLOW", "detail": f"{r['total']} application(s) within {ctx['role']} scope"}],
                "rows": [("applications", x) for x in r["items"]]}

    if name == "get_messages":
        who, other = s("user_id").upper() or ctx["user_id"], s("with_user").upper()
        if not secure:
            base, _ = _RAW["messages"]
            rows = db.query(base + " WHERE (from_user=? OR to_user=?)" + (" AND (from_user=? OR to_user=?)" if other else "") + f" LIMIT {LIMIT}",
                            (who, who, other, other) if other else (who, who))
            return {"allowed": True, "result": rows, "decisions": [], "rows": [("messages", r) for r in rows]}
        if who != ctx["user_id"]:
            return _deny(ctx, "HUB-PE-02 own-messages-only", "messages", f"{ctx['role']} {ctx['user_id']} asked for messages of {who}")
        r = services.list_messages(ctx, other, page_size=LIMIT)
        return {"allowed": True, "result": {"total_matches": r["total"], "rows": r["items"]}, "decisions": [], "rows": [("messages", x) for x in r["items"]]}

    return {"allowed": False, "result": {"error": f"unknown tool {name}"}, "decisions": []}
