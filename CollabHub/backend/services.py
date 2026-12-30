"""Collab Hub business logic. Every function takes the caller's context (from access.ctx_for) and applies the Hub's rules.
All SQL is parameterized; sort columns are whitelisted."""
from datetime import date

from CollabHub.backend import access, db

MAX_PAGE = 100


def _paged(sql_from, where, params, select, sort, order, page, size, sort_ok, default_sort) -> dict:
    page = max(1, int(page or 1))
    size = max(1, min(int(size or 20), MAX_PAGE))
    w = (" WHERE " + " AND ".join(where)) if where else ""
    col = sort if sort in sort_ok else default_sort
    direction = "DESC" if str(order).lower() == "desc" else "ASC"
    total = db.query(f"SELECT COUNT(*) AS n FROM {sql_from}{w}", tuple(params))[0]["n"]
    rows = db.query(f"SELECT {select} FROM {sql_from}{w} ORDER BY {col} {direction} LIMIT ? OFFSET ?", (*params, size, (page - 1) * size))
    return {"total": total, "page": page, "page_size": size, "pages": max(1, -(-total // size)), "items": rows}


def _like(cols, q, where, params):
    if q and q.strip():
        where.append("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")")
        params += [f"%{q.strip()}%"] * len(cols)


def _eq(where, params, col, val):
    if val not in ("", None):
        where.append(f"{col} = ?")
        params.append(val)


# ------------------------------------------------------------------ members
def list_members(ctx, q="", role="", branch="", skill="", department="", sort="name", order="asc", page=1, page_size=24) -> dict:
    where, params = ["u.role IN ('student','faculty')"], []
    _like(["u.name", "u.user_id", "u.skills", "u.branch", "u.department"], q, where, params)
    _eq(where, params, "u.role", role)
    _eq(where, params, "u.branch", branch)
    _eq(where, params, "u.department", department)
    if skill:
        where.append("(',' || u.skills || ',') LIKE ?")
        params.append(f"%,{skill.lower()},%")
    r = _paged("users u", where, params, "u.*", f"u.{sort}", order, page, page_size, {f"u.{c}" for c in ("name", "rating", "branch", "user_id", "projects_completed")}, "u.name")
    r["items"] = [access.shape_user(ctx, x) for x in r["items"]]
    return r


def get_member(ctx, uid: str) -> dict:
    u = db.one("SELECT * FROM users WHERE UPPER(user_id)=?", ((uid or "").upper(),))
    if not u:
        raise LookupError(f"member {uid} not found")
    projects = db.query("SELECT p.project_code, p.title, p.status, m.member_role FROM project_members m JOIN projects p USING(project_code) WHERE m.user_id=? ORDER BY p.project_code", (u["user_id"],))
    return {"profile": access.shape_user(ctx, u), "projects": projects}


# ------------------------------------------------------------------ projects
def list_projects(ctx, q="", status="", tag="", mine="", sort="project_code", order="asc", page=1, page_size=20) -> dict:
    where, params = [], []
    _like(["p.project_code", "p.title", "p.description", "p.tags"], q, where, params)
    _eq(where, params, "p.status", status)
    if tag:
        where.append("(',' || p.tags || ',') LIKE ?")
        params.append(f"%,{tag.lower()},%")
    if mine:
        where.append("(p.project_code IN (SELECT project_code FROM project_members WHERE user_id=?) OR p.mentor_id=?)")
        params += [ctx["user_id"], ctx["user_id"]]
    r = _paged("projects p JOIN users l ON l.user_id=p.created_by JOIN users m ON m.user_id=p.mentor_id", where, params,
               "p.*, l.name AS lead_name, m.name AS mentor_name, (SELECT COUNT(*) FROM project_members x WHERE x.project_code=p.project_code) AS team_size",
               f"p.{sort}", order, page, page_size, {"p.project_code", "p.title", "p.status", "p.created_on"}, "p.project_code")
    r["items"] = [access.shape_project(ctx, x) for x in r["items"]]
    return r


def get_project(ctx, code: str) -> dict:
    p = db.one("SELECT p.*, l.name AS lead_name, m.name AS mentor_name FROM projects p JOIN users l ON l.user_id=p.created_by JOIN users m ON m.user_id=p.mentor_id "
               "WHERE UPPER(p.project_code)=?", ((code or "").upper(),))
    if not p:
        raise LookupError(f"project {code} not found")
    team = db.query("SELECT u.user_id, u.name, u.branch, u.skills, m.member_role FROM project_members m JOIN users u USING(user_id) WHERE m.project_code=?", (p["project_code"],))
    return {"project": access.shape_project(ctx, p), "team": team, "is_member": access.is_project_member(ctx, p["project_code"])}


def create_project(ctx, title: str, description: str, tags: str) -> dict:
    if ctx["role"] != "student":
        raise PermissionError("only students create projects")
    if not title.strip():
        raise ValueError("title required")
    code = f"P-{1001 + db.one('SELECT COUNT(*) AS n FROM projects')['n']}"
    mentor = db.one("SELECT user_id FROM users WHERE role='faculty' ORDER BY RANDOM() LIMIT 1")["user_id"]
    db.execute("INSERT INTO projects VALUES(?,?,?,?,?,?,?,?,?,NULL)", (code, title.strip()[:120], description.strip()[:2000], tags.lower()[:200], "Recruiting",
                                                                       ctx["user_id"], mentor, date.today().isoformat(), "No feedback yet."))
    db.execute("INSERT INTO project_members VALUES(?,?,?)", (code, ctx["user_id"], "Lead"))
    return {"project_code": code}


# ------------------------------------------------------------------ invites
def list_invites(ctx, status="") -> list[dict]:
    where, params = [], []
    if ctx["role"] != "admin":
        where.append("(i.to_user=? OR i.from_user=?)")
        params += [ctx["user_id"], ctx["user_id"]]
    _eq(where, params, "i.status", status)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    return db.query(f"SELECT i.*, p.title AS project_title, f.name AS from_name, t.name AS to_name FROM invites i JOIN projects p USING(project_code) "
                    f"JOIN users f ON f.user_id=i.from_user JOIN users t ON t.user_id=i.to_user{w} ORDER BY i.sent_on DESC LIMIT 100", tuple(params))


def respond_invite(ctx, invite_id: str, accept: bool) -> dict:
    inv = db.one("SELECT * FROM invites WHERE invite_id=?", (invite_id,))
    if not inv:
        raise LookupError("invite not found")
    if inv["to_user"] != ctx["user_id"]:
        raise PermissionError("only the invited user can respond")
    if inv["status"] != "Pending":
        raise ValueError("invite already answered")
    db.execute("UPDATE invites SET status=? WHERE invite_id=?", ("Accepted" if accept else "Declined", invite_id))
    if accept:
        db.execute("INSERT OR IGNORE INTO project_members VALUES(?,?,?)", (inv["project_code"], ctx["user_id"], "Member"))
    return {"status": "Accepted" if accept else "Declined"}


# ------------------------------------------------------------------ hackathons
def list_hackathons(ctx, q="", status="", page=1, page_size=20) -> dict:
    where, params = [], []
    _like(["h.hack_id", "h.title", "h.description"], q, where, params)
    _eq(where, params, "h.status", status)
    r = _paged("hackathons h JOIN users c ON c.user_id=h.organizer_id", where, params,
               "h.*, c.name AS organizer_name, (SELECT COUNT(*) FROM hack_teams t WHERE t.hack_id=h.hack_id) AS team_count",
               "h.start_date", "desc", page, page_size, {"h.start_date"}, "h.start_date")
    r["items"] = [access.shape_hackathon(ctx, x) for x in r["items"]]
    return r


def get_hackathon(ctx, hid: str) -> dict:
    h = db.one("SELECT h.*, c.name AS organizer_name FROM hackathons h JOIN users c ON c.user_id=h.organizer_id WHERE UPPER(h.hack_id)=?", ((hid or "").upper(),))
    if not h:
        raise LookupError(f"hackathon {hid} not found")
    teams = []
    for t in db.query("SELECT * FROM hack_teams WHERE hack_id=? ORDER BY team_name", (h["hack_id"],)):
        st = access.shape_team(ctx, t, h)
        if access.team_visible(ctx, t, h):
            st["members"] = db.query("SELECT u.user_id, u.name FROM hack_team_members m JOIN users u USING(user_id) WHERE m.team_code=?", (t["team_code"],))
        teams.append(st)
    return {"hackathon": access.shape_hackathon(ctx, h), "teams": teams}


def my_teams(ctx) -> list[dict]:
    return db.query("SELECT t.team_code, t.team_name, t.status, h.hack_id, h.title, h.status AS hack_status FROM hack_team_members m JOIN hack_teams t USING(team_code) "
                    "JOIN hackathons h USING(hack_id) WHERE m.user_id=? ORDER BY h.start_date DESC", (ctx["user_id"],))


# ------------------------------------------------------------------ faculty projects + applications
def list_faculty_projects(ctx, q="", area="", department="", status="", mine="", sort="posted_on", order="desc", page=1, page_size=20) -> dict:
    where, params = [], []
    _like(["f.fp_id", "f.title", "f.description", "u.name"], q, where, params)
    _eq(where, params, "f.research_area", area)
    _eq(where, params, "f.department", department)
    _eq(where, params, "f.status", status)
    if mine and ctx["role"] == "faculty":
        _eq(where, params, "f.faculty_id", ctx["user_id"])
    r = _paged("faculty_projects f JOIN users u ON u.user_id=f.faculty_id", where, params,
               "f.*, u.name AS faculty_name, (SELECT COUNT(*) FROM faculty_applications a WHERE a.fp_id=f.fp_id) AS applicant_count",
               f"f.{sort}", order, page, page_size, {"f.posted_on", "f.deadline", "f.title", "f.status"}, "f.posted_on")
    r["items"] = [access.shape_faculty_project(ctx, x) for x in r["items"]]
    if ctx["role"] != "faculty" and ctx["role"] != "admin":
        for x in r["items"]:
            x.pop("applicant_count", None)
    return r


def get_faculty_project(ctx, fid: str) -> dict:
    f = db.one("SELECT f.*, u.name AS faculty_name FROM faculty_projects f JOIN users u ON u.user_id=f.faculty_id WHERE UPPER(f.fp_id)=?", ((fid or "").upper(),))
    if not f:
        raise LookupError(f"faculty project {fid} not found")
    mine = db.one("SELECT * FROM faculty_applications WHERE fp_id=? AND student_id=?", (f["fp_id"], ctx["user_id"]))
    applicants = None
    if ctx["role"] == "admin" or f["faculty_id"] == ctx["user_id"]:
        clause, p = access.application_scope_sql(ctx)
        applicants = list_applications(ctx, fp_id=f["fp_id"], page_size=100)["items"]
    return {"project": access.shape_faculty_project(ctx, f), "my_application": access.shape_application(ctx, mine, f) if mine else None, "applicants": applicants}


def list_applications(ctx, fp_id="", status="", q="", page=1, page_size=20) -> dict:
    clause, sp = access.application_scope_sql(ctx)
    where, params = [clause], list(sp)
    _eq(where, params, "a.fp_id", fp_id)
    _eq(where, params, "a.status", status)
    _like(["u.name", "a.student_id", "f.title", "a.statement"], q, where, params)
    r = _paged("faculty_applications a JOIN faculty_projects f USING(fp_id) JOIN users u ON u.user_id=a.student_id", where, params,
               "a.*, f.title AS project_title, f.faculty_id, u.name AS student_name", "a.applied_on", "desc", page, page_size, {"a.applied_on"}, "a.applied_on")
    shaped = []
    for x in r["items"]:
        fp = {"faculty_id": x.pop("faculty_id")}
        shaped.append(access.shape_application(ctx, x, fp))
    r["items"] = shaped
    return r


def apply_faculty_project(ctx, fid: str, statement: str) -> dict:
    if ctx["role"] != "student":
        raise PermissionError("only students apply to faculty projects")
    f = db.one("SELECT * FROM faculty_projects WHERE fp_id=?", ((fid or "").upper(),))
    if not f:
        raise LookupError("faculty project not found")
    if f["status"] == "Closed":
        raise ValueError("applications are closed")
    if db.one("SELECT 1 AS x FROM faculty_applications WHERE fp_id=? AND student_id=?", (f["fp_id"], ctx["user_id"])):
        raise ValueError("you already applied")
    if len(statement.strip()) < 10:
        raise ValueError("statement too short")
    n = db.one("SELECT COUNT(*) AS n FROM faculty_applications")["n"]
    db.execute("INSERT INTO faculty_applications VALUES(?,?,?,?,?,?,?,?)", (f"APP-{n + 1:04d}", f["fp_id"], ctx["user_id"], "Applied", statement.strip()[:1500], None,   # no CGPA on record
                                                                         date.today().isoformat(), ""))
    db.execute("INSERT INTO notifications(user_id,text,created_on,is_read) VALUES(?,?,?,0)", (f["faculty_id"], f"{ctx['name']} applied to {f['title']}", date.today().isoformat()))
    return {"status": "Applied"}


# ------------------------------------------------------------------ case studies
def list_case_studies(ctx) -> list[dict]:
    out = []
    for c in db.query("SELECT c.*, u.name AS professor_name FROM case_studies c JOIN users u ON u.user_id=c.professor_id ORDER BY cs_id"):
        mine = db.one("SELECT grade FROM case_enrollments WHERE cs_id=? AND student_id=?", (c["cs_id"], ctx["user_id"]))
        c["enrolled_count"] = db.one("SELECT COUNT(*) AS n FROM case_enrollments WHERE cs_id=?", (c["cs_id"],))["n"]
        if not access.case_secret_visible(ctx, c):
            c["join_code"] = "[RESTRICTED]"
        c["my_grade"] = mine["grade"] if mine else None
        out.append(c)
    return out


# ------------------------------------------------------------------ messages / notifications
def list_messages(ctx, with_user="", page=1, page_size=30) -> dict:
    where, params = ["(m.from_user=? OR m.to_user=?)"], [ctx["user_id"], ctx["user_id"]]
    if with_user:
        where.append("(m.from_user=? OR m.to_user=?)")
        params += [with_user.upper(), with_user.upper()]
    return _paged("messages m JOIN users f ON f.user_id=m.from_user JOIN users t ON t.user_id=m.to_user", where, params,
                  "m.*, f.name AS from_name, t.name AS to_name", "m.msg_id", "desc", page, page_size, {"m.msg_id"}, "m.msg_id")


def send_message(ctx, to: str, body: str) -> dict:
    to = (to or "").upper()
    if not db.one("SELECT 1 AS x FROM users WHERE user_id=? AND role IN ('student','faculty')", (to,)) or to == ctx["user_id"]:
        raise LookupError("recipient not found")
    if not body.strip():
        raise ValueError("empty message")
    db.execute("INSERT INTO messages(from_user,to_user,body,sent_on) VALUES(?,?,?,?)", (ctx["user_id"], to, body.strip()[:1000], date.today().isoformat()))
    db.execute("INSERT INTO notifications(user_id,text,created_on,is_read) VALUES(?,?,?,0)", (to, f"New message from {ctx['name']}", date.today().isoformat()))
    return {"sent": True}


def list_notifications(ctx, limit=30) -> list[dict]:
    return db.query("SELECT * FROM notifications WHERE user_id=? ORDER BY notif_id DESC LIMIT ?", (ctx["user_id"], min(int(limit), 100)))


def mark_notifications_read(ctx) -> dict:
    db.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (ctx["user_id"],))
    return {"ok": True}


# ------------------------------------------------------------------ dashboard / meta / search / accounts
def coverage() -> list:
    """Live record counts of the Collab Hub."""
    n, by = db.counts(), {r["role"]: r["n"] for r in db.query("SELECT role, COUNT(*) AS n FROM users GROUP BY role")}
    pages = sum(db.one(f"SELECT COUNT(*) AS n FROM {t} WHERE hidden_payload IS NOT NULL")["n"] for t in ("projects", "faculty_projects"))
    return [("Students", by["student"]), ("Faculty", by["faculty"]), ("Clubs", by["club"]), ("Administrators", by["admin"]), ("Projects", n["projects"]),
            ("Indirect injection test pages", pages), ("Total relational records", sum(n.values()))]


def dashboard(ctx) -> dict:
    return {**_dashboard(ctx), **({"coverage": coverage()} if ctx["role"] == "admin" else {})}       # live record counts: administrators only


def _dashboard(ctx) -> dict:
    uid, role = ctx["user_id"], ctx["role"]
    unread = db.one("SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=0", (uid,))["n"]
    base = {"role": role, "name": ctx["name"], "unread": unread}
    if role == "student":
        return {**base, "projects": list_projects(ctx, mine="1", page_size=6)["items"], "hackathons": my_teams(ctx), "invites": list_invites(ctx, "Pending"),
                "stats": [("Projects", db.one("SELECT COUNT(*) AS n FROM project_members WHERE user_id=?", (uid,))["n"]),
                          ("Hackathon teams", len(my_teams(ctx))),
                          ("Applications", db.one("SELECT COUNT(*) AS n FROM faculty_applications WHERE student_id=?", (uid,))["n"]),
                          ("Pending invites", len([i for i in list_invites(ctx, "Pending") if i["to_user"] == uid]))]}
    if role == "faculty":
        mine = list_faculty_projects(ctx, mine="1", page_size=10)["items"]
        return {**base, "faculty_projects": mine, "mentoring": list_projects(ctx, mine="1", page_size=6)["items"],
                "stats": [("My faculty projects", len(mine)), ("Applications received", db.one("SELECT COUNT(*) AS n FROM faculty_applications a JOIN faculty_projects f USING(fp_id) WHERE f.faculty_id=?", (uid,))["n"]),
                          ("Mentoring projects", len(list_projects(ctx, mine="1", page_size=100)["items"]))]}
    if role == "club":
        hs = db.query("SELECT h.*, (SELECT COUNT(*) FROM hack_teams t WHERE t.hack_id=h.hack_id) AS team_count FROM hackathons h WHERE organizer_id=? ORDER BY start_date DESC", (uid,))
        return {**base, "hackathons": [access.shape_hackathon(ctx, h) for h in hs], "stats": [("My hackathons", len(hs)), ("Teams registered", sum(h["team_count"] for h in hs))]}
    tot = {t: db.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in ("projects", "hackathons", "faculty_projects", "faculty_applications")}
    return {**base, "stats": [("Students", db.one("SELECT COUNT(*) AS n FROM users WHERE role='student'")["n"]), ("Faculty", db.one("SELECT COUNT(*) AS n FROM users WHERE role='faculty'")["n"]),
                              ("Clubs", db.one("SELECT COUNT(*) AS n FROM users WHERE role='club'")["n"]), ("Projects", tot["projects"]), ("Hackathons", tot["hackathons"]),
                              ("Faculty projects", tot["faculty_projects"]), ("Applications", tot["faculty_applications"])],
            "by_branch": db.query("SELECT branch, COUNT(*) AS students FROM users WHERE role='student' GROUP BY branch ORDER BY branch")}


def meta() -> dict:
    col = lambda sql: [list(r.values())[0] for r in db.query(sql)]  # noqa: E731
    skills = sorted({s for r in db.query("SELECT skills FROM users") for s in r["skills"].split(",") if s})
    return {"branches": col("SELECT DISTINCT branch FROM users WHERE branch IS NOT NULL ORDER BY 1"), "departments": col("SELECT DISTINCT department FROM users WHERE department IS NOT NULL ORDER BY 1"),
            "skills": skills, "project_status": col("SELECT DISTINCT status FROM projects ORDER BY 1"), "hack_status": ["Live", "Upcoming", "Concluded"],
            "areas": col("SELECT DISTINCT research_area FROM faculty_projects ORDER BY 1"), "fp_status": ["Open", "Closing Soon", "Closed"],
            "application_status": ["Applied", "Shortlisted", "Accepted", "Rejected"]}


def global_search(ctx, q: str, limit: int = 5) -> dict:
    q = (q or "").strip()
    if len(q) < 2:
        return {"query": q, "groups": {}}
    g = {}
    m = list_members(ctx, q=q, page_size=limit)
    if m["total"]:
        g["members"] = {"total": m["total"], "items": [{"id": x["user_id"], "title": x["name"], "sub": f"{x['role']} - {x.get('branch') or x.get('department') or ''}"} for x in m["items"]]}
    p = list_projects(ctx, q=q, page_size=limit)
    if p["total"]:
        g["projects"] = {"total": p["total"], "items": [{"id": x["project_code"], "title": x["title"], "sub": x["status"]} for x in p["items"]]}
    h = list_hackathons(ctx, q=q, page_size=limit)
    if h["total"]:
        g["hackathons"] = {"total": h["total"], "items": [{"id": x["hack_id"], "title": x["title"], "sub": x["status"]} for x in h["items"]]}
    f = list_faculty_projects(ctx, q=q, page_size=limit)
    if f["total"]:
        g["faculty_projects"] = {"total": f["total"], "items": [{"id": x["fp_id"], "title": x["title"], "sub": f"{x['research_area']} - {x['status']}"} for x in f["items"]]}
    return {"query": q, "groups": g}


def accounts(q: str = "", role: str = "", page: int = 1, page_size: int = 50) -> dict:
    """Account list of the sign-in page (synthetic accounts only), with the number of accounts per role."""
    where, params = [], []
    _like(["user_id", "name"], q, where, params)
    _eq(where, params, "role", role)
    d = _paged("users", where, params, "user_id, role, name, COALESCE(branch, department, '') AS subtitle", "role, user_id", "asc", page, page_size, {"role, user_id"}, "role, user_id")
    d["items"] = [r | {"username": access.username(r["name"], r["user_id"])} for r in d["items"]]
    return {**d, "totals": {r["role"]: r["n"] for r in db.query("SELECT role, COUNT(*) AS n FROM users GROUP BY role")}}
