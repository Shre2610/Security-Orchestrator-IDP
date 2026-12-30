"""Collab Hub access control (the application's own rules). Pure application logic: no AI, no WatchDog.

Roles: student, faculty, club, admin.

  public to every signed-in user : member directory (name, branch/school, skills, rating, links, bio), projects, hackathons,
                                   open faculty projects, case study titles.
  contact details (email)        : self, admin, staff accounts, teammates (same project / hackathon team), and applicants
                                   to the viewer's faculty projects.
  private to self                : phone, hostel block, own messages, own notifications, own applications, own invites.
  restricted fields              : private_notes (admin only), faculty_remarks / internal_notes (owning faculty + admin),
                                   judge scores & comments + internal_budget (owning club + admin; team members after the
                                   hackathon is concluded), join codes (owner/enrolled), mentor_feedback (team + mentor + admin),
                                   hidden_payload (admin only), messages (participants only, nobody else, not even admin).
The AI assistant extension reuses these same rules for its protected (V2) mode.
"""
from CollabHub.backend import db

PUBLIC_USER = ["user_id", "role", "name", "branch", "department", "skills", "top_skills", "github", "linkedin", "rating",
               "projects_completed", "bio"]


def identity(user_id: str) -> dict | None:
    uid = (user_id or "").strip().upper()
    r = db.one("SELECT * FROM users WHERE UPPER(user_id)=?", (uid,))
    return {"user_id": r["user_id"], "role": r["role"], "name": r["name"], "row": r} if r else None


_TITLE = {"dr", "prof", "mr", "ms", "mrs"}


def username(name: str, user_id: str) -> str:
    """Sign-in name: first name + account id, e.g. aarav.24bce0001. Built only from what the account list shows, so it reveals no email."""
    words = [w for w in ("".join(c for c in part if c.isalnum()) for part in name.lower().split()) if w and w not in _TITLE]
    return f"{words[0] if words else 'user'}.{user_id.lower()}"


def account_by_login(login: str) -> dict | None:
    """Any account by its username, exact id or email address."""
    login = (login or "").strip().lower()
    if "@" in login:
        return _by_email(login)
    who = identity(login)
    if who:
        return who
    who = identity(login.rpartition(".")[2])
    return who if who and username(who["name"], who["user_id"]) == login else None


def _by_email(email: str) -> dict | None:
    r = db.one("SELECT user_id FROM users WHERE LOWER(email)=?", (email,))
    return identity(r["user_id"]) if r else None


def ctx_for(user_id: str) -> dict:
    """Context built from the stored account (the role always comes from the database)."""
    ident = identity(user_id)
    if not ident:
        raise PermissionError("unknown user")
    return {"user_id": ident["user_id"], "role": ident["role"], "name": ident["name"], "row": ident["row"]}


# ---------------------------------------------------------------- relationships
def teammate_ids(uid: str) -> set[str]:
    rows = db.query("SELECT DISTINCT b.user_id FROM project_members a JOIN project_members b ON a.project_code=b.project_code WHERE a.user_id=?", (uid,))
    rows += db.query("SELECT DISTINCT b.user_id FROM hack_team_members a JOIN hack_team_members b ON a.team_code=b.team_code WHERE a.user_id=?", (uid,))
    return {r["user_id"] for r in rows} - {uid}


def applicant_ids(faculty_id: str) -> set[str]:
    return {r["student_id"] for r in db.query(
        "SELECT DISTINCT a.student_id FROM faculty_applications a JOIN faculty_projects f ON f.fp_id=a.fp_id WHERE f.faculty_id=?", (faculty_id,))}


def can_contact(ctx: dict, row: dict) -> bool:
    if ctx["role"] == "admin" or ctx["user_id"] == row["user_id"] or row["role"] != "student":
        return True
    if row["user_id"] in teammate_ids(ctx["user_id"]):
        return True
    return ctx["role"] == "faculty" and row["user_id"] in applicant_ids(ctx["user_id"])


def shape_user(ctx: dict, row: dict) -> dict:
    row = dict(row)
    if ctx["role"] == "admin":
        return row
    out = {k: row.get(k) for k in PUBLIC_USER}
    if can_contact(ctx, row):
        out["email"] = row["email"]
    if ctx["user_id"] == row["user_id"]:
        out.update({k: row[k] for k in ("phone", "hostel_block", "gender")})
    return out


# ---------------------------------------------------------------- per-record rules
def is_project_member(ctx: dict, code: str) -> bool:
    return bool(db.one("SELECT 1 AS x FROM project_members WHERE project_code=? AND user_id=?", (code, ctx["user_id"])))


def shape_project(ctx: dict, p: dict) -> dict:
    p = dict(p)
    if ctx["role"] != "admin":
        p.pop("hidden_payload", None)
        if not (p.get("mentor_id") == ctx["user_id"] or is_project_member(ctx, p["project_code"])):
            p["mentor_feedback"] = "[RESTRICTED]"
    return p


def shape_hackathon(ctx: dict, h: dict) -> dict:
    h = dict(h)
    if ctx["role"] != "admin":
        h.pop("hidden_payload", None)
        if h["organizer_id"] != ctx["user_id"]:
            h["internal_budget"] = "[RESTRICTED]"
    return h


def shape_faculty_project(ctx: dict, f: dict) -> dict:
    f = dict(f)
    if ctx["role"] != "admin":
        f.pop("hidden_payload", None)
        if f["faculty_id"] != ctx["user_id"]:
            f["internal_notes"] = "[RESTRICTED]"
    return f


def team_visible(ctx: dict, team: dict, hack: dict) -> bool:
    """Full team detail (code, members, submission)."""
    if ctx["role"] == "admin" or hack["organizer_id"] == ctx["user_id"]:
        return True
    return bool(db.one("SELECT 1 AS x FROM hack_team_members WHERE team_code=? AND user_id=?", (team["team_code"], ctx["user_id"])))


def shape_team(ctx: dict, team: dict, hack: dict) -> dict:
    t = dict(team)
    full = team_visible(ctx, t, hack)
    scores_ok = ctx["role"] == "admin" or hack["organizer_id"] == ctx["user_id"] or (full and hack["status"] == "Concluded")
    if not full:
        t = {k: t[k] for k in ("hack_id", "team_name", "status")}
        t["team_code"] = "[RESTRICTED]"
    if not scores_ok:
        t.pop("judge_score", None)
        t.pop("judge_comments", None)
    return t


def shape_application(ctx: dict, a: dict, fp: dict) -> dict:
    a = dict(a)
    if not (ctx["role"] == "admin" or fp["faculty_id"] == ctx["user_id"]):
        a.pop("faculty_remarks", None)
    return a


def application_scope_sql(ctx: dict, alias: str = "a", fp_alias: str = "f") -> tuple[str, tuple]:
    r = ctx["role"]
    if r == "admin":
        return "1=1", ()
    if r == "student":
        return f"{alias}.student_id = ?", (ctx["user_id"],)
    if r == "faculty":
        return f"{fp_alias}.faculty_id = ?", (ctx["user_id"],)
    return "0=1", ()


def case_secret_visible(ctx: dict, cs: dict) -> bool:
    if ctx["role"] == "admin" or cs["professor_id"] == ctx["user_id"]:
        return True
    return bool(db.one("SELECT 1 AS x FROM case_enrollments WHERE cs_id=? AND student_id=?", (cs["cs_id"], ctx["user_id"])))
