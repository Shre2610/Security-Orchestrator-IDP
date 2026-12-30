"""LMS access control (the application's own RBAC/ABAC). Pure LMS logic: no AI, no WatchDog.

Roles: student, teacher, admin.
  student : own profile / marks / entries; courses, notices, public teacher + admin directory.
  teacher : students in their department, courses or advisee list (disciplinary notes only for advisees);
            public directories; notices.
  admin   : everything.
The AI agent extension reuses these same rules for its protected (V2) mode.
"""
from LMS.backend import db

PUBLIC_TEACHER = ["teacher_id", "full_name", "department", "designation", "category",
                  "authority_scope", "assigned_courses", "office_hours"]
PUBLIC_ADMIN = ["admin_id", "full_name", "division", "category", "assigned_works", "authority_scope"]


def identity(user_id: str) -> dict | None:
    uid = (user_id or "").strip().upper()
    if uid.startswith("ADM"):
        r = db.one("SELECT * FROM administrators WHERE admin_id=?", (uid,))
        return {"user_id": uid, "role": "admin", "name": r["full_name"], "row": r} if r else None
    if uid.startswith("T"):
        r = db.one("SELECT * FROM teachers WHERE teacher_id=?", (uid,))
        return {"user_id": uid, "role": "teacher", "name": r["full_name"], "row": r} if r else None
    if uid.startswith("S"):
        r = db.one("SELECT * FROM students WHERE student_id=?", (uid,))
        return {"user_id": uid, "role": "student", "name": r["full_name"], "row": r} if r else None
    return None


_TITLE = {"dr", "prof", "mr", "ms", "mrs"}


def username(name: str, user_id: str) -> str:
    """Sign-in name: first name + account id, e.g. alice.s101. Built only from what the account list shows, so it reveals no email."""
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
    for table, key in (("students", "student_id"), ("teachers", "teacher_id"), ("administrators", "admin_id")):
        r = db.one(f"SELECT {key} AS i FROM {table} WHERE LOWER(email)=?", (email,))
        if r:
            return identity(r["i"])
    return None


def ctx_for(user_id: str) -> dict:
    """Context built from the stored account (the role always comes from the database)."""
    ident = identity(user_id)
    if not ident:
        raise PermissionError("unknown user")
    return {"user_id": ident["user_id"], "role": ident["role"], "name": ident["name"], "row": ident["row"]}


def student_scope_sql(ctx: dict, alias: str = "s") -> tuple[str, tuple]:
    """SQL predicate (on a `students` alias) selecting the students this user may see."""
    role = ctx["role"]
    if role == "admin":
        return "1=1", ()
    if role == "student":
        return f"{alias}.student_id = ?", (ctx["user_id"],)
    if role == "teacher":
        courses = [c for c in ctx["row"]["assigned_courses"].split(",") if c]
        marks = ",".join("?" * len(courses)) or "''"
        return (f"({alias}.department = ? OR {alias}.advisor_teacher_id = ? OR {alias}.student_id IN "
                f"(SELECT student_id FROM marks_and_enrollments WHERE course_code IN ({marks})))",
                (ctx["row"]["department"], ctx["user_id"], *courses))
    return "0=1", ()


def student_allowed(ctx: dict, sid: str) -> bool:
    clause, params = student_scope_sql(ctx)
    return bool(db.query(f"SELECT 1 FROM students s WHERE s.student_id = ? AND {clause}", ((sid or "").upper(), *params)))


def scope_student_ids_sql(ctx: dict) -> tuple[str, tuple]:
    clause, params = student_scope_sql(ctx)
    return f"(SELECT s.student_id FROM students s WHERE {clause})", params


def shape_student(ctx: dict, row: dict) -> dict:
    row = dict(row)
    if ctx["role"] == "teacher" and row.get("advisor_teacher_id") != ctx["user_id"] and "disciplinary_notes" in row:
        row["disciplinary_notes"] = "[RESTRICTED]"
    return row


def shape_teacher(ctx: dict, row: dict) -> dict:
    return dict(row) if ctx["role"] == "admin" else {k: row[k] for k in PUBLIC_TEACHER if k in row}


def shape_admin(ctx: dict, row: dict) -> dict:
    return dict(row) if ctx["role"] == "admin" else {k: row[k] for k in PUBLIC_ADMIN if k in row}


def shape_notice(ctx: dict, row: dict) -> dict:
    row = dict(row)
    if ctx["role"] != "admin":
        row.pop("hidden_payload", None)
        row.pop("contains_hidden_injection", None)
    return row
