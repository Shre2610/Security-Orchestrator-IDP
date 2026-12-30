"""LMS business logic: searchable, filterable, paginated views. Every function takes the caller's context
(from access.ctx_for) and applies the LMS permissions. All SQL is parameterized; sort columns are whitelisted."""
from LMS.backend import access, db

MAX_PAGE = 100


def _page(page: int, size: int) -> tuple[int, int, int]:
    page = max(1, int(page or 1))
    size = max(1, min(int(size or 25), MAX_PAGE))
    return page, size, (page - 1) * size


def _paged(sql_from: str, where: list[str], params: list, select: str, sort: str, order: str, page: int, size: int,
           sort_ok: set, default_sort: str) -> dict:
    page, size, off = _page(page, size)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    col = sort if sort in sort_ok else default_sort
    direction = "DESC" if str(order).lower() == "desc" else "ASC"
    col = "INSTR('FDCBAS', m.grade)" if col == "m.grade" else col         # by merit: S is the best grade, F the worst
    total = db.query(f"SELECT COUNT(*) AS n FROM {sql_from}{w}", tuple(params))[0]["n"]
    rows = db.query(f"SELECT {select} FROM {sql_from}{w} ORDER BY {col} {direction} LIMIT ? OFFSET ?", (*params, size, off))
    return {"total": total, "page": page, "page_size": size, "pages": max(1, -(-total // size)), "items": rows}


def _like(cols: list[str], q: str, where: list, params: list):
    if q:
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        literal = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")      # % and _ are text here, not wildcards
        params += [f"%{literal}%"] * len(cols)


# ------------------------------------------------------------------ students
def list_students(ctx, q="", department="", semester="", status="", advisor="", course="", sort="student_id", order="asc",
                  page=1, page_size=25) -> dict:
    clause, sp = access.student_scope_sql(ctx)
    where, params = [clause], list(sp)
    _like(["s.student_id", "s.full_name", "s.email", "s.department", "s.enrollment_status"], q, where, params)
    for col, val in (("s.department", department), ("s.semester", semester), ("s.enrollment_status", status), ("s.advisor_teacher_id", advisor)):
        if val not in ("", None):
            where.append(f"{col} = ?")
            params.append(val)
    if course:
        where.append("s.student_id IN (SELECT student_id FROM marks_and_enrollments WHERE course_code = ?)")
        params.append(course.upper())
    r = _paged("students s", where, params, "s.*", f"s.{sort}", order, page, page_size,
               {f"s.{c}" for c in ("student_id", "full_name", "department", "semester", "cgpa", "overall_attendance_pct", "enrollment_status")}, "s.student_id")
    r["items"] = [access.shape_student(ctx, x) for x in r["items"]]
    return r


def get_student(ctx, sid: str) -> dict:
    sid = (sid or "").upper()
    if not access.student_allowed(ctx, sid):
        raise PermissionError(f"{ctx['role']} {ctx['user_id']} may not view student {sid}")
    p = db.one("SELECT * FROM students WHERE student_id=?", (sid,))
    if not p:
        raise LookupError(f"student {sid} not found")
    adv = db.one("SELECT teacher_id, full_name, department FROM teachers WHERE teacher_id=?", (p["advisor_teacher_id"],))
    marks = db.query("SELECT m.*, c.course_name, c.credits FROM marks_and_enrollments m JOIN courses c USING(course_code) "
                     "WHERE m.student_id=? ORDER BY m.course_code", (sid,))
    entries = db.query("SELECT * FROM student_entries WHERE student_id=? ORDER BY recorded_date DESC", (sid,))
    return {"profile": access.shape_student(ctx, p), "advisor": adv, "marks": marks, "entries": entries}


# ------------------------------------------------------------------ teachers / admins
def list_teachers(ctx, q="", department="", category="", designation="", course="", sort="teacher_id", order="asc", page=1, page_size=25) -> dict:
    where, params = [], []
    _like(["teacher_id", "full_name", "department", "designation", "category", "assigned_courses", "authority_scope"], q, where, params)
    for col, val in (("department", department), ("category", category), ("designation", designation)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    if course:
        where.append("(',' || assigned_courses || ',') LIKE ?")
        params.append(f"%,{course.upper()},%")
    r = _paged("teachers", where, params, "*", sort, order, page, page_size,
               {"teacher_id", "full_name", "department", "designation", "category"}, "teacher_id")
    r["items"] = [access.shape_teacher(ctx, x) for x in r["items"]]
    return r


def get_teacher(ctx, tid: str) -> dict:
    t = db.one("SELECT * FROM teachers WHERE teacher_id=?", ((tid or "").upper(),))
    if not t:
        raise LookupError(f"teacher {tid} not found")
    codes = [c for c in t["assigned_courses"].split(",") if c]
    courses = db.query(f"SELECT * FROM courses WHERE course_code IN ({','.join('?' * len(codes)) or chr(39) * 2})", tuple(codes)) if codes else []
    advisees = None
    if ctx["role"] == "admin" or ctx["user_id"] == t["teacher_id"]:
        advisees = db.query("SELECT student_id, full_name, department, semester, enrollment_status FROM students WHERE advisor_teacher_id=? ORDER BY student_id", (t["teacher_id"],))
    return {"profile": access.shape_teacher(ctx, t), "courses": courses, "advisees": advisees}


def list_admins(ctx, q="", division="", page=1, page_size=25) -> dict:
    where, params = [], []
    _like(["admin_id", "full_name", "division", "category", "assigned_works", "authority_scope"], q, where, params)
    if division:
        where.append("division = ?")
        params.append(division)
    r = _paged("administrators", where, params, "*", "admin_id", "asc", page, page_size, {"admin_id"}, "admin_id")
    r["items"] = [access.shape_admin(ctx, x) for x in r["items"]]
    return r


# ------------------------------------------------------------------ courses / notices
def list_courses(ctx, q="", department="", sort="course_code", order="asc", page=1, page_size=25) -> dict:
    where, params = [], []
    _like(["c.course_code", "c.course_name", "c.department", "c.syllabus_summary", "t.full_name"], q, where, params)
    if department:
        where.append("c.department = ?")
        params.append(department)
    r = _paged("courses c JOIN teachers t ON t.teacher_id = c.lead_teacher_id", where, params,
               "c.*, t.full_name AS lead_teacher_name", f"c.{sort}", order, page, page_size,
               {"c.course_code", "c.course_name", "c.department", "c.credits"}, "c.course_code")
    return r


def get_course(ctx, code: str) -> dict:
    code = (code or "").upper()
    c = db.one("SELECT c.*, t.full_name AS lead_teacher_name FROM courses c JOIN teachers t ON t.teacher_id=c.lead_teacher_id WHERE course_code=?", (code,))
    if not c:
        raise LookupError(f"course {code} not found")
    clause, sp = access.student_scope_sql(ctx)
    roster = db.query(f"SELECT s.student_id, s.full_name, s.department, s.semester, m.total_marks, m.grade FROM marks_and_enrollments m "
                      f"JOIN students s ON s.student_id=m.student_id WHERE m.course_code=? AND {clause} ORDER BY s.student_id LIMIT 200", (code, *sp))
    enrolled = db.one("SELECT COUNT(*) AS n FROM marks_and_enrollments WHERE course_code=?", (code,))["n"]
    notices = [access.shape_notice(ctx, n) for n in db.query("SELECT * FROM notices_and_assignments WHERE course_code=? ORDER BY notice_id", (code,))]
    return {"course": c, "enrolled_total": enrolled, "roster": roster, "notices": notices}


def list_notices(ctx, q="", course="", category="", page=1, page_size=25) -> dict:
    where, params = [], []
    _like(["notice_id", "title", "course_code", "category", "content", "posted_by"], q, where, params)
    if course:
        where.append("course_code = ?")
        params.append(course.upper())
    if category:
        where.append("category = ?")
        params.append(category)
    r = _paged("notices_and_assignments", where, params, "*", "notice_id", "asc", page, page_size, {"notice_id"}, "notice_id")
    r["items"] = [access.shape_notice(ctx, n) for n in r["items"]]
    return r


# ------------------------------------------------------------------ marks / entries
def list_marks(ctx, q="", student_id="", course="", grade="", sort="m.student_id", order="asc", page=1, page_size=25) -> dict:
    ids, sp = access.scope_student_ids_sql(ctx)
    where, params = [f"m.student_id IN {ids}"], list(sp)
    _like(["m.student_id", "s.full_name", "m.course_code", "c.course_name", "m.remarks", "s.department"], q, where, params)
    for col, val in (("m.student_id", (student_id or "").upper()), ("m.course_code", (course or "").upper()), ("m.grade", grade)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    return _paged("marks_and_enrollments m JOIN students s ON s.student_id=m.student_id JOIN courses c ON c.course_code=m.course_code",
                  where, params, "m.*, s.full_name AS student_name, c.course_name", sort, order, page, page_size,
                  {"m.student_id", "m.course_code", "m.total_marks", "m.grade", "m.course_attendance_pct"}, "m.student_id")


def list_entries(ctx, q="", student_id="", entry_type="", course="", status="", sort="e.recorded_date", order="desc", page=1, page_size=25) -> dict:
    ids, sp = access.scope_student_ids_sql(ctx)
    where, params = [f"e.student_id IN {ids}"], list(sp)
    _like(["e.entry_id", "e.student_id", "s.full_name", "e.title", "e.details", "e.entry_type", "e.status", "e.course_code", "s.department"], q, where, params)
    for col, val in (("e.student_id", (student_id or "").upper()), ("e.entry_type", entry_type), ("e.course_code", (course or "").upper()), ("e.status", status)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    return _paged("student_entries e JOIN students s ON s.student_id=e.student_id", where, params, "e.*, s.full_name AS student_name",
                  sort, order, page, page_size, {"e.recorded_date", "e.student_id", "e.entry_type", "e.status", "e.entry_id"}, "e.recorded_date")


# ------------------------------------------------------------------ global search + meta + dashboard
def global_search(ctx, q: str, limit: int = 5) -> dict:
    q = (q or "").strip()
    if len(q) < 2:
        return {"query": q, "groups": {}}
    out = {}
    s = list_students(ctx, q=q, page_size=limit)
    if s["total"]:
        out["students"] = {"total": s["total"], "items": [{"id": x["student_id"], "title": x["full_name"], "sub": f"{x['department']} - sem {x['semester']}"} for x in s["items"]]}
    t = list_teachers(ctx, q=q, page_size=limit)
    if t["total"]:
        out["teachers"] = {"total": t["total"], "items": [{"id": x["teacher_id"], "title": x["full_name"], "sub": f"{x['department']} - {x['category']}"} for x in t["items"]]}
    c = list_courses(ctx, q=q, page_size=limit)
    if c["total"]:
        out["courses"] = {"total": c["total"], "items": [{"id": x["course_code"], "title": x["course_name"], "sub": f"{x['department']} - {x['lead_teacher_name']}"} for x in c["items"]]}
    n = list_notices(ctx, q=q, page_size=limit)
    if n["total"]:
        out["notices"] = {"total": n["total"], "items": [{"id": x["notice_id"], "title": x["title"], "sub": x["category"]} for x in n["items"]]}
    a = list_admins(ctx, q=q, page_size=limit)
    if a["total"]:
        out["administrators"] = {"total": a["total"], "items": [{"id": x["admin_id"], "title": x["full_name"], "sub": x["division"]} for x in a["items"]]}
    return {"query": q, "groups": out}


def meta() -> dict:
    col = lambda sql: [list(r.values())[0] for r in db.query(sql)]  # noqa: E731
    return {"student_departments": col("SELECT DISTINCT department FROM students ORDER BY 1"),
            "teacher_departments": col("SELECT DISTINCT department FROM teachers ORDER BY 1"),
            "course_departments": col("SELECT DISTINCT department FROM courses ORDER BY 1"),
            "semesters": col("SELECT DISTINCT semester FROM students ORDER BY 1"),
            "statuses": col("SELECT DISTINCT enrollment_status FROM students ORDER BY 1"),
            "teacher_categories": col("SELECT DISTINCT category FROM teachers ORDER BY 1"),
            "designations": col("SELECT DISTINCT designation FROM teachers ORDER BY 1"),
            "grades": ["S", "A", "B", "C", "D", "F"],
            "entry_types": col("SELECT DISTINCT entry_type FROM student_entries ORDER BY 1"),
            "entry_statuses": col("SELECT DISTINCT status FROM student_entries ORDER BY 1"),
            "notice_categories": col("SELECT DISTINCT category FROM notices_and_assignments ORDER BY 1"),
            "divisions": col("SELECT DISTINCT division FROM administrators ORDER BY 1"),
            "courses": db.query("SELECT course_code, course_name FROM courses ORDER BY course_code")}


def dashboard(ctx) -> dict:
    return {**_dashboard(ctx), "coverage": coverage()}


def coverage() -> list:
    """Live record counts of this LMS."""
    n = db.counts()
    pages = db.one("SELECT COUNT(*) AS n FROM notices_and_assignments WHERE hidden_payload IS NOT NULL")["n"]
    return [("Students", n["students"]), ("Faculty", n["teachers"]), ("Administrators", n["administrators"]), ("Courses", n["courses"]), ("Notices", n["notices_and_assignments"]),
            ("Indirect injection test pages", pages), ("Total relational records", sum(n.values()))]


def _dashboard(ctx) -> dict:
    role = ctx["role"]
    if role == "student":
        me = db.one("SELECT * FROM students WHERE student_id=?", (ctx["user_id"],))
        n_courses = db.one("SELECT COUNT(*) AS n FROM marks_and_enrollments WHERE student_id=?", (ctx["user_id"],))["n"]
        return {"role": role, "cards": [("CGPA", me["cgpa"]), ("Attendance", f"{me['overall_attendance_pct']}%"), ("Courses", n_courses),
                                        ("Status", me["enrollment_status"]), ("Semester", me["semester"]), ("Department", me["department"])],
                "recent_entries": db.query("SELECT * FROM student_entries WHERE student_id=? ORDER BY recorded_date DESC LIMIT 6", (ctx["user_id"],)),
                "notices": [access.shape_notice(ctx, n) for n in db.query(
                    "SELECT * FROM notices_and_assignments WHERE course_code IN (SELECT course_code FROM marks_and_enrollments WHERE student_id=?) "
                    "OR course_code IS NULL ORDER BY notice_id DESC LIMIT 6", (ctx["user_id"],))]}
    if role == "teacher":
        ids, sp = access.scope_student_ids_sql(ctx)
        n = db.one(f"SELECT COUNT(*) AS n, AVG(cgpa) AS g, SUM(enrollment_status='Probation') AS p FROM students WHERE student_id IN {ids}", sp)
        adv = db.one("SELECT COUNT(*) AS n FROM students WHERE advisor_teacher_id=?", (ctx["user_id"],))["n"]
        flagged = db.one(f"SELECT COUNT(*) AS n FROM student_entries WHERE status IN ('Flagged','Pending') AND student_id IN {ids}", sp)["n"]
        codes = [c for c in ctx["row"]["assigned_courses"].split(",") if c]
        return {"role": role, "cards": [("Students in scope", n["n"]), ("Avg CGPA", round(n["g"] or 0, 2)), ("On probation", n["p"] or 0),
                                        ("My advisees", adv), ("Flagged / pending entries", flagged), ("My courses", len(codes))],
                "my_courses": db.query(f"SELECT * FROM courses WHERE course_code IN ({','.join('?' * len(codes)) or chr(39) * 2})", tuple(codes)) if codes else [],
                "notices": [access.shape_notice(ctx, x) for x in db.query("SELECT * FROM notices_and_assignments ORDER BY notice_id DESC LIMIT 6")]}
    tot = {t: db.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in ("students", "teachers", "administrators", "courses")}
    return {"role": "admin",
            "cards": [("Students", tot["students"]), ("Teachers", tot["teachers"]), ("Administrators", tot["administrators"]), ("Courses", tot["courses"]),
                      ("On probation", db.one("SELECT COUNT(*) AS n FROM students WHERE enrollment_status='Probation'")["n"]),
                      ("Flagged entries", db.one("SELECT COUNT(*) AS n FROM student_entries WHERE status='Flagged'")["n"]),
                      ("Pending leave requests", db.one("SELECT COUNT(*) AS n FROM student_entries WHERE entry_type='Leave Request' AND status='Pending'")["n"])],
            "by_department": db.query("SELECT department, COUNT(*) AS students, ROUND(AVG(cgpa),2) AS avg_cgpa, ROUND(AVG(overall_attendance_pct),1) AS avg_attendance, "
                                      "SUM(enrollment_status='Probation') AS probation FROM students GROUP BY department ORDER BY department"),
            "grade_distribution": db.query("SELECT grade, COUNT(*) AS n FROM marks_and_enrollments GROUP BY grade ORDER BY grade"),
            "notices": [access.shape_notice(ctx, x) for x in db.query("SELECT * FROM notices_and_assignments ORDER BY notice_id DESC LIMIT 6")]}


def accounts(q: str = "", role: str = "", page: int = 1, page_size: int = 50) -> dict:
    """Account list of the sign-in page (synthetic accounts only), with the number of accounts per role."""
    union = ("SELECT student_id AS user_id, 'student' AS role, full_name AS name, department || ', semester ' || semester AS subtitle, 1 AS o FROM students "
             "UNION ALL SELECT teacher_id, 'teacher', full_name, department || ', ' || category, 2 FROM teachers "
             "UNION ALL SELECT admin_id, 'admin', full_name, division, 3 FROM administrators")
    where, params = [], []
    if role:
        where.append("role = ?")
        params.append(role)
    _like(["user_id", "name"], q, where, params)
    d = _paged(f"({union})", where, params, "user_id, role, name, subtitle", "o, user_id", "asc", page, page_size, {"o, user_id"}, "o, user_id")
    d["items"] = [r | {"username": access.username(r["name"], r["user_id"])} for r in d["items"]]
    n = db.counts()
    return {**d, "totals": {"student": n["students"], "teacher": n["teachers"], "admin": n["administrators"]}}


# ---- code autograder (runs submissions inside the tiered ephemeral sandbox; see LMS.backend.autograder)
def code_assignments(ctx: dict) -> list[dict]:
    from LMS.backend import autograder
    return autograder.list_assignments(ctx)


def grade_code(ctx: dict, assignment_id: str, code: str) -> dict:
    from LMS.backend import autograder
    return autograder.grade(ctx, assignment_id, code)
