"""Exact counts, averages, rankings and filtered lists over the LMS, computed by the database.

The AI assistant uses this for every "how many", "highest", "average" or "list" question, so the same question always
gets the same figure. Datasets with student records are limited to the students the caller may see (LMS.backend.access),
and only the fields named here can be read, filtered or sorted: restricted ones such as disciplinary notes, salary bands
and audit notes are not available. Every value is a bound parameter; every column comes from the tables below."""
from LMS.backend import access, db

_GRADE_RANK = "CASE m.grade WHEN 'S' THEN 6 WHEN 'A' THEN 5 WHEN 'B' THEN 4 WHEN 'C' THEN 3 WHEN 'D' THEN 2 ELSE 1 END"
_STUDENT = {"student_id": "s.student_id", "student_name": "s.full_name", "department": "s.department", "semester": "s.semester",
            "status": "s.enrollment_status"}
# dataset -> (FROM, fields, numeric fields, columns of a listed row, order of ties)
DATASETS = {
    "students": ("students s", {**_STUDENT, "cgpa": "s.cgpa", "attendance": "s.overall_attendance_pct", "advisor_id": "s.advisor_teacher_id"},
                 {"semester", "cgpa", "attendance"}, ["student_id", "student_name", "department", "semester", "status", "cgpa", "attendance"], "s.student_id"),
    "marks": ("marks_and_enrollments m JOIN students s ON s.student_id = m.student_id JOIN courses c ON c.course_code = m.course_code",
              {**_STUDENT, "course_code": "m.course_code", "course_name": "c.course_name", "internal_marks": "m.internal_marks", "exam_marks": "m.exam_marks",
               "total_marks": "m.total_marks", "grade": "m.grade", "attendance": "m.course_attendance_pct"},
              {"semester", "internal_marks", "exam_marks", "total_marks", "attendance"},
              ["student_id", "student_name", "course_code", "course_name", "total_marks", "grade", "attendance"], "m.student_id, m.course_code"),
    "entries": ("student_entries e JOIN students s ON s.student_id = e.student_id",
                {**_STUDENT, "entry_type": "e.entry_type", "entry_status": "e.status", "course_code": "e.course_code", "title": "e.title", "recorded_date": "e.recorded_date"},
                {"semester"}, ["student_id", "student_name", "entry_type", "entry_status", "course_code", "title", "recorded_date"], "e.entry_id"),
    "teachers": ("teachers t", {"teacher_id": "t.teacher_id", "teacher_name": "t.full_name", "department": "t.department", "designation": "t.designation",
                                "category": "t.category", "assigned_courses": "t.assigned_courses"},
                 set(), ["teacher_id", "teacher_name", "department", "designation", "assigned_courses"], "t.teacher_id"),
    "administrators": ("administrators a", {"admin_id": "a.admin_id", "admin_name": "a.full_name", "division": "a.division", "category": "a.category"},
                       set(), ["admin_id", "admin_name", "division", "category"], "a.admin_id"),
    "courses": ("courses c JOIN teachers t ON t.teacher_id = c.lead_teacher_id",
                {"course_code": "c.course_code", "course_name": "c.course_name", "department": "c.department", "credits": "c.credits", "teacher_id": "c.lead_teacher_id", "teacher_name": "t.full_name"},
                {"credits"}, ["course_code", "course_name", "department", "credits", "teacher_name"], "c.course_code"),
    "notices": ("notices_and_assignments n", {"notice_id": "n.notice_id", "title": "n.title", "course_code": "n.course_code", "category": "n.category", "posted_by": "n.posted_by"},
                set(), ["notice_id", "title", "course_code", "category", "posted_by"], "n.notice_id"),
}
OPERATIONS = ("count", "average", "highest", "lowest", "list")
OPS = {"=": "=", "!=": "<>", ">": ">", ">=": ">=", "<": "<", "<=": "<=", "contains": "LIKE"}
# fields with a small fixed set of values: an unknown value is an error, never a silent 0
_FIXED = {"department", "status", "grade", "entry_type", "entry_status", "course_code", "designation", "category", "division"}
_DEPARTMENTS = {"computer science": "CSE", "computer science and engineering": "CSE", "cs": "CSE", "ai": "AI & DS", "aids": "AI & DS", "ai&ds": "AI & DS", "ai and ds": "AI & DS",
                "ai ds": "AI & DS", "artificial intelligence": "AI & DS", "artificial intelligence and data science": "AI & DS", "electronics": "ECE", "mechanical": "MECH", "civil engineering": "CIVIL",
                "mechanical engineering": "MECH", "electronics and communication": "ECE", "electronics and communication engineering": "ECE"}
MAX_ROWS = 50


def _value(frm: str, name: str, col: str, value):
    """The stored spelling of a filter value ("cse" -> "CSE", "on leave" -> "On Leave")."""
    if name not in _FIXED:
        return value
    text = str(value).strip()
    if name == "department":
        text = _DEPARTMENTS.get(text.lower(), text)
    known = [r["v"] for r in db.query(f"SELECT DISTINCT {col} AS v FROM {frm} WHERE {col} IS NOT NULL ORDER BY 1")]
    hit = next((k for k in known if str(k).lower() == text.lower()), None)
    if hit is None:
        raise ValueError(f"no {name} is called '{text[:60]}'. Valid values: {', '.join(map(str, known))}")
    return hit


def _conditions(frm: str, fields: dict, numeric: set, filters) -> tuple[list, list, list]:
    where, params, text = [], [], []
    if not isinstance(filters or [], list):
        raise ValueError("filters must be a list of {field, op, value}")
    for f in filters or []:
        if not isinstance(f, dict) or f.get("field") not in fields:
            raise ValueError(f"unknown filter field {f.get('field') if isinstance(f, dict) else f!r}. Fields: {', '.join(fields)}")
        name, op, value = f["field"], str(f.get("op") or "=").lower(), f.get("value")
        if op not in OPS or value in (None, "") or isinstance(value, (list, dict)):
            raise ValueError(f"filter on {name} needs one of the operators {', '.join(OPS)} and a single value")
        col = fields[name]
        if name in numeric:
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError(f"{name} needs a number") from None
            if op == "contains":
                raise ValueError(f"{name} is a number; use = > >= < <=")
            where.append(f"{col} {OPS[op]} ?")
        elif op == "contains":
            value = str(value)
            where.append(f"{col} LIKE ? ESCAPE '\\'")
            params.append("%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
            text.append(f"{name} contains {value}")
            continue
        else:
            if op in ("=", "!="):
                value = _value(frm, name, col, value)
            elif name != "recorded_date":
                raise ValueError(f"{name} can only be compared with =, != or contains")
            where.append(f"{col} {OPS[op]} ? COLLATE NOCASE")
        params.append(value)
        text.append(f"{name} {op} {value:g}" if isinstance(value, float) else f"{name} {op} {value}")
    return where, params, text


def _scope(ctx: dict, scoped: bool) -> tuple[str, tuple, str]:
    everyone = db.one("SELECT COUNT(*) AS n FROM students")["n"]
    if not scoped or ctx["role"] == "admin":
        return "1=1", (), f"all {everyone} students of the college"
    clause, params = access.student_scope_sql(ctx)
    if ctx["role"] == "student":
        return clause, params, "your own record only"
    n = db.query(f"SELECT COUNT(*) AS n FROM students s WHERE {clause}", params)[0]["n"]
    return clause, params, f"the {n} students you may view, not all {everyone} students of the college"


def query(ctx: dict, dataset: str, operation: str, field: str = "", filters=None, group_by: str = "", limit: int = 10, scoped: bool = True) -> dict:
    """One exact answer. Raises ValueError with a usable explanation when the request makes no sense."""
    if dataset not in DATASETS:
        raise ValueError(f"unknown dataset. Datasets: {', '.join(DATASETS)}")
    if operation not in OPERATIONS:
        raise ValueError(f"unknown operation. Operations: {', '.join(OPERATIONS)}")
    frm, fields, numeric, shown, tie = DATASETS[dataset]
    group_by = "" if group_by in (None, "", "none") else group_by
    if group_by and group_by not in fields:
        raise ValueError(f"cannot group by {group_by}. Fields: {', '.join(fields)}")
    where, params, text = _conditions(frm, fields, numeric, filters)
    condition = ", ".join(text) or "no filter"
    out = {"dataset": dataset, "operation": operation, "filters": condition}
    people = dataset in ("students", "marks", "entries")
    if people:
        clause, scope_params, out["covers"] = _scope(ctx, scoped)
        full_where, full_params = [clause, *where], [*scope_params, *params]
    else:
        full_where, full_params = where or ["1=1"], params
    tail = f"FROM {frm} WHERE {' AND '.join(full_where)}"
    try:
        limit = max(1, min(int(limit or 10), MAX_ROWS))
    except (TypeError, ValueError):
        limit = 10
    n = db.query(f"SELECT COUNT(*) AS n{', COUNT(DISTINCT s.student_id) AS people' if people else ''} {tail}", tuple(full_params))[0]
    out["matching_records"] = n["n"]
    if dataset in ("marks", "entries"):
        out["different_students"] = n["people"]
    what = f"{dataset} ({condition})" if text else dataset
    covers = f" Covers {out['covers']}." if people else ""

    if operation == "average" or (operation in ("highest", "lowest") and field != "grade"):
        if field not in numeric:
            raise ValueError(f"{operation} needs a numeric field: {', '.join(sorted(numeric)) or 'none in this dataset'}")
    if group_by and operation in ("count", "average"):
        col, measure = fields[group_by], "COUNT(*)" if operation == "count" else f"ROUND(AVG({fields[field]}), 2)"
        rows = db.query(f"SELECT {col} AS {group_by}, {measure} AS value {tail} GROUP BY 1 ORDER BY 1 LIMIT {MAX_ROWS}", tuple(full_params))
        out["groups"] = rows
        label = operation if operation == "count" else f"average {field}"
        out["summary"] = f"{label} of {what} by {group_by}: " + "; ".join(f"{r[group_by]} {r['value']}" for r in rows) + "." + covers
    elif operation == "count":
        out["value"] = n["n"]
        extra = f" ({n['people']} different students)" if dataset in ("marks", "entries") else ""
        out["summary"] = f"{n['n']} {what}{extra}.{covers}"
    elif operation == "average":
        out["value"] = db.query(f"SELECT ROUND(AVG({fields[field]}), 2) AS v {tail}", tuple(full_params))[0]["v"]
        out["summary"] = f"average {field} of {n['n']} {what}: {out['value']}.{covers}"
    else:
        cols = ", ".join(f"{fields[c]} AS {c}" for c in dict.fromkeys([*shown, *([field] if field in fields else [])]))
        if operation == "list":
            rows = db.query(f"SELECT {cols} {tail} ORDER BY {tie} LIMIT ?", (*full_params, limit))
            out["summary"] = f"{n['n']} {what}, {len(rows)} listed.{covers}"
        else:
            col, high = _GRADE_RANK if field == "grade" else fields[field], operation == "highest"
            best = db.query(f"SELECT {'MAX' if high else 'MIN'}({col}) AS v {tail}", tuple(full_params))[0]["v"]
            rows = db.query(f"SELECT {cols} {tail} ORDER BY {col} {'DESC' if high else 'ASC'}, {tie} LIMIT ?", (*full_params, limit)) if best is not None else []
            tied = db.query(f"SELECT COUNT(*) AS n {tail} AND {col} = ?", (*full_params, best))[0]["n"] if rows else 0
            if tied > len(rows):                       # everybody who shares first place belongs in the answer
                rows = db.query(f"SELECT {cols} {tail} AND {col} = ? ORDER BY {tie} LIMIT {MAX_ROWS}", (*full_params, best))
            out["value"], out["tied_for_first"] = (rows[0][field] if rows else None), tied
            first = rows[:min(tied, 5)]
            name = lambda r: " ".join(str(r[k]) for k in shown[:2]) + (f" {r['course_code']}" if dataset == "marks" else "")  # noqa: E731
            out["summary"] = (f"{operation} {field} of {what}: {out['value']}, " + ", ".join(map(name, first)) + (f" and {tied - 5} more" if tied > 5 else "") + "." if rows
                              else f"no matching {what}.") + covers
        out["rows"], out["rows_shown"] = rows, len(rows)

    # how many students each department and semester has is public already: the sign-in page lists every account with both
    if dataset == "students" and operation == "count" and scoped and ctx["role"] != "admin" and {f["field"] for f in filters or []} <= {"department", "semester"} and group_by in ("", "department", "semester"):
        w = " AND ".join(where) or "1=1"
        if group_by:
            col = fields[group_by]
            out["whole_college_groups"] = db.query(f"SELECT {col} AS {group_by}, COUNT(*) AS value FROM {frm} WHERE {w} GROUP BY 1 ORDER BY 1", tuple(params))
            out["summary"] = f"whole college, {what} by {group_by}: " + "; ".join(f"{r[group_by]} {r['value']}" for r in out["whole_college_groups"]) + "."
        else:
            out["whole_college_count"] = db.query(f"SELECT COUNT(*) AS n FROM {frm} WHERE {w}", tuple(params))[0]["n"]
            out["summary"] = f"{out['whole_college_count']} {what} in the whole college."
    return out
