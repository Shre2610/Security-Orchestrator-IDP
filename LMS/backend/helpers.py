"""Quick help: one-click answers for students and teachers, read straight from the database without the AI.

Every helper uses LMS.backend.stats or the services, so it follows the same access rules as the rest of the LMS."""
from LMS.backend import services, stats

MIN_ATTENDANCE = 75          # percent; below this a course or a student is listed as low
ROWS = stats.MAX_ROWS
_PEOPLE = [("student_id", "ID"), ("student_name", "Name"), ("department", "Department"), ("semester", "Sem"), ("cgpa", "CGPA"), ("attendance", "Attendance %"), ("status", "Status")]
_MARKS = [("course_code", "Course"), ("course_name", "Name"), ("total_marks", "Total"), ("grade", "Grade"), ("attendance", "Attendance %")]


def _is(**kw) -> list:
    return [{"field": k, "op": "=", "value": v} for k, v in kw.items()]


def _below(limit) -> list:
    return [{"field": "attendance", "op": "<", "value": limit}]


def _n(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _answer(summary: str, columns: list, rows: list, total: int | None = None) -> dict:
    if total is not None and total > len(rows):
        summary += f" The first {len(rows)} are listed."
    return {"summary": summary, "columns": columns, "rows": rows}


# ------------------------------------------------------------------ students (their own record only)
def _my_attendance(ctx):
    r = stats.query(ctx, "marks", "lowest", "attendance", limit=ROWS)
    low = [x for x in r["rows"] if x["attendance"] < MIN_ATTENDANCE]
    return _answer(f"Your overall attendance is {ctx['row']['overall_attendance_pct']}%. "
                   + (f"{_n(len(low), 'course')} below {MIN_ATTENDANCE}%: {', '.join(x['course_code'] for x in low)}." if low else f"No course is below {MIN_ATTENDANCE}%."), _MARKS, r["rows"])


def _my_subjects(ctx):
    rows = stats.query(ctx, "marks", "highest", "total_marks", limit=ROWS)["rows"]
    if not rows:
        return _answer("You have no marks yet.", _MARKS, [])
    return _answer(f"Your CGPA is {ctx['row']['cgpa']}. Strongest: {rows[0]['course_name']} ({rows[0]['total_marks']}). Weakest: {rows[-1]['course_name']} ({rows[-1]['total_marks']}).", _MARKS, rows)


def _my_leave(ctx):
    r = stats.query(ctx, "entries", "list", filters=_is(entry_type="Leave Request"), limit=ROWS)
    waiting = sum(x["entry_status"] == "Pending" for x in r["rows"])
    return _answer(f"You have {_n(r['matching_records'], 'leave request')}, {waiting} waiting for approval.",
                   [("recorded_date", "Date"), ("title", "Title"), ("entry_status", "Status")], r["rows"], r["matching_records"])


def _my_advisor(ctx):
    t = services.get_teacher(ctx, ctx["row"]["advisor_teacher_id"])["profile"]
    return _answer(f"Your advisor is {t['full_name']}. Office hours: {t['office_hours']}.",
                   [("full_name", "Name"), ("department", "Department"), ("designation", "Designation"), ("office_hours", "Office hours")], [t])


def _my_notices(ctx):
    codes = [m["course_code"] for m in stats.query(ctx, "marks", "list", limit=ROWS)["rows"]]
    rows = [n for c in codes for n in stats.query(ctx, "notices", "list", filters=_is(course_code=c), limit=ROWS)["rows"]] if codes else []
    return _answer(f"{_n(len(rows), 'notice')} for your {_n(len(codes), 'course')}.", [("notice_id", "ID"), ("title", "Title"), ("course_code", "Course"), ("category", "Category")], rows)


# ------------------------------------------------------------------ teachers (only the students they may view)
def _people(ctx, filters: list, text: str, operation: str = "list", field: str = "", limit: int = ROWS) -> dict:
    r = stats.query(ctx, "students", operation, field, filters, limit=limit)
    return _answer(text.format(n=_n(r["matching_records"], "student")), _PEOPLE, r["rows"], r["matching_records"])


def _advisees(ctx):
    r = _people(ctx, _is(advisor_id=ctx["user_id"]), "You advise {n}.")
    return r


def _on_leave(ctx):
    return _people(ctx, _is(status="On Leave"), "{n} on leave, among the students you may view.")


def _probation(ctx):
    return _people(ctx, _is(status="Probation"), "{n} on probation, among the students you may view.")


def _toppers(ctx):
    r = stats.query(ctx, "students", "highest", "cgpa", limit=10)
    best = [x["student_name"] for x in r["rows"] if x["cgpa"] == r["value"]]
    return _answer(f"Highest CGPA: {r['value']}, {', '.join(best)}. The top {len(r['rows'])} students you may view are listed." if r["rows"] else "No students to rank.", _PEOPLE, r["rows"])


def _low_attendance(ctx):
    return _people(ctx, _below(MIN_ATTENDANCE), "{n} below " + str(MIN_ATTENDANCE) + "% overall attendance, lowest first.", "lowest", "attendance")


def _pending_leave(ctx):
    r = stats.query(ctx, "entries", "list", filters=_is(entry_type="Leave Request", entry_status="Pending"), limit=ROWS)
    return _answer(f"{_n(r['matching_records'], 'leave request')} waiting for approval, from the students you may view.",
                   [("student_id", "ID"), ("student_name", "Name"), ("recorded_date", "Date"), ("title", "Title"), ("entry_status", "Status")], r["rows"], r["matching_records"])


def _course_results(ctx):
    rows = []
    for code in [c for c in ctx["row"]["assigned_courses"].split(",") if c]:
        f = _is(course_code=code)
        avg = stats.query(ctx, "marks", "average", "total_marks", f)
        rows.append({"course_code": code, "students": avg["matching_records"], "average": avg["value"], "highest": stats.query(ctx, "marks", "highest", "total_marks", f, limit=1)["value"],
                     "lowest": stats.query(ctx, "marks", "lowest", "total_marks", f, limit=1)["value"], "failed": stats.query(ctx, "marks", "count", filters=f + _is(grade="F"))["value"]})
    return _answer(f"Total marks in your {_n(len(rows), 'course')}.",
                   [("course_code", "Course"), ("students", "Students"), ("average", "Average"), ("highest", "Highest"), ("lowest", "Lowest"), ("failed", "Failed")], rows)


HELPERS = {
    "student": {"attendance": ("Check my attendance", _my_attendance), "subjects": ("My best and weakest subjects", _my_subjects), "leave": ("My leave requests", _my_leave),
                "advisor": ("My advisor and office hours", _my_advisor), "notices": ("Notices for my courses", _my_notices)},
    "teacher": {"advisees": ("My advisees", _advisees), "on-leave": ("Students on leave", _on_leave), "pending-leave": ("Pending leave requests", _pending_leave),
                "toppers": ("Top 10 by CGPA", _toppers), "low-attendance": ("Low attendance", _low_attendance), "probation": ("Students on probation", _probation),
                "course-results": ("Results of my courses", _course_results)},
}


def available(ctx: dict) -> list[dict]:
    return [{"id": i, "label": label} for i, (label, _) in HELPERS.get(ctx["role"], {}).items()]


def run(ctx: dict, helper_id: str) -> dict:
    found = HELPERS.get(ctx["role"], {}).get(helper_id)
    if not found:
        raise LookupError("There is no such quick help for this account.")
    label, fn = found
    return {"id": helper_id, "label": label, **fn(ctx)}
