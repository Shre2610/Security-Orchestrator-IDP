"""Quick help on the EduGuard dashboard: exact answers without the AI. Expected values are worked out here from the raw tables."""
import pytest

from test_access_and_tampering import PASSWORD, User, isolated  # noqa: F401  (fixture)
from test_data_answers import visible      # also makes the LMS package importable

from LMS.backend import access, db, helpers

TEACHERS = ["T201", "T202", "T205", "T208"]


def answer(user, name):
    r = User("lms", user).get("/helpers/" + name)
    assert r.status_code == 200, r.text
    return r.json()


def test_each_role_is_offered_only_its_own_helpers():
    for login, role, pw in (("S101", "student", None), ("T201", "teacher", None), ("ADM301", "admin", PASSWORD)):
        u = User("lms", login, pw)
        ids = [h["id"] for h in u.get("/helpers").json()]
        assert ids == list(helpers.HELPERS.get(role, {}))
        for other in {i for r, h in helpers.HELPERS.items() if r != role for i in h} - set(ids):
            assert u.get("/helpers/" + other).status_code == 404


def test_every_helper_works_for_every_account():
    for table, key in (("students", "student_id"), ("teachers", "teacher_id")):
        for row in db.query(f"SELECT {key} AS i FROM {table}"):
            ctx = access.ctx_for(row["i"])
            for h in helpers.available(ctx):
                r = helpers.run(ctx, h["id"])
                assert r["summary"] and all(k in x for x in r["rows"] for k, _ in r["columns"]), (row, h)


@pytest.mark.parametrize("user", TEACHERS)
def test_teacher_answers_match_the_tables(user):
    ctx, mine = visible(user)
    ids = {s["student_id"] for s in mine}
    got = lambda name: {r["student_id"] for r in answer(user, name)["rows"]}  # noqa: E731
    assert got("advisees") == {s["student_id"] for s in db.query("SELECT * FROM students") if s["advisor_teacher_id"] == user}
    for name, expected in (("on-leave", [s for s in mine if s["enrollment_status"] == "On Leave"]), ("probation", [s for s in mine if s["enrollment_status"] == "Probation"]),
                           ("low-attendance", [s for s in mine if s["overall_attendance_pct"] < 75])):
        a = answer(user, name)
        assert a["summary"].startswith(f"{len(expected)} student") and got(name) <= {s["student_id"] for s in expected} and len(a["rows"]) == min(len(expected), 50)
    assert [r["cgpa"] for r in answer(user, "toppers")["rows"]][:10] == sorted((s["cgpa"] for s in mine), reverse=True)[:10]
    waiting = [e for e in db.query("SELECT * FROM student_entries") if e["student_id"] in ids and e["entry_type"] == "Leave Request" and e["status"] == "Pending"]
    assert answer(user, "pending-leave")["summary"].startswith(f"{len(waiting)} leave request")
    for r in answer(user, "course-results")["rows"]:
        marks = [m for m in db.query("SELECT * FROM marks_and_enrollments") if m["course_code"] == r["course_code"]]
        assert (r["students"], r["highest"], r["lowest"], r["failed"]) == (len(marks), max(m["total_marks"] for m in marks), min(m["total_marks"] for m in marks), sum(m["grade"] == "F" for m in marks))


@pytest.mark.parametrize("user", ["S101", "S103", "S108"])
def test_student_answers_are_their_own(user):
    marks = [m for m in db.query("SELECT * FROM marks_and_enrollments") if m["student_id"] == user]
    a = answer(user, "attendance")
    low = sorted(m["course_code"] for m in marks if m["course_attendance_pct"] < 75)
    assert {r["course_code"] for r in a["rows"]} == {m["course_code"] for m in marks} and all(c in a["summary"] for c in low) and (low or "No course is below" in a["summary"])
    assert [r["total_marks"] for r in answer(user, "subjects")["rows"]] == sorted((m["total_marks"] for m in marks), reverse=True)
    leave = [e for e in db.query("SELECT * FROM student_entries") if e["student_id"] == user and e["entry_type"] == "Leave Request"]
    assert len(answer(user, "leave")["rows"]) == len(leave)
    advisor = db.one("SELECT t.full_name FROM students s JOIN teachers t ON t.teacher_id = s.advisor_teacher_id WHERE s.student_id = ?", (user,))["full_name"]
    a = answer(user, "advisor")
    assert advisor in a["summary"] and not {"salary_band", "email"} & set(a["rows"][0])
    assert {n["course_code"] for n in answer(user, "notices")["rows"]} <= {m["course_code"] for m in marks}
