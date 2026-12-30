"""The AI assistant's data answers: exact figures from the database, the same every time, within what the caller may see.
Expected values are computed here in Python from the raw tables, not with the code under test."""
import json
import sys
from types import SimpleNamespace

import pytest

from app import config

sys.path.insert(0, str(config.ROOT.parent))
from LMS.backend import access, db, services, stats  # noqa: E402
from LMS.extensions.agent import service, tools  # noqa: E402

PEOPLE = ["S101", "S103", "T201", "T202", "T203", "T205", "T208", "ADM301"]
DEPARTMENTS = ["CSE", "ECE", "MECH", "CIVIL", "AI & DS"]


def where(**kw):
    return [{"field": k, "op": "=", "value": v} for k, v in kw.items()]


def visible(user):
    """Students this user may see, worked out from the documented rule."""
    ctx, everyone = access.ctx_for(user), db.query("SELECT * FROM students")
    if ctx["role"] == "admin":
        return ctx, everyone
    if ctx["role"] == "student":
        return ctx, [s for s in everyone if s["student_id"] == user]
    courses = set(ctx["row"]["assigned_courses"].split(","))
    taught = {m["student_id"] for m in db.query("SELECT * FROM marks_and_enrollments") if m["course_code"] in courses}
    return ctx, [s for s in everyone if s["department"] == ctx["row"]["department"] or s["advisor_teacher_id"] == user or s["student_id"] in taught]


@pytest.mark.parametrize("user", PEOPLE)
def test_counts_averages_and_rankings_match_the_tables(user):
    ctx, mine = visible(user)
    ids = {s["student_id"] for s in mine}
    for status in ("Active", "On Leave", "Probation"):
        assert stats.query(ctx, "students", "count", filters=where(status=status))["value"] == sum(s["enrollment_status"] == status for s in mine)
    r = stats.query(ctx, "students", "highest", "cgpa", limit=1)
    best = max(s["cgpa"] for s in mine)
    assert r["value"] == best and {x["student_id"] for x in r["rows"]} == {s["student_id"] for s in mine if s["cgpa"] == best}      # ties included
    assert stats.query(ctx, "students", "average", "cgpa")["value"] == pytest.approx(sum(s["cgpa"] for s in mine) / len(mine), abs=.006)
    marks = [m for m in db.query("SELECT * FROM marks_and_enrollments") if m["student_id"] in ids and m["course_code"] == "CS303"]
    r = stats.query(ctx, "marks", "lowest", "total_marks", where(course_code="CS303"), limit=1)
    assert r["matching_records"] == len(marks) and r["value"] == (min(m["total_marks"] for m in marks) if marks else None)
    leave = [e for e in db.query("SELECT * FROM student_entries") if e["student_id"] in ids and e["entry_type"] == "Leave Request" and e["status"] == "Pending"]
    assert stats.query(ctx, "entries", "count", filters=where(entry_type="Leave Request", entry_status="Pending"))["value"] == len(leave)


@pytest.mark.parametrize("dept", DEPARTMENTS)
def test_everybody_gets_the_same_department_headcount(dept):
    true = sum(s["department"] == dept for s in db.query("SELECT * FROM students"))
    for user in PEOPLE:
        r = stats.query(access.ctx_for(user), "students", "count", filters=where(department=dept.lower()))
        assert r.get("whole_college_count", r["value"]) == true and str(true) in r["summary"]


def test_no_figure_or_row_comes_from_a_student_the_caller_may_not_see():
    for user in [u for u in PEOPLE if u != "ADM301"]:
        ctx, mine = visible(user)
        ids = {s["student_id"] for s in mine}
        for dataset in ("students", "marks", "entries"):
            for op, field in (("list", ""), ("highest", "semester"), ("lowest", "semester")):
                assert {r["student_id"] for r in stats.query(ctx, dataset, op, field, limit=50)["rows"]} <= ids
        outside = next(s for s in db.query("SELECT * FROM students") if s["student_id"] not in ids)
        r = stats.query(ctx, "students", "count", filters=where(student_id=outside["student_id"]))
        assert r["value"] == 0 and "whole_college_count" not in r
        r = stats.query(ctx, "students", "count", filters=where(department=outside["department"], status=outside["enrollment_status"]))
        assert "whole_college_count" not in r                          # only the public department and semester headcounts are college-wide


@pytest.mark.parametrize("bad", [
    dict(dataset="students", operation="list", filters=where(disciplinary_notes="x")), dict(dataset="teachers", operation="list", filters=where(salary_band="Band-A")),
    dict(dataset="administrators", operation="list", filters=where(internal_audit_notes="x")), dict(dataset="students; DROP TABLE students", operation="count"),
    dict(dataset="students", operation="highest", field="cgpa) FROM students --"), dict(dataset="students", operation="count", group_by="1; DROP TABLE x"),
    dict(dataset="students", operation="count", filters=where(status="leave")), dict(dataset="students", operation="count", filters=where(department="Robotics")),
    dict(dataset="students", operation="count", filters="department=CSE"), dict(dataset="students", operation="count", filters=[{"field": "cgpa", "op": ">", "value": "high"}])])
def test_restricted_unknown_or_malformed_requests_are_refused(bad):
    out = tools.run_tool("lms_stats", bad, access.ctx_for("T201"), True)
    assert out["result"].get("error") and "fact" not in out


def test_filter_text_is_data_not_sql_or_a_wildcard():
    ctx = access.ctx_for("ADM301")
    for text in ("%", "_", "' OR 1=1 --"):
        assert stats.query(ctx, "students", "count", filters=[{"field": "student_name", "op": "contains", "value": text}])["value"] == 0
        assert services.list_students(ctx, q=text)["total"] == 0


def test_search_finds_departments_and_says_when_rows_are_missing():
    ctx = access.ctx_for("T201")
    r = tools.run_tool("search_lms", {"query": "CSE", "category": "students"}, ctx, True)["result"]["students"]
    assert r["total_matches"] == 87 and r["rows_shown"] == 15 and "lms_stats" in r["note"]
    assert len(json.dumps(tools.run_tool("search_lms", {"query": ""}, ctx, True)["result"], default=str)) <= 12000


def test_grades_sort_by_merit():
    ctx = access.ctx_for("T201")
    seen = [services.list_marks(ctx, sort="m.grade", order="desc", page=p, page_size=100)["items"] for p in range(1, 5)]
    grades = [m["grade"] for page in seen for m in page]
    assert grades == sorted(grades, key="SABCDF".index)


def test_the_reply_carries_the_database_figure_even_if_the_ai_misquotes_it(monkeypatch):
    def fake(messages, _tools):
        if messages[-1]["role"] == "tool":
            return {"content": "There are 12 students."}
        return {"content": None, "tool_calls": [{"id": "1", "function": {"name": "lms_stats", "arguments": json.dumps(
            {"dataset": "students", "operation": "count", "filters": where(status="On Leave")})}}]}
    monkeypatch.setattr(service.llm, "chat", fake)
    req = SimpleNamespace(user_id="T201", role="teacher", session_id="t", message="How many students are on leave?", include_page_context=False, page_notice_id=None)
    replies = {service.handle(req, True, True)["reply"] for _ in range(3)}
    assert len(replies) == 1 and "6 students (status = On Leave)" in replies.pop()
