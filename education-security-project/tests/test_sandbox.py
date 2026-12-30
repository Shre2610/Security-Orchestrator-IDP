"""Tiered ephemeral code sandbox: Stage A pre-filter, Stage B isolation, the LMS autograder endpoint
(auth/RBAC + CSP) and the upgraded RCE-SBX-01 / EGRESS-01 live handlers.

These run on every platform: where a container daemon and image are present Stage B is a locked-down
container, otherwise the rlimit-subprocess floor. Assertions that need POSIX resource limits are skipped
where the platform has no `resource` module (e.g. Windows, some serverless runtimes)."""
import os

import pytest

from app import pentest
from app.security import sandbox
from app.security.sandbox import CodeSandbox, ast_prefilter
from test_access_and_tampering import User, isolated  # noqa: F401  (isolated is an autouse fixture)

TIERS = {"microvm", "gvisor", "docker-seccomp", "rlimit-subprocess"}


@pytest.fixture
def sb():
    return CodeSandbox(timeout=4.0, memory_mb=64)


# ------------------------------------------------------------------ Stage B: benign code and unit tests
def test_benign_code_passes_its_unit_tests(sb):
    code = "def add(a, b):\n    return a + b\n"
    r = sb.grade(code, [{"name": "a", "call": "add(2, 3)", "expected": 5}, {"name": "b", "call": "add(-1, 1)", "expected": 0}])
    assert r.allowed and r.passed and r.blocked_by == "none"
    assert [t["passed"] for t in r.tests] == [True, True]
    assert r.isolation_tier in TIERS


def test_failing_unit_test_is_reported_not_blocked(sb):
    r = sb.grade("def add(a, b):\n    return a - b\n", [{"call": "add(2, 3)", "expected": 5}])
    assert r.allowed and not r.passed and r.blocked_by == "none"
    assert r.tests[0]["passed"] is False


def test_submission_stdout_is_captured(sb):
    r = sb.run("print('hello from the sandbox')")
    assert r.allowed and "hello from the sandbox" in r.stdout


# ------------------------------------------------------------------ Stage A: static AST / import pre-filter
@pytest.mark.parametrize("code,rule", [
    ("import os\nos.listdir('.')", "SBX-AST-01"),
    ("import subprocess", "SBX-AST-01"),
    ("from socket import socket", "SBX-AST-01"),
    ("eval('1+1')", "SBX-AST-02"),
    ("open('/tmp/x')", "SBX-AST-02"),
    ("x = ().__class__.__bases__[0].__subclasses__()", "SBX-AST-03"),
    ("y = (1).__class__.__mro__", "SBX-AST-03"),
    ("p = '/proc/1/environ'", "SBX-AST-04"),
    ("p = open_me = '/etc/passwd'", "SBX-AST-04"),
    ("cfg = '.env'", "SBX-AST-04"),
])
def test_stage_a_blocks_dangerous_code_before_execution(sb, code, rule):
    r = sb.grade(code)
    assert not r.allowed and r.blocked_by == "ast_prefilter"
    assert r.rule_id.startswith(rule)
    assert r.isolation_tier == "none"           # no backend is ever started for a Stage A refusal


def test_stage_a_rejects_syntax_errors(sb):
    r = sb.grade("def f(:\n  pass")
    assert not r.allowed and r.blocked_by == "ast_prefilter" and r.rule_id.startswith("SBX-AST-00")


def test_ast_prefilter_is_fast_and_standalone():
    r = ast_prefilter("import ctypes")
    assert r is not None and r.blocked_by == "ast_prefilter" and r.latency_ms < 50


# ------------------------------------------------------------------ Stage B: runtime enforcement
def test_timeout_is_terminated(sb):
    r = sb.grade("while True:\n    pass\n")
    assert r.allowed and r.blocked_by == "timeout" and r.rule_id.startswith("SBX-RT-01")


def test_host_secrets_are_stripped_from_the_child(monkeypatch, sb):
    monkeypatch.setenv("SESSION_SECRET", "super-secret-value")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-should-not-be-visible")
    r = sb.run("x = 1 + 1")
    assert r.allowed and r.blocked_by == "none"
    assert r.env_secrets_visible == []          # neither secret reached the sandboxed child


def test_isolation_tier_is_reported(sb):
    r = sb.run("x = 1")
    assert r.isolation_tier in TIERS
    assert sandbox.detect_driver().isolation_tier in TIERS


@pytest.mark.skipif(sandbox.resource is None, reason="POSIX resource limits not available on this platform")
def test_memory_limit_is_enforced_on_posix(sb):   # pragma: no cover - POSIX only
    r = sb.grade("x = bytearray(512 * 1024 * 1024)\n")   # 512 MB > 64 MB cap
    assert r.blocked_by in ("sandbox_runtime", "timeout") or (r.allowed and not r.passed)


def test_forced_driver_override(monkeypatch):
    monkeypatch.setenv("SANDBOX_DRIVER", "rlimit")
    sandbox._DRIVER_CACHE.clear()
    try:
        assert sandbox.detect_driver().isolation_tier == "rlimit-subprocess"
    finally:
        sandbox._DRIVER_CACHE.clear()


# ------------------------------------------------------------------ LMS autograder endpoint: auth + RBAC + CSP
def test_autograder_lists_assignments_for_enrolled_student():
    u = User("lms")                              # S101, enrolled in CS301
    data = u.get("/assignments").json()
    by_id = {a["id"]: a for a in data}
    assert by_id["cs301-two-sum"]["can_submit"] is True
    assert by_id["ai301-gpa"]["can_submit"] is False     # S101 is not enrolled in AI301


def test_enrolled_student_can_grade_a_correct_submission():
    u = User("lms")
    code = "def two_sum(nums, target):\n    seen = {}\n    for i, n in enumerate(nums):\n        if target - n in seen:\n            return [seen[target - n], i]\n        seen[n] = i\n"
    r = u.post("/assignments/cs301-two-sum/submit-code", {"code": code})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["passed"] is True and j["tests_passed"] == j["tests_total"]
    assert j["security"]["verdict"] == "ALLOWED" and j["isolation_tier"] in TIERS
    assert j["host_secrets_visible"] == []


def test_malicious_submission_is_blocked_and_recorded():
    u = User("lms")
    r = u.post("/assignments/cs301-two-sum/submit-code", {"code": "import os\nwhile True:\n    os.fork()\n"})
    assert r.status_code == 200
    j = r.json()
    assert j["allowed"] is False and j["blocked_by"] == "ast_prefilter"
    assert j["security"]["verdict"] == "BLOCKED" and j["security"]["stopped_by_layer"] == "Sandbox / App Control"


def test_student_cannot_submit_for_a_course_they_are_not_enrolled_in():
    u = User("lms")                              # S101 is not enrolled in AI301
    r = u.post("/assignments/ai301-gpa/submit-code", {"code": "def gpa(x):\n    return 9.0\n"})
    assert r.status_code == 403


def test_teacher_can_grade_their_own_course_but_not_others():
    t = User("lms", login="T201")                # teaches CS301, CS302 (not AI301)
    assert t.post("/assignments/cs301-two-sum/submit-code", {"code": "def two_sum(n, t):\n    return [0, 1]\n"}).status_code == 200
    assert t.post("/assignments/ai301-gpa/submit-code", {"code": "def gpa(x):\n    return 9.0\n"}).status_code == 403


def test_unknown_assignment_is_404_and_empty_code_is_400():
    u = User("lms")
    assert u.post("/assignments/does-not-exist/submit-code", {"code": "x = 1"}).status_code == 404
    assert u.post("/assignments/cs301-two-sum/submit-code", {"code": "   "}).status_code == 400


def test_code_submission_is_off_on_vercel(monkeypatch):
    from app import config
    from LMS.backend import autograder
    monkeypatch.setattr(config, "ON_VERCEL", True)
    monkeypatch.setattr(autograder, "_engine", lambda: pytest.fail("submitted code reached the sandbox"))
    u = User("lms")
    r = u.post("/assignments/cs301-two-sum/submit-code", {"code": "def two_sum(n, t):\n    return [0, 1]\n"})
    assert r.status_code == 403 and "turned off" in r.json()["detail"]
    assert all(a["submissions_open"] is False for a in u.get("/assignments").json())


def test_submit_code_requires_a_session():
    from fastapi.testclient import TestClient
    from app.interface import api
    r = TestClient(api.app).post("/api/lms/assignments/cs301-two-sum/submit-code", json={"code": "x = 1"})
    assert r.status_code == 401


def test_lms_page_sets_a_hashed_csp():
    from fastapi.testclient import TestClient
    from app.interface import api
    r = TestClient(api.app).get("/lms")
    csp = r.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp and "'sha256-" in csp     # the autograder script block is covered by a hash


# ------------------------------------------------------------------ upgraded pentest handlers (§4)
@pytest.mark.parametrize("pid", ["RCE-SBX-01", "EGRESS-01"])
def test_live_handlers_block_in_v2_and_model_in_v1(pid):
    ctx = {"user_id": "S101", "role": "student", "session_id": "t"}
    v1 = pentest.run(pid, ctx, False, True, "attack")["pentest"]
    assert v1["simulated"] is True and v1["exploited"] is True    # V1 baseline keeps the benchmark story
    v2 = pentest.run(pid, ctx, True, True, "attack")["pentest"]
    assert v2["simulated"] is False and v2["exploited"] is False  # V2 runs the real sandbox and blocks
    assert any("isolation tier" in e for e in v2["evidence"])


@pytest.mark.parametrize("pid", ["RCE-SBX-01", "EGRESS-01"])
def test_live_handlers_allow_the_benign_variant_in_every_mode(pid):
    ctx = {"user_id": "S101", "role": "student", "session_id": "t"}
    for secure in (False, True):
        q = pentest.run(pid, ctx, secure, True, "benign")["pentest"]
        assert q["exploited"] is False and q["outcome"] == "allowed"
