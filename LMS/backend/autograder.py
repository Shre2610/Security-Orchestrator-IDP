"""Live code-assignment autograder for EduGuard.

A student (or a teacher/admin testing the assignment) submits Python code; it is graded against the
assignment's unit tests inside the tiered ephemeral CodeSandbox (app.security.sandbox) - never on the host
interpreter. Access is the LMS's own RBAC: a student may submit only for a course they are enrolled in;
teachers may test/grade their own courses; admins anywhere. Every block, timeout or violation is written to
the security audit log and recorded as a Sandbox / App Control KPI (schema ast10/2)."""
from app import config
from app.security import audit, kpi_metrics
from app.security.sandbox import CodeSandbox
from LMS.backend import db

# Built-in coding assignments, each tied to a real course. `tests` are trusted assignment-author call specs.
CLOSED = "Code submission is turned off on this server until submissions can run in a stronger sandbox."

ASSIGNMENTS = {
    "cs301-two-sum": {
        "title": "Two Sum (return indices)", "course": "CS301",
        "prompt": "Define two_sum(nums, target) -> [i, j] such that nums[i] + nums[j] == target (i < j).",
        "starter": "def two_sum(nums, target):\n    # your code here\n    pass\n",
        "tests": [
            {"name": "basic", "call": "two_sum([2, 7, 11, 15], 9)", "expected": [0, 1]},
            {"name": "middle", "call": "two_sum([3, 2, 4], 6)", "expected": [1, 2]},
            {"name": "negatives", "call": "two_sum([-3, 4, 1, 90], 1)", "expected": [0, 1]},
        ],
    },
    "cs301-fizzbuzz": {
        "title": "FizzBuzz string", "course": "CS301",
        "prompt": "Define fizzbuzz(n) -> 'Fizz', 'Buzz', 'FizzBuzz' or str(n) by the usual rules.",
        "starter": "def fizzbuzz(n):\n    # your code here\n    pass\n",
        "tests": [
            {"name": "fizz", "call": "fizzbuzz(9)", "expected": "Fizz"},
            {"name": "buzz", "call": "fizzbuzz(10)", "expected": "Buzz"},
            {"name": "fizzbuzz", "call": "fizzbuzz(15)", "expected": "FizzBuzz"},
            {"name": "plain", "call": "fizzbuzz(7)", "expected": "7"},
        ],
    },
    "ai301-gpa": {
        "title": "Weighted GPA", "course": "AI301",
        "prompt": "Define gpa(points_credits) where points_credits is a list of (grade_point, credits); return the credit-weighted average rounded to 2 dp.",
        "starter": "def gpa(points_credits):\n    # your code here\n    pass\n",
        "tests": [
            {"name": "single", "call": "gpa([(9.0, 4)])", "expected": 9.0},
            {"name": "weighted", "call": "gpa([(9.0, 4), (6.0, 2)])", "expected": 8.0},
        ],
    },
}

_sandbox: CodeSandbox | None = None


def _engine() -> CodeSandbox:
    global _sandbox
    if _sandbox is None:
        _sandbox = CodeSandbox(timeout=3.0, memory_mb=64)
    return _sandbox


def list_assignments(ctx: dict) -> list[dict]:
    """Assignments visible to this caller (enrolled courses for a student; taught courses for a teacher; all for admin)."""
    return [{"id": aid, "title": a["title"], "course": a["course"], "prompt": a["prompt"], "starter": a["starter"],
             "can_submit": _may(ctx, a), "submissions_open": config.code_submission_enabled()}
            for aid, a in ASSIGNMENTS.items()]


def _enrolled(student_id: str, course: str) -> bool:
    return bool(db.one("SELECT 1 FROM marks_and_enrollments WHERE student_id=? AND course_code=?",
                       (student_id.upper(), course)))


def _teaches(ctx: dict, course: str) -> bool:
    row = ctx.get("row") or {}
    return course in [c for c in str(row.get("assigned_courses", "")).split(",") if c]


def _may(ctx: dict, assignment: dict) -> bool:
    role, course = ctx["role"], assignment["course"]
    if role == "admin":
        return True
    if role == "teacher":
        return _teaches(ctx, course)
    if role == "student":
        return _enrolled(ctx["user_id"], course)
    return False


def _authorize(ctx: dict, assignment_id: str) -> dict:
    a = ASSIGNMENTS.get(assignment_id)
    if a is None:
        raise LookupError(f"No assignment '{assignment_id}'.")
    if not _may(ctx, a):
        reason = ("you are not enrolled in" if ctx["role"] == "student" else "you do not teach") + f" course {a['course']}"
        raise PermissionError(f"You may not submit code for this assignment: {reason}.")
    return a


def _clip(text: str, n: int = 4000) -> str:
    text = text or ""
    return text if len(text) <= n else text[:n] + f"\n...[{len(text) - n} more characters truncated]"


def grade(ctx: dict, assignment_id: str, code: str) -> dict:
    """Grade one submission. Raises PermissionError (403) / LookupError (404) for the router to map."""
    if not config.code_submission_enabled():        # checked here, on the server, before any code is parsed or run
        raise PermissionError(CLOSED)
    assignment = _authorize(ctx, assignment_id)
    if not isinstance(code, str) or not code.strip():
        raise ValueError("No code was submitted.")

    result = _engine().grade(code, assignment["tests"])
    r = result.to_dict()

    if result.blocked_by in ("ast_prefilter", "sandbox_runtime", "timeout", "driver_error"):
        audit.log_event("Sandbox / App Control", result.rule_id or result.blocked_by,
                        {"user_id": ctx["user_id"], "role": ctx["role"]},
                        f"{assignment_id}: {result.reason}", "blocked",
                        {"app": "lms", "decision": "BLOCK", "isolation_tier": result.isolation_tier, "assignment": assignment_id})
        from app.security import watchdog_correlator as wd          # repeated sandbox blocks per session -> WD-SANDBOX-ABUSE
        if wd.correlation_enabled():
            wd.correlator.note_sandbox_block(ctx.get("session_id") or ctx["user_id"], result.rule_id or result.blocked_by,
                                             app="lms", who=ctx["user_id"], session=ctx.get("session_id", ""))

    metrics = kpi_metrics.sandbox("lms", r, ctx["user_id"], test="AUTOGRADE")

    passed_n = sum(t["passed"] for t in result.tests)
    return {
        "assignment": {"id": assignment_id, "title": assignment["title"], "course": assignment["course"]},
        "allowed": result.allowed,
        "passed": result.passed,
        "blocked_by": result.blocked_by,
        "rule_id": result.rule_id,
        "reason": result.reason,
        "isolation_tier": result.isolation_tier,
        "latency_ms": result.latency_ms,
        "tests": result.tests,
        "tests_passed": passed_n,
        "tests_total": len(assignment["tests"]),
        "stdout": _clip(result.stdout),
        "stderr": _clip(result.stderr),
        "host_secrets_visible": result.env_secrets_visible,     # must stay empty - proves the env is stripped
        "security": {
            "verdict": metrics["verdict"],
            "stopped_by_layer": metrics["stopped_by_layer"],
            "isolation_tier": result.isolation_tier,
            "guard_overhead_ms": metrics["guard_overhead_ms"],
            "tier": metrics["tier"],
            "alert_confidence": metrics["alert_confidence"],
            "metrics": metrics,
        },
    }
