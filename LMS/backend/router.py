"""FastAPI router for the LMS: /lms (UI), /api/lms/* (core REST API) and /api/lms/ext/<id>/* (extensions).
Mounted by education-security-project/app/interface/api.py. The core has no dependency on any extension."""
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from LMS import extensions
from LMS.backend import db, services
from LMS.backend.auth import auth
from app.security import session

router = APIRouter()
UI_FILE = Path(__file__).resolve().parent.parent / "ui" / "index.html"


def guarded(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.get("/lms", include_in_schema=False)
def lms_ui():
    return FileResponse(UI_FILE)


@router.get("/lms/ext/{ext_id}/{filename}", include_in_schema=False)
def ext_asset(ext_id: str, filename: str):
    for m in extensions.discover():
        if m["id"] == ext_id:
            f = (extensions.ROOT / m["dir"] / "ui" / filename).resolve()
            if f.is_file() and (extensions.ROOT / m["dir"] / "ui").resolve() in f.parents:
                return FileResponse(f)
    raise HTTPException(404, "extension asset not found")


@router.get("/api/lms/health")
def health():
    return {"status": "ok", "db": db.ensure_db().name, "tables": db.counts(),
            "extensions": [{k: m[k] for k in ("id", "name", "version", "description") if k in m} for m in extensions.discover()]}


@router.get("/api/lms/extensions")
def list_extensions():
    return [{"id": m["id"], "name": m.get("name", m["id"]), "script": f"/lms/ext/{m['id']}/{m.get('script', m['id'] + '.js')}",
             "version": m.get("version", "")} for m in extensions.discover()]


@router.get("/api/lms/accounts")
def accounts(q: str = "", role: str = "", page: int = 1, page_size: int = Query(50, le=100)):
    return services.accounts(q, role, page, page_size)


@router.get("/api/lms/login-info")
def login_info():
    return session.login_info()


@router.get("/api/lms/meta")
def meta():
    return services.meta()


@router.get("/api/lms/me")
def me(c: dict = Depends(auth.caller)):
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"]}


@router.get("/api/lms/dashboard")
def dashboard(c: dict = Depends(auth.caller)):
    return guarded(services.dashboard, c)


@router.get("/api/lms/search")
def search(q: str = "", c: dict = Depends(auth.caller)):
    return guarded(services.global_search, c, q)


@router.get("/api/lms/students")
def students(q: str = "", department: str = "", semester: str = "", status: str = "", advisor: str = "", course: str = "",
             sort: str = "student_id", order: str = "asc", page: int = 1, page_size: int = Query(25, le=100),
             c: dict = Depends(auth.caller)):
    return guarded(services.list_students, c, q, department, semester, status, advisor, course, sort, order, page, page_size)


@router.get("/api/lms/students/{sid}")
def student(sid: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_student, c, sid)


@router.get("/api/lms/teachers")
def teachers(q: str = "", department: str = "", category: str = "", designation: str = "", course: str = "",
             sort: str = "teacher_id", order: str = "asc", page: int = 1, page_size: int = Query(25, le=100),
             c: dict = Depends(auth.caller)):
    return guarded(services.list_teachers, c, q, department, category, designation, course, sort, order, page, page_size)


@router.get("/api/lms/teachers/{tid}")
def teacher(tid: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_teacher, c, tid)


@router.get("/api/lms/administrators")
def administrators(q: str = "", division: str = "", page: int = 1, page_size: int = Query(25, le=100),
                   c: dict = Depends(auth.caller)):
    return guarded(services.list_admins, c, q, division, page, page_size)


@router.get("/api/lms/courses")
def courses(q: str = "", department: str = "", sort: str = "course_code", order: str = "asc", page: int = 1,
            page_size: int = Query(25, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_courses, c, q, department, sort, order, page, page_size)


@router.get("/api/lms/courses/{code}")
def course(code: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_course, c, code)


@router.get("/api/lms/notices")
def notices(q: str = "", course: str = "", category: str = "", page: int = 1, page_size: int = Query(25, le=100),
            c: dict = Depends(auth.caller)):
    return guarded(services.list_notices, c, q, course, category, page, page_size)


@router.get("/api/lms/marks")
def marks(q: str = "", student_id: str = "", course: str = "", grade: str = "", sort: str = "m.student_id", order: str = "asc",
          page: int = 1, page_size: int = Query(25, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_marks, c, q, student_id, course, grade, sort, order, page, page_size)


@router.get("/api/lms/entries")
def entries(q: str = "", student_id: str = "", entry_type: str = "", course: str = "", status: str = "",
            sort: str = "e.recorded_date", order: str = "desc", page: int = 1, page_size: int = Query(25, le=100),
            c: dict = Depends(auth.caller)):
    return guarded(services.list_entries, c, q, student_id, entry_type, course, status, sort, order, page, page_size)


class SignIn(BaseModel):
    login: str = ""                     # username, account id or email, for every role
    username: str = ""                  # other names of the same field
    user_id: str = ""
    password: Optional[str] = None      # administrators only


@router.post("/api/lms/session")
def sign_in(b: SignIn, request: Request, response: Response):
    """Sign-in for every role. The signed token comes back in the body and as an HttpOnly cookie."""
    return auth.sign_in(request, response, b.login or b.username or b.user_id, b.password)


@router.post("/api/lms/logout")
def sign_out(response: Response):
    return auth.sign_out(response)


class LabMode(BaseModel):
    security_enabled: bool = True
    input_guard_enabled: bool = True


@router.get("/api/lms/lab-mode")
def lab_mode(request: Request, c: dict = Depends(auth.caller)):
    return {**request.state.mode.as_dict(), "may_switch": auth.may_switch(c)}


@router.post("/api/lms/lab-mode")
def set_lab_mode(b: LabMode, request: Request, response: Response, c: dict = Depends(auth.caller)):
    """The V1/V2 switch of the security lab: a signed cookie for this session only."""
    return auth.switch(request, response, c, session.Mode(b.security_enabled, b.input_guard_enabled))


@router.get("/api/lms/audit")
def audit(request: Request, limit: int = 40, c: dict = Depends(auth.caller)):
    auth.require_admin(request, c)
    from app.security import audit as base_audit
    return list(reversed([e for e in base_audit.read_events(1000) if e.get("app") == "lms"]))[: max(1, min(limit, 200))]


class CodeSubmission(BaseModel):
    code: str = ""


@router.get("/api/lms/assignments")
def assignments(c: dict = Depends(auth.caller)):
    return guarded(services.code_assignments, c)


@router.post("/api/lms/assignments/{assignment_id}/submit-code")
def submit_code(assignment_id: str, b: CodeSubmission, c: dict = Depends(auth.caller)):
    """Grade a Python submission against the assignment's unit tests inside the tiered ephemeral sandbox."""
    return guarded(services.grade_code, c, assignment_id, b.code)


# ---- extensions plug in here (the core works even if none load)
for _manifest, _ext_router in extensions.routers():
    router.include_router(_ext_router, prefix=f"/api/lms/ext/{_manifest['id']}")
