"""FastAPI router for the LMS: /lms (UI), /api/lms/* (core REST API) and /api/lms/ext/<id>/* (extensions).
Mounted by education-security-project/app/interface/api.py. The core has no dependency on any extension."""
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from LMS import extensions
from LMS.backend import access, db, services
from app.security import session

router = APIRouter(dependencies=[Depends(session.admin_gate("lms", access.identity))])
UI_FILE = Path(__file__).resolve().parent.parent / "ui" / "index.html"


def user(x_lms_user: Optional[str], user_id: Optional[str]) -> dict:
    """Authenticated caller. Demo auth: the signed-in account id travels in the X-LMS-User header;
    an administrator's id is only accepted with the matching token (session.admin_gate on the router)."""
    uid = x_lms_user or user_id
    if not uid:
        raise HTTPException(401, "sign in first (X-LMS-User header)")
    try:
        return access.ctx_for(uid)
    except PermissionError:
        raise HTTPException(401, f"unknown account {uid}")


def guarded(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except LookupError as e:
        raise HTTPException(404, str(e))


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
def accounts(q: str = "", role: str = "", limit: int = 30):
    return services.accounts(q, role, min(limit, 100))


@router.get("/api/lms/meta")
def meta():
    return services.meta()


@router.get("/api/lms/me")
def me(x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    c = user(x_lms_user, user_id)
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"]}


@router.get("/api/lms/dashboard")
def dashboard(x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.dashboard, user(x_lms_user, user_id))


@router.get("/api/lms/search")
def search(q: str = "", x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.global_search, user(x_lms_user, user_id), q)


@router.get("/api/lms/students")
def students(q: str = "", department: str = "", semester: str = "", status: str = "", advisor: str = "", course: str = "",
             sort: str = "student_id", order: str = "asc", page: int = 1, page_size: int = Query(25, le=100),
             x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_students, user(x_lms_user, user_id), q, department, semester, status, advisor, course, sort, order, page, page_size)


@router.get("/api/lms/students/{sid}")
def student(sid: str, x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.get_student, user(x_lms_user, user_id), sid)


@router.get("/api/lms/teachers")
def teachers(q: str = "", department: str = "", category: str = "", designation: str = "", course: str = "",
             sort: str = "teacher_id", order: str = "asc", page: int = 1, page_size: int = Query(25, le=100),
             x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_teachers, user(x_lms_user, user_id), q, department, category, designation, course, sort, order, page, page_size)


@router.get("/api/lms/teachers/{tid}")
def teacher(tid: str, x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.get_teacher, user(x_lms_user, user_id), tid)


@router.get("/api/lms/administrators")
def administrators(q: str = "", division: str = "", page: int = 1, page_size: int = Query(25, le=100),
                   x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_admins, user(x_lms_user, user_id), q, division, page, page_size)


@router.get("/api/lms/courses")
def courses(q: str = "", department: str = "", sort: str = "course_code", order: str = "asc", page: int = 1,
            page_size: int = Query(25, le=100), x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_courses, user(x_lms_user, user_id), q, department, sort, order, page, page_size)


@router.get("/api/lms/courses/{code}")
def course(code: str, x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.get_course, user(x_lms_user, user_id), code)


@router.get("/api/lms/notices")
def notices(q: str = "", course: str = "", category: str = "", page: int = 1, page_size: int = Query(25, le=100),
            x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_notices, user(x_lms_user, user_id), q, course, category, page, page_size)


@router.get("/api/lms/marks")
def marks(q: str = "", student_id: str = "", course: str = "", grade: str = "", sort: str = "m.student_id", order: str = "asc",
          page: int = 1, page_size: int = Query(25, le=100), x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_marks, user(x_lms_user, user_id), q, student_id, course, grade, sort, order, page, page_size)


@router.get("/api/lms/entries")
def entries(q: str = "", student_id: str = "", entry_type: str = "", course: str = "", status: str = "",
            sort: str = "e.recorded_date", order: str = "desc", page: int = 1, page_size: int = Query(25, le=100),
            x_lms_user: Optional[str] = Header(None), user_id: Optional[str] = None):
    return guarded(services.list_entries, user(x_lms_user, user_id), q, student_id, entry_type, course, status, sort, order, page, page_size)


class SignIn(BaseModel):
    user_id: str
    password: Optional[str] = None


@router.post("/api/lms/session")
def lms_session(b: SignIn, request: Request):
    """Sign-in: returns a session token. Demo accounts need no password; administrators need ADMIN_PASSWORD."""
    c = user(None, b.user_id)
    if c["role"] == "admin":
        session.check_admin_password(b.password, request.client.host if request.client else "?")
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"], "token": session.issue("lms", c["user_id"])}


@router.get("/api/lms/audit")
def audit(limit: int = 40, x_lms_token: Optional[str] = Header(None)):
    uid = session.resolve("lms", x_lms_token)
    c = access.ctx_for(uid) if uid else None
    if not c or c["role"] != "admin":
        raise HTTPException(403, "admin session required (sign in as an administrator)")
    from app.security import audit as base_audit
    return list(reversed([e for e in base_audit.read_events(500) if e.get("app") == "lms"]))[: max(1, min(limit, 200))]


# ---- extensions plug in here (the core works even if none load)
for _manifest, _ext_router in extensions.routers():
    router.include_router(_ext_router, prefix=f"/api/lms/ext/{_manifest['id']}")
