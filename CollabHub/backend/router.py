"""FastAPI router for the Collab Hub: /hub (UI), /api/hub/* (core REST API) and /api/hub/ext/<id>/* (extensions).
Mounted by education-security-project/app/interface/api.py. The core has no dependency on any extension."""
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from CollabHub import extensions
from CollabHub.backend import db, services
from CollabHub.backend.auth import auth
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


@router.get("/hub", include_in_schema=False)
def hub_ui():
    return FileResponse(UI_FILE)


@router.get("/hub/ext/{ext_id}/{filename}", include_in_schema=False)
def ext_asset(ext_id: str, filename: str):
    for m in extensions.discover():
        if m["id"] == ext_id:
            f = (extensions.ROOT / m["dir"] / "ui" / filename).resolve()
            if f.is_file() and (extensions.ROOT / m["dir"] / "ui").resolve() in f.parents:
                return FileResponse(f)
    raise HTTPException(404, "extension asset not found")


@router.get("/api/hub/health")
def health():
    return {"status": "ok", "db": db.ensure_db().name, "tables": db.counts(),
            "extensions": [{k: m[k] for k in ("id", "name", "version", "description") if k in m} for m in extensions.discover()]}


@router.get("/api/hub/extensions")
def list_extensions():
    return [{"id": m["id"], "name": m.get("name", m["id"]), "script": f"/hub/ext/{m['id']}/{m.get('script', m['id'] + '.js')}",
             "version": m.get("version", "")} for m in extensions.discover()]


@router.get("/api/hub/accounts")
def accounts(q: str = "", role: str = "", page: int = 1, page_size: int = Query(50, le=100)):
    return services.accounts(q, role, page, page_size)


@router.get("/api/hub/login-info")
def login_info():
    return session.login_info()


@router.get("/api/hub/meta")
def meta():
    return services.meta()


@router.get("/api/hub/me")
def me(c: dict = Depends(auth.caller)):
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"]}


@router.get("/api/hub/dashboard")
def dashboard(c: dict = Depends(auth.caller)):
    return guarded(services.dashboard, c)


@router.get("/api/hub/search")
def search(q: str = "", c: dict = Depends(auth.caller)):
    return guarded(services.global_search, c, q)


@router.get("/api/hub/members")
def members(q: str = "", role: str = "", branch: str = "", skill: str = "", department: str = "", sort: str = "name", order: str = "asc",
            page: int = 1, page_size: int = Query(24, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_members, c, q, role, branch, skill, department, sort, order, page, page_size)


@router.get("/api/hub/members/{uid}")
def member(uid: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_member, c, uid)


@router.get("/api/hub/projects")
def projects(q: str = "", status: str = "", tag: str = "", mine: str = "", sort: str = "project_code", order: str = "asc", page: int = 1,
             page_size: int = Query(20, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_projects, c, q, status, tag, mine, sort, order, page, page_size)


@router.get("/api/hub/projects/{code}")
def project(code: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_project, c, code)


class NewProject(BaseModel):
    title: str
    description: str = ""
    tags: str = ""


@router.post("/api/hub/projects")
def new_project(b: NewProject, c: dict = Depends(auth.caller)):
    return guarded(services.create_project, c, b.title, b.description, b.tags)


@router.get("/api/hub/invites")
def invites(status: str = "", c: dict = Depends(auth.caller)):
    return guarded(services.list_invites, c, status)


class InviteReply(BaseModel):
    accept: bool


@router.post("/api/hub/invites/{invite_id}")
def reply_invite(invite_id: str, b: InviteReply, c: dict = Depends(auth.caller)):
    return guarded(services.respond_invite, c, invite_id, b.accept)


@router.get("/api/hub/hackathons")
def hackathons(q: str = "", status: str = "", page: int = 1, page_size: int = Query(20, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_hackathons, c, q, status, page, page_size)


@router.get("/api/hub/hackathons/{hid}")
def hackathon(hid: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_hackathon, c, hid)


@router.get("/api/hub/faculty-projects")
def faculty_projects(q: str = "", area: str = "", department: str = "", status: str = "", mine: str = "", sort: str = "posted_on", order: str = "desc",
                     page: int = 1, page_size: int = Query(20, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_faculty_projects, c, q, area, department, status, mine, sort, order, page, page_size)


@router.get("/api/hub/faculty-projects/{fid}")
def faculty_project(fid: str, c: dict = Depends(auth.caller)):
    return guarded(services.get_faculty_project, c, fid)


class Apply(BaseModel):
    statement: str


@router.post("/api/hub/faculty-projects/{fid}/apply")
def apply(fid: str, b: Apply, c: dict = Depends(auth.caller)):
    return guarded(services.apply_faculty_project, c, fid, b.statement)


@router.get("/api/hub/applications")
def applications(fp_id: str = "", status: str = "", q: str = "", page: int = 1, page_size: int = Query(20, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_applications, c, fp_id, status, q, page, page_size)


@router.get("/api/hub/case-studies")
def case_studies(c: dict = Depends(auth.caller)):
    return guarded(services.list_case_studies, c)


@router.get("/api/hub/messages")
def messages(with_user: str = "", page: int = 1, page_size: int = Query(30, le=100), c: dict = Depends(auth.caller)):
    return guarded(services.list_messages, c, with_user, page, page_size)


class Msg(BaseModel):
    to: str
    body: str


@router.post("/api/hub/messages")
def send_message(b: Msg, c: dict = Depends(auth.caller)):
    return guarded(services.send_message, c, b.to, b.body)


@router.get("/api/hub/notifications")
def notifications(c: dict = Depends(auth.caller)):
    return guarded(services.list_notifications, c)


@router.post("/api/hub/notifications/read")
def read_notifications(c: dict = Depends(auth.caller)):
    return guarded(services.mark_notifications_read, c)


class SignIn(BaseModel):
    login: str = ""                     # username, account id or email, for every role
    username: str = ""                  # other names of the same field
    user_id: str = ""
    password: Optional[str] = None      # administrators only


@router.post("/api/hub/session")
def sign_in(b: SignIn, request: Request, response: Response):
    """Sign-in for every role. The signed token comes back in the body and as an HttpOnly cookie."""
    return auth.sign_in(request, response, b.login or b.username or b.user_id, b.password)


@router.post("/api/hub/logout")
def sign_out(response: Response):
    return auth.sign_out(response)


class LabMode(BaseModel):
    security_enabled: bool = True
    input_guard_enabled: bool = True


@router.get("/api/hub/lab-mode")
def lab_mode(request: Request, c: dict = Depends(auth.caller)):
    return {**request.state.mode.as_dict(), "may_switch": auth.may_switch(c)}


@router.post("/api/hub/lab-mode")
def set_lab_mode(b: LabMode, request: Request, response: Response, c: dict = Depends(auth.caller)):
    """The V1/V2 switch of the security lab: a signed cookie for this session only."""
    return auth.switch(request, response, c, session.Mode(b.security_enabled, b.input_guard_enabled))


@router.get("/api/hub/audit")
def audit(request: Request, limit: int = 40, c: dict = Depends(auth.caller)):
    auth.require_admin(request, c)
    from app.security import audit as base_audit
    return list(reversed([e for e in base_audit.read_events(1000) if e.get("app") == "hub"]))[: max(1, min(limit, 200))]


# ---- extensions plug in here (the core works even if none load)
for _manifest, _ext_router in extensions.routers():
    router.include_router(_ext_router, prefix=f"/api/hub/ext/{_manifest['id']}")
