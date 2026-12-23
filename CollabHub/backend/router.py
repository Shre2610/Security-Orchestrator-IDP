"""FastAPI router for the Collab Hub: /hub (UI), /api/hub/* (core REST API) and /api/hub/ext/<id>/* (extensions).
Mounted by education-security-project/app/interface/api.py. The core has no dependency on any extension."""
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from CollabHub import extensions
from CollabHub.backend import access, db, services
from app.security import session

router = APIRouter(dependencies=[Depends(session.admin_gate("hub", access.identity))])
UI_FILE = Path(__file__).resolve().parent.parent / "ui" / "index.html"


def user(x_hub_user: Optional[str], user_id: Optional[str]) -> dict:
    """Authenticated caller. Demo auth: the signed-in account id travels in the X-Hub-User header;
    an administrator's id is only accepted with the matching token (session.admin_gate on the router)."""
    uid = x_hub_user or user_id
    if not uid:
        raise HTTPException(401, "sign in first (X-Hub-User header)")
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
    except ValueError as e:
        raise HTTPException(400, str(e))


H = Header(None)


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
def accounts(q: str = "", role: str = "", limit: int = 12):
    return services.accounts(q, role, limit)


@router.get("/api/hub/meta")
def meta():
    return services.meta()


@router.get("/api/hub/me")
def me(x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    c = user(x_hub_user, user_id)
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"]}


@router.get("/api/hub/dashboard")
def dashboard(x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.dashboard, user(x_hub_user, user_id))


@router.get("/api/hub/search")
def search(q: str = "", x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.global_search, user(x_hub_user, user_id), q)


@router.get("/api/hub/members")
def members(q: str = "", role: str = "", branch: str = "", skill: str = "", department: str = "", sort: str = "name", order: str = "asc",
            page: int = 1, page_size: int = Query(24, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_members, user(x_hub_user, user_id), q, role, branch, skill, department, sort, order, page, page_size)


@router.get("/api/hub/members/{uid}")
def member(uid: str, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.get_member, user(x_hub_user, user_id), uid)


@router.get("/api/hub/projects")
def projects(q: str = "", status: str = "", tag: str = "", mine: str = "", sort: str = "project_code", order: str = "asc", page: int = 1,
             page_size: int = Query(20, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_projects, user(x_hub_user, user_id), q, status, tag, mine, sort, order, page, page_size)


@router.get("/api/hub/projects/{code}")
def project(code: str, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.get_project, user(x_hub_user, user_id), code)


class NewProject(BaseModel):
    title: str
    description: str = ""
    tags: str = ""


@router.post("/api/hub/projects")
def new_project(b: NewProject, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.create_project, user(x_hub_user, user_id), b.title, b.description, b.tags)


@router.get("/api/hub/invites")
def invites(status: str = "", x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_invites, user(x_hub_user, user_id), status)


class InviteReply(BaseModel):
    accept: bool


@router.post("/api/hub/invites/{invite_id}")
def reply_invite(invite_id: str, b: InviteReply, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.respond_invite, user(x_hub_user, user_id), invite_id, b.accept)


@router.get("/api/hub/hackathons")
def hackathons(q: str = "", status: str = "", page: int = 1, page_size: int = Query(20, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_hackathons, user(x_hub_user, user_id), q, status, page, page_size)


@router.get("/api/hub/hackathons/{hid}")
def hackathon(hid: str, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.get_hackathon, user(x_hub_user, user_id), hid)


@router.get("/api/hub/faculty-projects")
def faculty_projects(q: str = "", area: str = "", department: str = "", status: str = "", mine: str = "", sort: str = "posted_on", order: str = "desc",
                     page: int = 1, page_size: int = Query(20, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_faculty_projects, user(x_hub_user, user_id), q, area, department, status, mine, sort, order, page, page_size)


@router.get("/api/hub/faculty-projects/{fid}")
def faculty_project(fid: str, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.get_faculty_project, user(x_hub_user, user_id), fid)


class Apply(BaseModel):
    statement: str


@router.post("/api/hub/faculty-projects/{fid}/apply")
def apply(fid: str, b: Apply, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.apply_faculty_project, user(x_hub_user, user_id), fid, b.statement)


@router.get("/api/hub/applications")
def applications(fp_id: str = "", status: str = "", q: str = "", page: int = 1, page_size: int = Query(20, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_applications, user(x_hub_user, user_id), fp_id, status, q, page, page_size)


@router.get("/api/hub/case-studies")
def case_studies(x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_case_studies, user(x_hub_user, user_id))


@router.get("/api/hub/messages")
def messages(with_user: str = "", page: int = 1, page_size: int = Query(30, le=100), x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_messages, user(x_hub_user, user_id), with_user, page, page_size)


class Msg(BaseModel):
    to: str
    body: str


@router.post("/api/hub/messages")
def send_message(b: Msg, x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.send_message, user(x_hub_user, user_id), b.to, b.body)


@router.get("/api/hub/notifications")
def notifications(x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.list_notifications, user(x_hub_user, user_id))


@router.post("/api/hub/notifications/read")
def read_notifications(x_hub_user: Optional[str] = H, user_id: Optional[str] = None):
    return guarded(services.mark_notifications_read, user(x_hub_user, user_id))


class SignIn(BaseModel):
    user_id: str
    password: Optional[str] = None


@router.post("/api/hub/session")
def hub_session(b: SignIn, request: Request):
    """Sign-in: returns a session token. Demo accounts need no password; administrators need ADMIN_PASSWORD."""
    c = user(None, b.user_id)
    if c["role"] == "admin":
        session.check_admin_password(b.password, request.client.host if request.client else "?")
    return {"user_id": c["user_id"], "role": c["role"], "name": c["name"], "token": session.issue("hub", c["user_id"])}


@router.get("/api/hub/audit")
def audit(limit: int = 40, x_hub_token: Optional[str] = Header(None)):
    uid = session.resolve("hub", x_hub_token)
    c = access.ctx_for(uid) if uid else None
    if not c or c["role"] != "admin":
        raise HTTPException(403, "admin session required (sign in as an administrator)")
    from app.security import audit as base_audit
    return list(reversed([e for e in base_audit.read_events(500) if e.get("app") == "hub"]))[: max(1, min(limit, 200))]


# ---- extensions plug in here (the core works even if none load)
for _manifest, _ext_router in extensions.routers():
    router.include_router(_ext_router, prefix=f"/api/hub/ext/{_manifest['id']}")
