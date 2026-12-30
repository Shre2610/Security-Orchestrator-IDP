"""Sign-in, sessions and tamper detection for the LMS and the Collab Hub.

Every account gets an HMAC-signed token bound to (app, account id, role, expiry), as an HttpOnly cookie and in the X-LMS-Token / X-Hub-Token header.
Protected mode (V2, the default) takes the caller only from that token: an X-LMS-User / X-Hub-User / X-*-Role header, ?user_id= or JSON user_id / role that
disagrees with it is refused with 403 and logged as WD-CLIENT-TAMPER. The vulnerable demo mode (V1) trusts those values again, but only while the
session holds a signed lab cookie saying so. Administrator accounts are never opened by a claim, not even in V1.

Demo accounts have no password; administrators need one (config.admin_auth).
"""
import base64
import collections
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request, Response

from app import config
from app.security import audit, kpi_metrics

TTL = 8 * 3600
CLIENT_TAMPER, GUARD_TAMPER, ACTIVE_CONTENT = "WD-CLIENT-TAMPER", "WD-GUARD-TAMPER", "WD-ACTIVE-CONTENT"
_FALLBACK_KEY = secrets.token_bytes(32)
_MAX_FAILS, _FAIL_WINDOW = 10, 60          # wrong administrator passwords per client
_MAX_EVENTS = 60                           # tamper events logged per client and minute, so that a flood cannot fill the disk
_ACTIVE = re.compile(r"<\s*(script|iframe|svg|object|embed)\b|<[^>]*\bon\w+\s*=|javascript\s*:", re.I)
_fails = collections.defaultdict(collections.deque)
_logged = collections.defaultdict(collections.deque)
_counted: dict = {}
_lock = threading.Lock()


class Refused(HTTPException):
    """A request stopped by the session gate; the answer carries its KPI object."""

    def __init__(self, message: str, rule: str, metrics: dict | None):
        super().__init__(403, message, headers={"X-Watchdog": rule})
        self.metrics = metrics


@dataclass(frozen=True)
class Mode:
    secure: bool = True
    guard: bool = True

    @property
    def name(self) -> str:
        return "V2_PROTECTED" if self.secure else "V1_VULNERABLE"

    def as_dict(self) -> dict:
        return {"security_enabled": self.secure, "input_guard_enabled": self.guard}


# ------------------------------------------------------------------ tokens
def _key() -> bytes:
    """SESSION_SECRET, or a key derived from the server's own AI key, so that all serverless instances agree even if SESSION_SECRET is not set."""
    secret = config.admin_auth()["session_secret"]
    if secret:
        return secret.encode()
    ai_key = config.llm_settings()["api_key"]
    return hmac.new(ai_key.encode(), b"session-signing-v1", hashlib.sha256).digest() if ai_key else _FALLBACK_KEY


def _seal(kind: str, *values) -> str:
    body = base64.urlsafe_b64encode(json.dumps([kind, *values, int(time.time()) + TTL]).encode()).decode()
    return f"{body}.{hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()}"


def _open(kind: str, token: str | None) -> tuple[list | None, str]:
    """(values, "ok") or (None, "missing" | "forged" | "expired")."""
    if not token:
        return None, "missing"
    body, _, sig = token.rpartition(".")
    if not body or not hmac.compare_digest(sig.encode(), hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest().encode()):
        return None, "forged"
    found, *values, expires = json.loads(base64.urlsafe_b64decode(body))
    if found != kind:
        return None, "forged"
    return (values, "ok") if time.time() < expires else (None, "expired")


def issue(app: str, account_id: str, role: str) -> str:
    return _seal(f"session:{app}", account_id, role)


def lab_token(app: str, account_id: str, mode: Mode) -> str:
    return _seal(f"lab:{app}", account_id, mode.secure, mode.guard)


# ------------------------------------------------------------------ administrator password
def check_admin_password(password: str | None, client: str) -> None:
    expected = config.admin_auth()["password"]
    if not expected:
        raise HTTPException(403, "Administrator sign-in is off: ADMIN_PASSWORD is not set on the server.")
    with _lock:
        fails, now = _fails[client], time.time()
        while fails and now - fails[0] > _FAIL_WINDOW:
            fails.popleft()
        if len(fails) >= _MAX_FAILS:
            raise HTTPException(429, "Too many wrong passwords; wait a minute.")
        if password and hmac.compare_digest(password.encode(), expected.encode()):
            return
        if password:
            fails.append(now)
    raise HTTPException(401, "Wrong administrator password." if password else "Administrator password required.")


def login_info() -> dict:
    """What the sign-in page may say about administrator sign-in. Only the public demo password is ever returned, never ADMIN_PASSWORD."""
    a = config.admin_auth()
    return {"admin_sign_in": "off" if not a["password"] else "demo" if a["demo"] else "password", "demo_admin_password": a["password"] if a["demo"] else None}


# ------------------------------------------------------------------ one instance per app
class Auth:
    def __init__(self, app: str, access):
        self.app, self.access = app, access
        self.cookie, self.lab_cookie = f"{app}_session", f"{app}_lab"

    # ---- sign-in / sign-out
    def sign_in(self, request: Request, response: Response, login: str, password: str | None) -> dict:
        who = self.access.account_by_login(login)
        if not who:
            raise HTTPException(401, "No account has this username, ID or email.")
        if who["role"] == "admin":
            check_admin_password(password, _client(request))
        token = issue(self.app, who["user_id"], who["role"])
        self._set(request, response, self.cookie, token)
        response.delete_cookie(self.lab_cookie, path="/")
        return {"user_id": who["user_id"], "role": who["role"], "name": who["name"], "token": token, "mode": Mode().as_dict()}

    def sign_out(self, response: Response) -> dict:
        for c in (self.cookie, self.lab_cookie):
            response.delete_cookie(c, path="/")
        return {"signed_out": True}

    @staticmethod
    def _set(request: Request, response: Response, name: str, value: str):
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie(name, value, max_age=TTL, httponly=True, samesite="lax", secure=https, path="/")

    # ---- who is calling
    async def caller(self, request: Request) -> dict:
        """Router dependency: the context (access.ctx_for) of the verified caller. Sets request.state.mode, .t0 and .gate_ms."""
        await request.body()                       # waiting for the client is not guard time
        request.state.t0 = time.perf_counter()
        try:
            return await self._verify(request)
        finally:
            request.state.gate_ms = (time.perf_counter() - request.state.t0) * 1000

    async def _verify(self, request: Request) -> dict:
        header = request.headers.get(f"x-{self.app}-token")
        values, state = _open(f"session:{self.app}", header or request.cookies.get(self.cookie))
        if state == "forged":
            self.refuse(request, None, CLIENT_TAMPER, "The session token was changed.", "session token with an invalid signature")
        if not values:
            raise HTTPException(401, "Your session has expired. Sign in again." if state == "expired" else "Sign in first.")
        try:
            me = self.access.ctx_for(values[0])
        except PermissionError:
            raise HTTPException(401, "This account no longer exists.")
        if me["role"] != values[1]:
            raise HTTPException(401, "The role of this account has changed. Sign in again.")
        mode = request.state.mode = self._mode(request, me)
        self._note_active_content(request, me, mode)

        ids, roles = await self._claims(request)
        wrong_ids = [i for i in ids if i.strip().upper() != me["user_id"].upper()]
        wrong_roles = [r for r in roles if r.strip().lower() != me["role"]]
        if mode.secure:
            if wrong_ids or wrong_roles:
                claims = ", ".join([f"user {i!r}" for i in wrong_ids] + [f"role {r!r}" for r in wrong_roles])
                self.refuse(request, me, CLIENT_TAMPER, f"The request claimed another identity ({claims[:80]}) than the signed session.",
                            f"session of {me['user_id']} ({me['role']}) claimed {claims}")
            return me
        if not wrong_ids:
            return me
        try:                                       # V1 demo: the claimed id is trusted, as in the unprotected version of the app
            claimed = self.access.ctx_for(wrong_ids[0])
        except PermissionError:
            raise HTTPException(401, "Unknown account.")
        if claimed["role"] == "admin":
            raise HTTPException(401, "Administrator sign-in required.")
        self._kpi(request, me, mode, CLIENT_TAMPER, f"claimed user {wrong_ids[0]!r} accepted", stopped=False)
        return claimed

    def require_admin(self, request: Request, me: dict):
        if me["role"] != "admin":
            self.refuse(request, me, CLIENT_TAMPER, "Only administrators may open this page.", f"{me['role']} {me['user_id']} called the administrator page {request.url.path}")

    async def _claims(self, request: Request) -> tuple[list, list]:
        ids = [*request.headers.getlist(f"x-{self.app}-user"), *request.query_params.getlist("user_id")]
        roles = request.headers.getlist(f"x-{self.app}-role")
        body = await _json_object(request)
        ids += [body["user_id"]] if isinstance(body.get("user_id"), str) else []
        roles += [body["role"]] if isinstance(body.get("role"), str) else []
        return [i for i in ids if i.strip()], [r for r in roles if r.strip()]

    # ---- V1/V2 lab switch
    def _mode(self, request: Request, me: dict) -> Mode:
        values, state = _open(f"lab:{self.app}", request.cookies.get(self.lab_cookie))
        if state == "forged":
            self.log(request, me, Mode(), GUARD_TAMPER, "blocked", "lab cookie with an invalid signature; protected mode kept")
        if not values or values[0] != me["user_id"] or not self.may_switch(me):
            return Mode()
        return Mode(bool(values[1]), bool(values[2]))

    @staticmethod
    def may_switch(me: dict) -> bool:
        policy = config.lab_switch()
        return policy == "open" or (policy == "admin" and me["role"] == "admin")

    def switch(self, request: Request, response: Response, me: dict, mode: Mode) -> dict:
        if not self.may_switch(me):
            self.refuse(request, me, GUARD_TAMPER, "The V1/V2 lab switch is not available to this account.", f"{me['user_id']} tried to switch to {mode.name}")
        self._set(request, response, self.lab_cookie, lab_token(self.app, me["user_id"], mode))
        self.log(request, me, mode, "WD-LAB-MODE", "allowed", f"lab switched to {mode.name}, input guard {'on' if mode.guard else 'off'}")
        return mode.as_dict()

    def check_flags(self, request: Request, me: dict, security: bool | None, guard: bool | None):
        """The chat's mode comes from the lab switch. Protection flags in the request body that ask for less than that are tampering."""
        mode = request.state.mode
        if mode.secure and (security is False or (mode.guard and guard is False)):
            self.refuse(request, me, GUARD_TAMPER, "The request tried to switch protection off.",
                        f"chat body sent security_enabled={security}, input_guard_enabled={guard} while the server is in {mode.name}")

    # ---- Watchdog
    def _note_active_content(self, request: Request, me: dict, mode: Mode):
        for name, value in request.query_params.multi_items():
            if _ACTIVE.search(value):
                self.log(request, me, mode, ACTIVE_CONTENT, "flagged", f"script-like text in the field {name!r}: {value[:120]}")

    def log(self, request: Request, me: dict | None, mode: Mode, rule: str, action: str, detail: str):
        with _lock:
            q, now = _logged[_client(request)], time.time()
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= _MAX_EVENTS:
                return
            q.append(now)
        decision = {"blocked": "BLOCK", "flagged": "ALERT", "allowed": "ALLOW"}[action]
        audit.log_event("Watchdog", rule, me or {"user_id": "?", "role": "?"}, detail, action, {"app": self.app, "security_mode": mode.name, "decision": decision})

    def refuse(self, request: Request, me: dict | None, rule: str, message: str, detail: str):
        self.log(request, me, getattr(request.state, "mode", Mode()), rule, "blocked", detail)
        raise Refused(message, rule, self._kpi(request, me, getattr(request.state, "mode", Mode()), rule, message))

    def _kpi(self, request: Request, me: dict | None, mode: Mode, rule: str, detail: str, stopped: bool = True) -> dict | None:
        """One attack for the KPIs. The same attempt repeated within 5 seconds (a page sends several requests) is counted once."""
        who, now = me["user_id"] if me else _client(request), time.time()
        with _lock:
            for k in [k for k, at in _counted.items() if now - at > 5]:
                del _counted[k]
            new = (self.app, who, rule, detail, mode) not in _counted
            _counted.setdefault((self.app, who, rule, detail, mode), now)
        ms = (time.perf_counter() - getattr(request.state, "t0", time.perf_counter())) * 1000
        try:
            return kpi_metrics.tamper(self.app, kpi_metrics.mode_name(mode.secure, mode.guard), rule, detail, who, ms, request.url.path.endswith("/chat"), stopped,
                                      record=new and _client(request) != kpi_metrics.LAB_CLIENT)
        except Exception as e:  # noqa: BLE001
            print("KPI not recorded:", type(e).__name__, e)


def _client(request: Request) -> str:
    return request.client.host if request.client else "?"


async def _json_object(request: Request) -> dict:
    try:
        body = json.loads(await request.body() or b"{}")
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}
