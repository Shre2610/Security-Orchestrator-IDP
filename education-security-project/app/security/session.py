"""Demo sign-in for the LMS and the Collab Hub.

Students, teachers, faculty and clubs are demo accounts that anyone may open from the account picker. Administrators are not: they need
ADMIN_PASSWORD at sign-in, and every request made with an administrator's id must carry the signed token issued for it.
Without ADMIN_PASSWORD administrator sign-in is off. SESSION_SECRET signs the tokens; without it a random key is used, so tokens end when
the process does (and are not shared between serverless instances)."""
import base64
import collections
import hashlib
import hmac
import json
import secrets
import threading
import time

from fastapi import HTTPException, Request

from app import config

TTL = 8 * 3600
_FALLBACK_KEY = secrets.token_bytes(32)
_MAX_FAILS, _FAIL_WINDOW = 10, 60          # wrong administrator passwords per client
_fails = collections.defaultdict(collections.deque)
_lock = threading.Lock()


def _sign(body: str) -> str:
    secret = config.admin_auth()["session_secret"]
    return hmac.new(secret.encode() if secret else _FALLBACK_KEY, body.encode(), hashlib.sha256).hexdigest()


def issue(app: str, account_id: str) -> str:
    body = base64.urlsafe_b64encode(json.dumps([app, account_id, int(time.time()) + TTL]).encode()).decode()
    return f"{body}.{_sign(body)}"


def resolve(app: str, token: str | None) -> str | None:
    """Account id the token was issued for, or None if it is missing, forged, expired or from the other app."""
    body, _, sig = (token or "").rpartition(".")
    if not body or not hmac.compare_digest(sig.encode(), _sign(body).encode()):
        return None
    token_app, account_id, expires = json.loads(base64.urlsafe_b64decode(body))
    return account_id if token_app == app and time.time() < expires else None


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


def admin_gate(app: str, identity):
    """Router dependency: a request that names an administrator (header, query or JSON body) needs that administrator's token."""
    async def gate(request: Request):
        if request.url.path == f"/api/{app}/session":
            return                                          # sign-in itself checks the password
        claimed = [*request.headers.getlist(f"x-{app}-user"), *request.query_params.getlist("user_id")]
        try:
            body = json.loads(await request.body() or b"{}")
        except ValueError:
            body = {}
        if isinstance(body, dict) and isinstance(body.get("user_id"), str):
            claimed.append(body["user_id"])
        for uid in claimed:
            who = identity(uid)
            if who and who["role"] == "admin" and resolve(app, request.headers.get(f"x-{app}-token")) != who["user_id"]:
                raise HTTPException(401, "Administrator sign-in required.")
    return gate
