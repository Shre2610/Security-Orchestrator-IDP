"""Adapter 3 - 1EdTech LTI 1.3 Core launch connector (Moodle, Canvas, Blackboard).

Implements the standard OIDC third-party-initiated login:
  * GET/POST /lti/login  - initiation: mint a CSRF `state` (bound to the browser by cookie) and a single-use
    `nonce`, then redirect to the platform's OIDC authorization endpoint.
  * POST     /lti/launch - verify the platform-signed id_token against its JWKS and every required LTI claim,
    map the LTI role to a WatchDog role, and issue a scoped HMAC session token so the widget launches.
  * GET      /lti/jwks   - the tool's own public JWK set (for platform-side verification of tool JWTs).

Security: exact iss / aud(client_id) / exp / iat checks, deployment_id, message type LtiResourceLinkRequest,
version 1.3.0, RS256 only (no alg:none), state bound to the browser (CSRF), and a single-use nonce cache
(anti-replay)."""
import base64
import hashlib
import threading
import time
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from jwt import PyJWKClient

from watchdog_agent import identity
from watchdog_agent.lms import SettingsError

CLAIM = "https://purl.imsglobal.org/spec/lti/claim/"
NRPS_CLAIM = "https://purl.imsglobal.org/spec/lti-nrps/claim/namesroleservice"
MESSAGE_TYPE = "LtiResourceLinkRequest"
VERSION = "1.3.0"

def map_role(roles) -> str:
    """Map LTI role URIs to a WatchDog role; the highest privilege present wins. Unknown -> least-privileged."""
    s = " ".join(roles or []).lower()
    if "#administrator" in s or "/person#administrator" in s:
        return "admin"
    if "#instructor" in s or "#teachingassistant" in s or "#mentor" in s:
        return "teacher"
    if "#learner" in s or "#student" in s:
        return "student"
    return "student"


# ================================================================ config
def _lti_config(settings: dict) -> dict:
    raw = settings.get("lti")
    if not isinstance(raw, dict):
        raise SettingsError("source 'lti' needs an 'lti' section.")
    required = ("issuer", "client_id", "deployment_id", "jwks_url", "auth_url")
    missing = [k for k in required if not raw.get(k)]
    if missing:
        raise SettingsError(f"lti section is missing: {', '.join(missing)}")
    return raw


def validate(settings: dict) -> list:
    cfg = _lti_config(settings)
    out = [{"ok": True, "check": f"LTI 1.3 platform issuer {cfg['issuer']}"},
           {"ok": True, "check": f"client_id {cfg['client_id']}, deployment_id {cfg['deployment_id']}"},
           {"ok": True, "check": f"platform JWKS {cfg['jwks_url']}"}]
    if cfg.get("nrps_url"):
        out.append({"ok": True, "check": "NRPS 2.0 (read-only) configured"})
    return out


# ================================================================ single-use nonce + CSRF state
class _Cache:
    def __init__(self, ttl=600.0):
        self.ttl, self._d, self._lock = ttl, {}, threading.Lock()

    def put(self, key, value=True):
        with self._lock:
            self._prune()
            self._d[key] = (value, time.time() + self.ttl)

    def consume(self, key):
        """Return the stored value and remove it (single-use), or None if absent/expired."""
        with self._lock:
            self._prune()
            item = self._d.pop(key, None)
            return item[0] if item else None

    def _prune(self):
        now = time.time()
        for k in [k for k, (_, exp) in self._d.items() if exp < now]:
            self._d.pop(k, None)


# ================================================================ tool keypair + JWKS
def _b64u(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class ToolKey:
    """The tool's RSA signing key. Loaded from `key_path` if given, else generated for this process."""

    def __init__(self, key_path: str = ""):
        if key_path and Path(key_path).is_file():
            self.private = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        else:
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            if key_path:
                Path(key_path).parent.mkdir(parents=True, exist_ok=True)
                Path(key_path).write_bytes(self.private.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        pub = self.private.public_key().public_numbers()
        self.n, self.e = pub.n, pub.e
        self.kid = hashlib.sha256(f"{self.n}:{self.e}".encode()).hexdigest()[:16]

    def jwks(self) -> dict:
        return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                          "n": _b64u(self.n), "e": _b64u(self.e)}]}


# ================================================================ launch verification
def verify_id_token(id_token: str, cfg: dict, expected_nonce_ok, jwks_client: PyJWKClient) -> dict:
    header = jwt.get_unverified_header(id_token)
    if str(header.get("alg", "")).upper() != "RS256":
        raise SettingsError(f"id_token alg must be RS256, not {header.get('alg')!r}")
    key = jwks_client.get_signing_key_from_jwt(id_token).key
    claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=cfg["client_id"], issuer=cfg["issuer"],
                        options={"require": ["exp", "iat", "aud", "iss"]}, leeway=int(cfg.get("leeway", 60)))
    if claims.get(CLAIM + "version") != VERSION:
        raise SettingsError(f"wrong LTI version {claims.get(CLAIM + 'version')!r}")
    if claims.get(CLAIM + "message_type") != MESSAGE_TYPE:
        raise SettingsError(f"wrong LTI message_type {claims.get(CLAIM + 'message_type')!r}")
    if str(claims.get(CLAIM + "deployment_id")) != str(cfg["deployment_id"]):
        raise SettingsError("deployment_id does not match")
    nonce = claims.get("nonce")
    if not nonce or not expected_nonce_ok(nonce):
        raise SettingsError("nonce is missing, unknown, or already used (possible replay)")
    return claims


def fetch_nrps(url: str, token: str, timeout: float = 10.0) -> dict | None:
    """Optional, read-only NRPS 2.0 membership fetch. Never raises into the launch path."""
    try:
        r = httpx.get(url, headers={"Authorization": f"Bearer {token}",
                                    "Accept": "application/vnd.ims.lti-nrps.v2.membershipcontainer+json"}, timeout=timeout)
        return r.json() if r.status_code < 400 else None
    except (httpx.HTTPError, ValueError):
        return None


# ================================================================ router
def make_router(settings: dict, secret: str, kpis=None, audit_log=None, key_path: str = "") -> APIRouter:
    cfg = _lti_config(settings)
    router = APIRouter(prefix="/lti")
    tool_key = ToolKey(key_path)
    nonces, states = _Cache(), _Cache()
    jwks_client = PyJWKClient(cfg["jwks_url"], cache_keys=True, lifespan=300)
    launch_path = cfg.get("launch_path", "/lti/launch")

    def _event(rule, who, detail, action="blocked", role="?"):
        if audit_log is not None:
            try:
                audit_log.log_event("LTI", rule, who or "?", detail, action)
            except Exception:  # noqa: BLE001
                pass
        if kpis is not None:
            try:
                kpis.record({"id": who or "?", "role": role}, {"status": "blocked" if action == "blocked" else "answered",
                            "latency_ms": 0, "own_ms": 0, "tokens": 0, "events": [{"layer": "LTI", "rule": rule}]}, "live")
            except Exception:  # noqa: BLE001
                pass

    @router.get("/jwks")
    @router.get("/jwks.json")
    def jwks():
        return tool_key.jwks()

    def _login(request: Request, iss: str, login_hint: str, target_link_uri: str, lti_message_hint: str, client_id: str):
        if iss != cfg["issuer"]:
            return JSONResponse({"detail": "unknown issuer"}, 400)
        if client_id and client_id != cfg["client_id"]:
            return JSONResponse({"detail": "unknown client_id"}, 400)
        import secrets as _secrets
        state, nonce = _secrets.token_urlsafe(24), _secrets.token_urlsafe(24)
        nonces.put(nonce)
        states.put(state, nonce)
        redirect_uri = str(request.base_url).rstrip("/") + launch_path
        params = {"scope": "openid", "response_type": "id_token", "response_mode": "form_post", "prompt": "none",
                  "client_id": cfg["client_id"], "redirect_uri": target_link_uri or redirect_uri,
                  "login_hint": login_hint, "state": state, "nonce": nonce}
        if lti_message_hint:
            params["lti_message_hint"] = lti_message_hint
        url = cfg["auth_url"] + ("&" if "?" in cfg["auth_url"] else "?") + "&".join(f"{k}={httpx.QueryParams({k: v})[k]}" for k, v in params.items())
        resp = RedirectResponse(url, status_code=302)
        resp.set_cookie("lti_state", state, max_age=600, httponly=True, samesite="none", secure=_https(request), path="/")
        return resp

    @router.get("/login")
    def login_get(request: Request, iss: str = "", login_hint: str = "", target_link_uri: str = "",
                  lti_message_hint: str = "", client_id: str = ""):
        return _login(request, iss, login_hint, target_link_uri, lti_message_hint, client_id)

    @router.post("/login")
    def login_post(request: Request, iss: str = Form(""), login_hint: str = Form(""), target_link_uri: str = Form(""),
                   lti_message_hint: str = Form(""), client_id: str = Form("")):
        return _login(request, iss, login_hint, target_link_uri, lti_message_hint, client_id)

    @router.post("/launch")
    def launch(request: Request, id_token: str = Form(...), state: str = Form(...)):
        cookie_state = request.cookies.get("lti_state")
        stored_nonce = states.consume(state)                       # single-use state
        if stored_nonce is None or (cookie_state is not None and cookie_state != state):
            _event("WD-LTI-STATE", "?", "OIDC state missing, unknown, or not bound to this browser (CSRF)")
            return JSONResponse({"detail": "invalid or missing OIDC state (CSRF check failed)"}, 403)

        def nonce_ok(n):
            return n == stored_nonce and nonces.consume(n) is not None    # single-use nonce (anti-replay)
        try:
            claims = verify_id_token(id_token, cfg, nonce_ok, jwks_client)
        except (SettingsError, jwt.PyJWTError) as e:
            _event("WD-LTI-TOKEN", "?", f"id_token rejected: {e}")
            return JSONResponse({"detail": f"id_token rejected: {e}"}, 403)

        sub = str(claims.get("sub", ""))
        role = map_role(claims.get(CLAIM + "roles", []))
        name = claims.get("name") or claims.get("given_name") or sub
        token = identity.issue(secret, sub)
        context = claims.get(CLAIM + "context", {})
        nrps = claims.get(NRPS_CLAIM, {}).get("context_memberships_url") if isinstance(claims.get(NRPS_CLAIM), dict) else None
        _event("WD-LTI-LAUNCH", sub, f"launch as {role} in {context.get('title', 'context') if isinstance(context, dict) else 'context'}", "answered", role)
        resp = JSONResponse({"ok": True, "user_id": sub, "role": role, "name": name, "token": token,
                             "context": context, "nrps_url": nrps})
        resp.set_cookie("wd_session", token, max_age=8 * 3600, httponly=True, samesite="none", secure=_https(request), path="/")
        resp.delete_cookie("lti_state", path="/")
        return resp

    return router


def _https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").split(",")[0].strip() == "https"
