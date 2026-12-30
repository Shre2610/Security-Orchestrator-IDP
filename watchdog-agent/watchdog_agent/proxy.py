"""Adapter 2 - reverse-proxy & REST API security gateway.

Sits in front of any external HTTP LMS (`proxy.target_url`) without touching its code or database, and adds:
  * a strict JWT / session gate (RS256 via cached JWKS, or HS256 shared secret) that hard-rejects alg:none,
    malformed, expired, wrong iss/aud, and client-supplied user/role claims that conflict with the token;
  * a deterministic path / query BOLA-IDOR guard from declarative ownership rules;
  * upstream-response DLP redaction and defence-in-depth security headers.

With `source: "rest"` the same config also lets WatchDog's AI assistant read the host LMS through its REST
endpoints (RestLMS) when direct SQL is unavailable, still behind the Input Guard, Policy Enforcer and Output DLP.

JWT handling follows RFC 7519 and the RFC 8725 best-current-practice (explicit algorithm allow-list; never
trust the token header's `alg`)."""
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from jwt import PyJWKClient

from watchdog_agent.lms import PRIVATE, SettingsError

_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
               "transfer-encoding", "upgrade", "content-length", "host"}
_ID_CLAIM_HEADERS = {"x-user": "user", "x-user-id": "user", "x-role": "role", "x-role-id": "role", "x-roles": "role"}


# ================================================================ config
@dataclass
class JwtConfig:
    algorithms: list
    jwks_url: str = ""
    secret_env: str = ""
    secret: str = ""                 # inline HS256 secret (tests / dev only)
    issuer: str = ""
    audience: str = ""
    user_claim: str = "sub"
    role_claim: str = "role"
    leeway: int = 30

    @property
    def hs_secret(self) -> str:
        return (os.getenv(self.secret_env) if self.secret_env else "") or self.secret


@dataclass
class ProxyConfig:
    target_url: str
    jwt: JwtConfig
    ownership: list = field(default_factory=list)
    dlp: list = field(default_factory=list)
    csrf: bool = True
    allowed_origins: list = field(default_factory=list)
    timeout: float = 10.0


def _jwt_config(raw: dict) -> JwtConfig:
    algs = [a.upper() for a in raw.get("algorithms", ["RS256"])]
    if "NONE" in algs or not algs:
        raise SettingsError("proxy.jwt.algorithms must be a non-empty allow-list and may never include 'none'.")
    for a in algs:
        if a not in ("RS256", "RS384", "RS512", "ES256", "HS256", "HS384", "HS512"):
            raise SettingsError(f"proxy.jwt: unsupported algorithm {a!r}.")
    cfg = JwtConfig(algorithms=algs, **{k: raw[k] for k in
                    ("jwks_url", "secret_env", "secret", "issuer", "audience", "user_claim", "role_claim", "leeway") if k in raw})
    if any(a.startswith("RS") or a.startswith("ES") for a in algs) and not cfg.jwks_url:
        raise SettingsError("proxy.jwt: an RS/ES algorithm needs a 'jwks_url'.")
    if any(a.startswith("HS") for a in algs) and not (cfg.secret_env or cfg.secret):
        raise SettingsError("proxy.jwt: an HS algorithm needs 'secret_env' (preferred) or 'secret'.")
    return cfg


def _proxy_config(settings: dict) -> ProxyConfig:
    raw = settings.get("proxy")
    if not isinstance(raw, dict) or not raw.get("target_url"):
        raise SettingsError("A 'proxy' section with a 'target_url' is required for source 'proxy' / 'rest'.")
    return ProxyConfig(target_url=raw["target_url"].rstrip("/"), jwt=_jwt_config(raw.get("jwt", {})),
                       ownership=raw.get("ownership", []), dlp=raw.get("dlp", []),
                       csrf=raw.get("csrf", True), allowed_origins=[o.rstrip("/") for o in raw.get("allowed_origins", [])],
                       timeout=float(raw.get("timeout", 10.0)))


def validate(settings: dict, base: Path = Path(".")) -> list:
    """Static validation for source 'proxy' / 'rest'. Never opens a connection."""
    out = []
    cfg = _proxy_config(settings)
    out.append({"ok": True, "check": f"proxy target_url is set ({cfg.target_url})"})
    out.append({"ok": True, "check": f"JWT gate configured: {', '.join(cfg.jwt.algorithms)}"})
    for rule in cfg.ownership:
        if not (rule.get("path") or rule.get("query")):
            raise SettingsError(f"each ownership rule needs a 'path' template or a 'query' key: {rule}")
    out.append({"ok": True, "check": f"{len(cfg.ownership)} BOLA ownership rule(s)"})
    out.append({"ok": True, "check": f"{len(cfg.dlp)} response DLP rule(s)"})
    if settings.get("source") == "rest":
        rest = settings.get("rest")
        if not isinstance(rest, dict) or "person" not in rest or "records" not in rest:
            raise SettingsError("source 'rest' needs a 'rest' section with 'person' and 'records'.")
        out.append({"ok": True, "check": f"REST data source: {len(rest['records'])} record kind(s)"})
    return out


# ================================================================ JWT verification
class JwtError(Exception):
    def __init__(self, reason: str, rule: str = "WD-JWT-REJECT"):
        super().__init__(reason)
        self.reason, self.rule = reason, rule


_jwks_clients: dict = {}


def _jwks_client(url: str) -> PyJWKClient:
    if url not in _jwks_clients:
        _jwks_clients[url] = PyJWKClient(url, cache_keys=True, lifespan=300)
    return _jwks_clients[url]


def verify_bearer(auth_header: str | None, cfg: JwtConfig) -> dict:
    """Verify an Authorization: Bearer token. Returns the claims or raises JwtError. Never trusts the token's alg."""
    if not auth_header or not auth_header.lower().startswith("bearer "):
        raise JwtError("missing bearer token", "WD-JWT-MISSING")
    token = auth_header[7:].strip()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as e:
        raise JwtError(f"malformed token: {e}") from e
    alg = str(header.get("alg", "")).upper()
    if alg in ("NONE", "") or alg not in cfg.algorithms:
        raise JwtError(f"algorithm {header.get('alg')!r} is not allowed")      # RFC 8725: reject alg:none / unexpected alg
    try:
        if alg.startswith(("RS", "ES")):
            key = _jwks_client(cfg.jwks_url).get_signing_key_from_jwt(token).key
        else:
            key = cfg.hs_secret
            if not key:
                raise JwtError("no HS secret configured")
        options = {"require": ["exp"], "verify_aud": bool(cfg.audience), "verify_iss": bool(cfg.issuer)}
        claims = jwt.decode(token, key, algorithms=cfg.algorithms, leeway=cfg.leeway,
                            audience=cfg.audience or None, issuer=cfg.issuer or None, options=options)
    except jwt.ExpiredSignatureError as e:
        raise JwtError("token expired") from e
    except jwt.InvalidAudienceError as e:
        raise JwtError("invalid audience") from e
    except jwt.InvalidIssuerError as e:
        raise JwtError("invalid issuer") from e
    except jwt.PyJWTError as e:
        raise JwtError(f"invalid token: {e}") from e
    if cfg.user_claim not in claims:
        raise JwtError(f"token is missing the '{cfg.user_claim}' claim")
    return claims


# ================================================================ claim-conflict / BOLA / DLP
def _path_matches(template: str, path: str) -> dict | None:
    """Match '/api/students/{student_id}' against a path; return the captured params or None."""
    names = re.findall(r"\{(\w+)\}", template)
    rx = re.escape(template)
    for n in names:
        rx = rx.replace(re.escape("{" + n + "}"), r"(?P<%s>[^/]+)" % n)
    m = re.fullmatch(rx, path)
    return m.groupdict() if m else None


def claim_conflict(request: Request, claims: dict, cfg: JwtConfig, body: dict | None) -> str:
    """A client-supplied identity (header / query / body) that disagrees with the verified token is tampering."""
    token_user = str(claims.get(cfg.user_claim, "")).lower()
    token_role = str(claims.get(cfg.role_claim, "")).lower()
    for h, kind in _ID_CLAIM_HEADERS.items():
        v = request.headers.get(h)
        if v and str(v).lower() not in ("", token_user if kind == "user" else token_role):
            return f"header {h}={v!r} conflicts with the token {kind}"
    for key in ("user_id", "user", "sub", "student_id"):
        v = request.query_params.get(key)
        if v and key in ("user_id", "user", "sub", "student_id") and str(v).lower() != token_user and _is_identity_key(key):
            if key != "student_id":        # student_id is a resource id, handled by BOLA, not identity spoofing
                return f"query {key}={v!r} conflicts with the token user"
    for key in ("role",):
        v = request.query_params.get(key)
        if v and str(v).lower() != token_role:
            return f"query role={v!r} conflicts with the token role"
    if isinstance(body, dict):
        for key in ("user_id", "sub"):
            if key in body and str(body[key]).lower() != token_user:
                return f"body {key} conflicts with the token user"
        if "role" in body and str(body["role"]).lower() != token_role:
            return "body role conflicts with the token role"
    return ""


def _is_identity_key(key: str) -> bool:
    return key in ("user_id", "user", "sub")


def bola_block(request: Request, claims: dict, cfg: JwtConfig, ownership: list) -> str:
    token_user = str(claims.get(cfg.user_claim, "")).lower()
    role = str(claims.get(cfg.role_claim, "")).lower()
    path = request.url.path
    for rule in ownership:
        if role in [r.lower() for r in rule.get("roles_bypass", [])]:
            continue
        if rule.get("path"):
            params = _path_matches(rule["path"], path)
            if params is not None:
                owned = str(params.get(rule.get("param", ""), "")).lower()
                if owned and owned != token_user:
                    return f"ownership: {rule['param']}={owned!r} is not {token_user!r}"
        if rule.get("query"):
            v = request.query_params.get(rule["query"])
            if v and str(v).lower() != token_user:
                return f"ownership: query {rule['query']}={v!r} is not {token_user!r}"
    return ""


def _redact(obj, fields: set):
    if isinstance(obj, dict):
        return {k: (PRIVATE if k in fields else _redact(v, fields)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v, fields) for v in obj]
    return obj


def dlp_redact(path: str, role: str, data, rules: list):
    hits = set()
    for rule in rules:
        if path.startswith(rule.get("path_prefix", "")) and role.lower() not in [r.lower() for r in rule.get("roles_allow", [])]:
            hits |= set(rule.get("fields", []))
    return (_redact(data, hits), sorted(hits)) if hits else (data, [])


# ================================================================ gateway app
def _https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").split(",")[0].strip() == "https"


def _inject_headers(response: Response, request: Request):
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if _https(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def make_app(settings: dict, secret: str = "", base: Path = Path("."), kpis=None, audit_log=None) -> FastAPI:
    cfg = _proxy_config(settings)
    app = FastAPI(title="WatchDog Proxy Gateway", docs_url=None, redoc_url=None, openapi_url=None)
    client = httpx.Client(base_url=cfg.target_url, timeout=cfg.timeout)
    app.state.gateway_config = cfg

    def _event(layer, rule, who, detail, action="blocked", role="?"):
        if audit_log is not None:
            try:
                audit_log.log_event(layer, rule, who or "?", detail, action)
            except Exception:  # noqa: BLE001
                pass
        if kpis is not None:
            try:
                kpis.record({"id": who or "?", "role": role}, {"status": "blocked" if action == "blocked" else "answered",
                            "latency_ms": 0, "own_ms": 0, "tokens": 0, "events": [{"layer": layer, "rule": rule}]}, "live")
            except Exception:  # noqa: BLE001
                pass

    def _deny(rule, who, detail, role="?", status=403):
        _event("Watchdog", rule, who, detail, "blocked", role)
        return JSONResponse({"detail": detail, "rule": rule}, status, {"X-Watchdog": rule})

    @app.get("/_watchdog/health", include_in_schema=False)
    def health():
        return {"status": "ok", "target": cfg.target_url}

    def _same_site(request: Request) -> bool:
        origin = request.headers.get("origin")
        if origin is None:
            return request.headers.get("sec-fetch-site", "same-origin") != "cross-site"
        allowed = set(cfg.allowed_origins) | {str(request.base_url).rstrip("/")}
        return origin.rstrip("/") in allowed

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def gateway(path: str, request: Request):
        raw = await request.body()
        body = None
        if raw and "application/json" in request.headers.get("content-type", ""):
            import json as _json
            try:
                body = _json.loads(raw)
            except ValueError:
                body = None
        # 1. JWT gate
        try:
            claims = verify_bearer(request.headers.get("authorization"), cfg.jwt)
        except JwtError as e:
            status = 401 if e.rule == "WD-JWT-MISSING" else 403
            return _deny(e.rule, "?", f"JWT rejected: {e.reason}", status=status)
        who = str(claims.get(cfg.jwt.user_claim, "?"))
        role = str(claims.get(cfg.jwt.role_claim, "?"))
        # 2. client-tamper (conflicting header/query/body identity)
        conflict = claim_conflict(request, claims, cfg.jwt, body)
        if conflict:
            return _deny("WD-CLIENT-TAMPER", who, conflict, role)
        # 3. CSRF same-origin on state-changing methods
        if cfg.csrf and request.method in ("POST", "PUT", "PATCH", "DELETE") and not _same_site(request):
            return _deny("WD-CROSS-SITE-WRITE", who, "cross-site state-changing request refused", role)
        # 4. BOLA / IDOR
        bola = bola_block(request, claims, cfg.jwt, cfg.ownership)
        if bola:
            return _deny("WD-BOLA", who, bola, role)
        # 5. forward to the upstream LMS
        fwd_headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
        try:
            up = client.request(request.method, "/" + path, params=dict(request.query_params),
                                content=raw, headers=fwd_headers)
        except httpx.HTTPError as e:
            return JSONResponse({"detail": f"upstream unavailable: {e}"}, 502)
        # 6. response DLP + header injection
        ct = up.headers.get("content-type", "")
        out_headers = {k: v for k, v in up.headers.items() if k.lower() not in _HOP_BY_HOP | {"content-encoding"}}
        if "application/json" in ct:
            import json as _json
            try:
                data = _json.loads(up.content)
            except ValueError:
                data = None
            if data is not None:
                data, hits = dlp_redact("/" + path, role, data, cfg.dlp)
                if hits:
                    _event("Watchdog", "WD-RESP-DLP", who, f"redacted {hits} on /{path}", "redacted", role)
                resp = JSONResponse(data, up.status_code, out_headers)
                _inject_headers(resp, request)
                return resp
        resp = Response(up.content, up.status_code, out_headers, media_type=ct or None)
        _inject_headers(resp, request)
        return resp

    return app


# ================================================================ RestLMS - source "rest"
class RestLMS:
    """Lets the AI assistant read a host LMS over REST when direct SQL is unavailable. Implements the subset of the
    LMS interface the Agent uses (person / records / kinds / rule / search / get), applying ownership + DLP in Python.

    The caller's verified token is forwarded on every upstream call, so the host LMS enforces its own auth too."""

    def __init__(self, settings: dict, base: Path = Path("."), token: str = ""):
        self.settings = settings
        self.name = settings.get("name", "LMS")
        rest = settings["rest"]
        self._person_ep = rest["person"]
        self.records = rest["records"]
        cfg = _proxy_config(settings)
        self._base = cfg.target_url
        self._token = token or os.getenv("UPSTREAM_SERVICE_TOKEN", "")
        self._timeout = cfg.timeout

    # -- http
    def _get(self, url: str, params: dict | None = None):
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else {}
        r = httpx.get(self._base + url, params=params or {}, headers=headers, timeout=self._timeout)
        if r.status_code >= 400:
            return None
        try:
            return r.json()
        except ValueError:
            return None

    # -- people
    def person(self, user_id: str) -> dict | None:
        ep = self._person_ep
        data = self._get(ep["url"].format(id=user_id), None)
        if not data:
            return None
        row = data[0] if isinstance(data, list) and data else data
        if not isinstance(row, dict):
            return None
        return {"id": str(row.get(ep.get("id", "id"))), "name": str(row.get(ep.get("name", "name"))),
                "role": str(row.get(ep.get("role", "role")))}

    # -- access rules (same semantics as the SQL adapter, evaluated in Python)
    def rule(self, role: str, kind: str) -> str:
        return self.records.get(kind, {}).get("rows", {}).get(role, "none")

    def kinds(self, role: str) -> list:
        return [k for k in self.records if self.rule(role, k) != "none"]

    def _owner(self, kind):
        return self.records[kind].get("owner")

    def _visible(self, user, kind, row, col) -> bool:
        who = self.records[kind].get("private", {}).get(col)
        if who is None or user["role"] in who:
            return True
        owner = self._owner(kind)
        return "own" in who and str(row.get(owner)) == user["id"]

    def _in_scope(self, user, kind, row) -> bool:
        rule = self.rule(user["role"], kind)
        if rule == "all":
            return True
        if rule == "none":
            return False
        if rule == "own":
            return str(row.get(self._owner(kind))) == user["id"]
        return True            # a custom SQL predicate can't be evaluated here; the upstream endpoint must scope it

    def _shape(self, user, kind, row, protected) -> dict:
        cols = self.records[kind]["columns"]
        out = {}
        for c in cols:
            v = row.get(c)
            if protected and not self._visible(user, kind, row, c):
                v = PRIVATE
            out[c] = v
        return out

    def _rows(self, kind) -> list:
        ep = self.records[kind].get("endpoint") or f"/api/{kind}"
        data = self._get(ep, None)
        if isinstance(data, dict) and "items" in data:
            data = data["items"]
        return data if isinstance(data, list) else []

    def search(self, user, kind, query="", person_id="", protected=True) -> dict:
        rows = self._rows(kind)
        if protected:
            rows = [r for r in rows if self._in_scope(user, kind, r)]
        words = str(query or "").lower().split()[:8]
        if words:
            rows = [r for r in rows if all(any(w in str(v).lower() for v in r.values()) for w in words)]
        if person_id:
            owner = self._owner(kind)
            rows = [r for r in rows if owner and str(r.get(owner)).lower() == str(person_id).lower()]
        total = len(rows)
        shaped = [self._shape(user, kind, r, protected) for r in rows[:15]]
        return {"total": total, "rows": shaped}

    def get(self, user, kind, record_id, protected=True) -> dict | None:
        idc = self.records[kind]["id"]
        for r in self._rows(kind):
            if str(r.get(idc)) == str(record_id) and (not protected or self._in_scope(user, kind, r)):
                return self._shape(user, kind, r, protected)
        return None

    # -- used by the evaluator/demo; a REST source does not support the full self-test
    def roles(self) -> list:
        return list({v for rec in self.records.values() for v in rec.get("rows", {})})

    def random_people(self, role, n):
        return []
