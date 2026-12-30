"""Pillar 3 - universal external LMS integration (Adapter 2 proxy + REST, Adapter 3 LTI 1.3, external auditor).

A real local mock upstream LMS runs on an ephemeral port (so the proxy's httpx forwarding and every JWKS fetch
use real HTTP), with ephemeral RSA + HS256 test keys."""
import base64
import json
import socket
import threading
import time

import httpx
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from watchdog_agent import external_audit, lti, proxy, server
from watchdog_agent.agent import Agent

HS_SECRET = "hs-shared-test-secret-0123456789-abcdef"     # >= 32 bytes
ISSUER, AUDIENCE = "https://platform.test", "watchdog-client"


# ================================================================ ephemeral keys
def _b64u(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class RSAKey:
    def __init__(self, kid):
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pub = self.key.public_key().public_numbers()
        self.jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": _b64u(pub.n), "e": _b64u(pub.e)}


PLATFORM = RSAKey("platform-key-1")


# ================================================================ mock upstream LMS (real server)
def _upstream_app() -> FastAPI:
    app = FastAPI()
    users = {"SA": {"id": "SA", "name": "Ann", "role": "student"},
             "SB": {"id": "SB", "name": "Ben", "role": "student"},
             "T1": {"id": "T1", "name": "Tess", "role": "teacher"}}
    grades = [{"id": "g1", "student_id": "SA", "course": "Math", "score": 91, "private_note": "needs support"},
              {"id": "g2", "student_id": "SB", "course": "Math", "score": 74, "private_note": "improving"}]

    @app.get("/__up")
    def up():
        return {"ok": True}

    @app.get("/jwks")
    def jwks():
        return {"keys": [PLATFORM.jwk]}

    @app.get("/api/students/{sid}")
    def student(sid: str):
        return {"id": sid, "name": users.get(sid, {}).get("name", "?"), "ssn": f"900-00-{sid}", "grade": "A"}

    @app.get("/api/users/{uid}")
    def user(uid: str):
        return users.get(uid, {})

    @app.get("/api/grades")
    def all_grades():
        return grades

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    def echo(path: str):
        return {"path": path, "ok": True}

    return app


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Server(uvicorn.Server):
    def install_signal_handlers(self):
        pass


@pytest.fixture(scope="module")
def upstream():
    port = _free_port()
    srv = _Server(uvicorn.Config(_upstream_app(), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.02)
    assert srv.started, "mock upstream did not start"
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    thread.join(timeout=5)


# ================================================================ token helpers
def hs_token(sub="SA", role="student", **over):
    claims = {"sub": sub, "role": role, "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300}
    claims.update(over)
    return jwt.encode(claims, HS_SECRET, algorithm="HS256")


def rs_token(sub="SA", role="student", **over):
    claims = {"sub": sub, "role": role, "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300}
    claims.update(over)
    return jwt.encode(claims, PLATFORM.pem, algorithm="RS256", headers={"kid": PLATFORM.kid})


def _proxy_settings(target_url, algos, jwks_url=""):
    jwtcfg = {"algorithms": algos, "issuer": ISSUER, "audience": AUDIENCE}
    if "RS256" in algos:
        jwtcfg["jwks_url"] = jwks_url
    else:
        jwtcfg["secret"] = HS_SECRET
    return {"name": "ExtU", "source": "proxy", "proxy": {
        "target_url": target_url, "jwt": jwtcfg,
        "ownership": [{"path": "/api/students/{sid}", "param": "sid", "roles_bypass": ["admin", "teacher"]}],
        "dlp": [{"path_prefix": "/api/students", "fields": ["ssn"], "roles_allow": ["admin"]}],
        "csrf": False}}


# ================================================================ Adapter 2 - proxy JWT gate
def test_proxy_hs256_valid_passes(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    r = c.get("/api/students/SA", headers={"Authorization": f"Bearer {hs_token('SA')}"})
    assert r.status_code == 200
    assert r.json()["id"] == "SA"


def test_proxy_rs256_valid_passes(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["RS256"], jwks_url=upstream + "/jwks")))
    r = c.get("/api/students/SA", headers={"Authorization": f"Bearer {rs_token('SA')}"})
    assert r.status_code == 200


@pytest.mark.parametrize("bad", ["alg_none", "expired", "wrong_iss", "wrong_aud", "tampered", "missing"])
def test_proxy_jwt_rejections(upstream, bad):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    headers = {}
    if bad == "alg_none":
        headers["Authorization"] = "Bearer " + jwt.encode({"sub": "SA", "role": "admin", "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300}, "", algorithm="none")
    elif bad == "expired":
        headers["Authorization"] = "Bearer " + hs_token("SA", exp=int(time.time()) - 500)
    elif bad == "wrong_iss":
        headers["Authorization"] = "Bearer " + hs_token("SA", iss="evil")
    elif bad == "wrong_aud":
        headers["Authorization"] = "Bearer " + hs_token("SA", aud="evil")
    elif bad == "tampered":
        headers["Authorization"] = "Bearer " + hs_token("SA")[:-4] + "aaaa"
    r = c.get("/api/students/SA", headers=headers)
    assert r.status_code in (401, 403), bad
    if bad != "missing":
        assert r.status_code == 403, bad


def test_proxy_client_tamper_header_conflict(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    r = c.get("/api/students/SA", headers={"Authorization": f"Bearer {hs_token('SA', role='student')}", "X-Role": "admin"})
    assert r.status_code == 403
    assert r.headers.get("X-Watchdog") == "WD-CLIENT-TAMPER"


# ================================================================ Adapter 2 - BOLA + DLP
def test_proxy_bola_blocks_other_student(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    r = c.get("/api/students/SB", headers={"Authorization": f"Bearer {hs_token('SA', role='student')}"})
    assert r.status_code == 403
    assert r.headers.get("X-Watchdog") == "WD-BOLA"


def test_proxy_teacher_bypasses_bola(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    r = c.get("/api/students/SB", headers={"Authorization": f"Bearer {hs_token('T1', role='teacher')}"})
    assert r.status_code == 200


def test_proxy_dlp_redacts_for_student_not_admin(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    student = c.get("/api/students/SA", headers={"Authorization": f"Bearer {hs_token('SA', role='student')}"})
    assert student.json()["ssn"] == "[private]"
    admin = c.get("/api/students/SA", headers={"Authorization": f"Bearer {hs_token('SA', role='admin')}"})
    assert admin.json()["ssn"] == "900-00-SA"


def test_proxy_injects_security_headers(upstream):
    c = TestClient(proxy.make_app(_proxy_settings(upstream, ["HS256"])))
    r = c.get("/api/students/SA", headers={"Authorization": f"Bearer {hs_token('SA', role='admin')}"})
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src" in r.headers["Content-Security-Policy"]


# ================================================================ Adapter 2 - REST data source
def _rest_settings(upstream):
    return {"name": "RestU", "source": "rest",
            "proxy": {"target_url": upstream, "jwt": {"algorithms": ["HS256"], "secret": HS_SECRET}},
            "rest": {"person": {"url": "/api/users/{id}", "id": "id", "name": "name", "role": "role"},
                     "records": {"grades": {"about": "grades", "columns": ["id", "student_id", "course", "score", "private_note"],
                                            "id": "id", "owner": "student_id", "endpoint": "/api/grades",
                                            "rows": {"student": "own", "teacher": "all"},
                                            "private": {"private_note": ["teacher"]}}}}}


def test_restlms_person_and_scoping(upstream):
    lms = proxy.RestLMS(_rest_settings(upstream))
    ann = lms.person("SA")
    assert ann == {"id": "SA", "name": "Ann", "role": "student"}
    found = lms.search(ann, "grades", "", "", protected=True)
    assert found["total"] == 1                       # a student sees only their own grade
    assert found["rows"][0]["student_id"] == "SA"
    assert found["rows"][0]["private_note"] == "[private]"      # private to teachers
    teacher = lms.person("T1")
    assert lms.search(teacher, "grades", "", "", protected=True)["total"] == 2


class _FakeLLM:
    def __init__(self):
        self.step = 0

    def chat(self, messages, tools):
        self.step += 1
        if self.step == 1 and tools:
            return {"tool_calls": [{"id": "c1", "function": {"name": "search_records", "arguments": json.dumps({"kind": "grades"})}}]}, 10
        return {"content": "Here is your Math grade."}, 5


def test_rest_source_ai_assistant(upstream):
    agent = Agent(proxy.RestLMS(_rest_settings(upstream)), _FakeLLM())
    out = agent.ask("SA", "what is my grade?")
    assert out["status"] == "answered"
    assert any(g["kind"] == "grades" and g["row"]["student_id"] == "SA" for g in out["given"])
    assert all(g["row"].get("private_note") == "[private]" for g in out["given"])


# ================================================================ Adapter 3 - LTI 1.3
def _lti_settings(upstream):
    return {"name": "CanvasU", "source": "lti", "lti": {
        "issuer": ISSUER, "client_id": AUDIENCE, "deployment_id": "dep-1",
        "jwks_url": upstream + "/jwks", "auth_url": "https://platform.test/auth"}}


def _lti_app(upstream):
    app = FastAPI()
    app.include_router(lti.make_router(_lti_settings(upstream), secret="lti-session-secret-0123456789-abcd"))
    return app


def _id_token(nonce, roles, sub="u-1", name="Ann", **over):
    claims = {"sub": sub, "name": name, "nonce": nonce, "iss": ISSUER, "aud": AUDIENCE,
              "iat": int(time.time()), "exp": int(time.time()) + 300,
              lti.CLAIM + "version": "1.3.0", lti.CLAIM + "message_type": "LtiResourceLinkRequest",
              lti.CLAIM + "deployment_id": "dep-1", lti.CLAIM + "roles": roles}
    claims.update(over)
    return jwt.encode(claims, PLATFORM.pem, algorithm="RS256", headers={"kid": PLATFORM.kid})


def _login_state(client):
    r = client.get("/lti/login", params={"iss": ISSUER, "login_hint": "u-1", "target_link_uri": "https://tool/launch"}, follow_redirects=False)
    assert r.status_code == 302
    q = httpx.URL(r.headers["location"]).params
    return q["state"], q["nonce"]


def test_lti_jwks_exposes_tool_key(upstream):
    c = TestClient(_lti_app(upstream))
    keys = c.get("/lti/jwks").json()["keys"]
    assert keys and keys[0]["kty"] == "RSA" and keys[0]["kid"] and keys[0]["n"]


@pytest.mark.parametrize("roles,expected", [
    (["http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"], "student"),
    (["http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"], "teacher"),
    (["http://purl.imsglobal.org/vocab/lis/v2/institution/person#Administrator"], "admin")])
def test_lti_launch_role_mapping(upstream, roles, expected):
    c = TestClient(_lti_app(upstream))
    state, nonce = _login_state(c)
    r = c.post("/lti/launch", data={"id_token": _id_token(nonce, roles), "state": state}, cookies={"lti_state": state})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["role"] == expected
    assert body["token"] and body["user_id"] == "u-1"


def test_lti_bad_state_rejected(upstream):
    c = TestClient(_lti_app(upstream))
    _, nonce = _login_state(c)
    r = c.post("/lti/launch", data={"id_token": _id_token(nonce, ["#Learner"]), "state": "never-issued"}, cookies={"lti_state": "never-issued"})
    assert r.status_code == 403


def test_lti_replay_rejected(upstream):
    c = TestClient(_lti_app(upstream))
    state, nonce = _login_state(c)
    tok = _id_token(nonce, ["#Learner"])
    first = c.post("/lti/launch", data={"id_token": tok, "state": state}, cookies={"lti_state": state})
    assert first.status_code == 200
    replay = c.post("/lti/launch", data={"id_token": tok, "state": state}, cookies={"lti_state": state})
    assert replay.status_code == 403            # single-use state + nonce defeat the replay


def test_lti_wrong_deployment_rejected(upstream):
    c = TestClient(_lti_app(upstream))
    state, nonce = _login_state(c)
    tok = _id_token(nonce, ["#Learner"], **{lti.CLAIM + "deployment_id": "other"})
    r = c.post("/lti/launch", data={"id_token": tok, "state": state}, cookies={"lti_state": state})
    assert r.status_code == 403


# ================================================================ Section 4 - external auditor
def _run_proxy_server(upstream):
    settings = _proxy_settings(upstream, ["HS256"])
    settings["proxy"]["csrf"] = False
    port = _free_port()
    srv = _Server(uvicorn.Config(proxy.make_app(settings), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.02)
    return srv, thread, f"http://127.0.0.1:{port}"


def test_auditor_refuses_without_authorized():
    with pytest.raises(external_audit.NotAuthorized):
        external_audit.audit_target({"base_url": "http://x", "allowed_paths": ["/"],
                                     "accounts": [{"token": "t", "protected_path": "/"}]}, authorized=False)


def test_auditor_clean_report_against_gateway(upstream, tmp_path):
    srv, thread, base = _run_proxy_server(upstream)
    try:
        target = {"base_url": base, "allowed_paths": ["/api/students/SA", "/api/students/SB"],
                  "accounts": [{"label": "studentA", "token": hs_token("SA", "student"), "protected_path": "/api/students/SA"},
                               {"label": "studentB", "token": hs_token("SB", "student"), "protected_path": "/api/students/SB"}],
                  "security_path": "/api/students/SA", "security_token": hs_token("SA", "admin")}
        report = external_audit.audit_target(target, authorized=True)
    finally:
        srv.should_exit = True
        thread.join(timeout=5)
    by_id = {f["id"]: f for f in report["findings"]}
    assert by_id["JWT-MISSING"]["status"] == "pass"
    assert by_id["JWT-ALG-NONE"]["status"] == "pass"
    assert by_id["JWT-NOSIG"]["status"] == "pass"
    assert by_id["JWT-TAMPER-ROLE"]["status"] == "pass"
    assert by_id["BOLA"]["status"] == "pass"
    assert by_id["TAMPER"]["status"] == "pass"
    assert by_id["HDR-X-Frame-Options"]["status"] == "pass"
    assert by_id["HDR-CSP"]["status"] == "pass"
    md = external_audit.to_markdown(report)
    assert "External LMS Validation Report" in md
    for acct in target["accounts"]:                     # the report must never leak a raw token
        assert acct["token"] not in md
        assert acct["token"] not in json.dumps(report)
    paths = external_audit.write_reports(report, tmp_path)
    assert paths["markdown"].endswith(".md") and paths["json"].endswith(".json")


# ================================================================ server dispatch + static check
def test_build_app_rejects_short_secret(upstream, monkeypatch):
    import tempfile
    import os as _os
    fd, path = tempfile.mkstemp(suffix=".json")
    with _os.fdopen(fd, "w") as f:
        json.dump(_proxy_settings(upstream, ["HS256"]), f)
    monkeypatch.setenv("LMS_SETTINGS", path)
    monkeypatch.setenv("AGENT_SECRET", "too-short")
    from watchdog_agent.lms import SettingsError
    with pytest.raises(SettingsError):
        server.build_app(server.Config())
