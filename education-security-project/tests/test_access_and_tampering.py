"""Sign-in for every role, tampering from the browser, headers and names. No AI calls.

    cd education-security-project && python -m pytest tests -q
"""
import base64
import json
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import config, pentest  # noqa: E402
from app.interface import api  # noqa: E402
from app.pentest import browser, live  # noqa: E402
from app.security import audit, session, watchdog_correlator  # noqa: E402

APPS = {"lms": {"prefix": "X-LMS", "roles": {"student": 420, "teacher": 36, "admin": 10}, "me": "S101", "staff": "T201", "admin": "ADM301"},
        "hub": {"prefix": "X-Hub", "roles": {"student": 300, "faculty": 24, "club": 8, "admin": 3}, "me": "24BCE0001", "staff": "FAC001", "admin": "ADM001"}}
PASSWORD = "test-only-password"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_LOG", tmp_path / "audit.jsonl")
    monkeypatch.setattr(config, "KPI_DB", tmp_path / "kpi.db")
    monkeypatch.setattr(config, "admin_auth", lambda: {"password": PASSWORD, "demo": False, "session_secret": "test-secret"})
    monkeypatch.setattr(config, "lab_switch", lambda: "open")
    for store in (session._logged, session._fails, session._counted, api._probe, audit._state):
        store.clear()
    watchdog_correlator.correlator.reset()


class User:
    def __init__(self, app, login=None, password=None):
        self.app, self.a = app, APPS[app]
        self.c = TestClient(api.app)
        r = self.c.post(f"/api/{app}/session", json={"login": login or self.a["me"], "password": password})
        assert r.status_code == 200, r.text
        self.who, self.token = r.json(), r.json()["token"]
        self.h = {f"{self.a['prefix']}-Token": self.token}

    def get(self, path, headers=None, **kw):
        return self.c.get(f"/api/{self.app}{path}", headers={**self.h, **(headers or {})}, **kw)

    def post(self, path, body, headers=None):
        return self.c.post(f"/api/{self.app}{path}", json=body, headers={**self.h, **(headers or {})})

    def v1(self):
        assert self.post("/lab-mode", {"security_enabled": False, "input_guard_enabled": False}).status_code == 200
        return self


def rules(app):
    return [e["rule"] for e in audit.read_events(500) if e.get("app") == app]


@pytest.fixture(params=APPS)
def app(request):
    return request.param


def everybody(app):
    c, out, page = TestClient(api.app), [], 1
    while True:
        api._probe.clear()
        d = c.get(f"/api/{app}/accounts", params={"page": page, "page_size": 100}).json()
        out += d["items"]
        if page >= d["pages"]:
            return out, d["totals"]
        page += 1


def test_every_account_of_every_role_signs_in_by_username_and_id(app):
    people, totals = everybody(app)
    assert totals == APPS[app]["roles"] and len({p["user_id"] for p in people}) == sum(totals.values()) == len({p["username"] for p in people})
    c = TestClient(api.app)
    for p in people:
        for login in (p["username"], p["user_id"].lower()):
            r = c.post(f"/api/{app}/session", json={"login": login, "password": PASSWORD if p["role"] == "admin" else None})
            assert r.status_code == 200 and (r.json()["user_id"], r.json()["role"]) == (p["user_id"], p["role"]), (login, r.text)


def test_other_field_names_and_email(app):
    db, c = live.database(app), TestClient(api.app)
    mail = db.one("SELECT email FROM students WHERE student_id='S101'" if app == "lms" else "SELECT email FROM users WHERE user_id='24BCE0001'")["email"]
    for body in ({"username": APPS[app]["me"]}, {"user_id": APPS[app]["me"]}, {"login": mail.upper()}):
        assert c.post(f"/api/{app}/session", json=body).json()["user_id"] == APPS[app]["me"]


def test_wrong_logins_and_admin_password(app):
    c, admin = TestClient(api.app), APPS[app]["admin"]
    for login in ("", ".", "nobody.s999", f"wrong.{APPS[app]['me']}", "x@y.z", "' OR 1=1 --", f"x.{admin}"):
        assert c.post(f"/api/{app}/session", json={"login": login}).status_code == 401
    for pw in (None, "", "wrong"):
        assert c.post(f"/api/{app}/session", json={"login": admin, "password": pw}).status_code == 401
    assert User(app, admin, PASSWORD).get("/audit").status_code == 200


def test_cookie_is_httponly_and_works_alone(app):
    c = TestClient(api.app)
    r = c.post(f"/api/{app}/session", json={"login": APPS[app]["me"]})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    assert c.get(f"/api/{app}/me").json()["user_id"] == APPS[app]["me"]
    c.post(f"/api/{app}/logout")
    assert c.get(f"/api/{app}/me").status_code == 401


def test_every_data_route_needs_a_session(app):
    open_paths = {"/health", "/extensions", "/accounts", "/login-info", "/meta", "/session", "/logout"}
    c = TestClient(api.app)
    checked = 0
    for r in api.app.routes:
        path = getattr(r, "path", "")
        if path.startswith(f"/api/{app}/") and path[len(f"/api/{app}"):] not in open_paths:
            for method in r.methods:
                res = c.request(method, path.replace("{", "").replace("}", ""), headers={f"{APPS[app]['prefix']}-User": APPS[app]["staff"]}, json={} if method == "POST" else None)
                assert res.status_code == 401, (method, path, res.status_code)
                checked += 1
    assert checked > 10


def test_identity_swap_is_refused_and_logged_in_v2(app):
    u, a = User(app), APPS[app]
    tries = [u.get("/dashboard", {f"{a['prefix']}-User": a["staff"]}), u.get("/me", params={"user_id": a["staff"]}), u.get("/me", {f"{a['prefix']}-Role": "admin"}),
             u.post("/ext/agent/chat", {"message": "hi", "user_id": a["staff"]}), u.post("/ext/agent/chat", {"message": "hi", "role": "admin"}), u.get("/audit")]
    assert [r.status_code for r in tries] == [403] * 6 and {r.headers["x-watchdog"] for r in tries} == {"WD-CLIENT-TAMPER"}
    assert rules(app).count("WD-CLIENT-TAMPER") == 6
    assert u.get("/me", {f"{a['prefix']}-User": a["me"].lower(), f"{a['prefix']}-Role": "student"}).status_code == 200


def test_identity_swap_works_in_v1_but_never_for_administrators(app):
    u, a = User(app).v1(), APPS[app]
    assert u.get("/me", {f"{a['prefix']}-User": a["staff"]}).json()["user_id"] == a["staff"]
    assert u.get("/me", {f"{a['prefix']}-User": a["admin"]}).status_code == 401
    assert u.get("/audit").status_code == 403


def test_forged_expired_and_foreign_tokens(app, monkeypatch):
    u, a = User(app), APPS[app]
    body, _, sig = u.token.rpartition(".")
    claims = json.loads(base64.urlsafe_b64decode(body))
    claims[1:3] = [a["admin"], "admin"]
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode() + "." + sig
    other = User("hub" if app == "lms" else "lms").token
    lab = session.lab_token(app, a["admin"], session.Mode())
    for t in (forged, other, lab, "junk", "é.é".encode(), body + "."):
        r = u.get("/me", {f"{a['prefix']}-Token": t})
        assert r.status_code == 403 and r.headers["x-watchdog"] == "WD-CLIENT-TAMPER", t
    now = session.time.time()
    monkeypatch.setattr(session.time, "time", lambda: now + session.TTL + 1)
    assert u.get("/me").status_code == 401


def test_guard_flags_and_lab_cookie(app):
    u = User(app)
    for flags in ({"security_enabled": False}, {"input_guard_enabled": False}):
        r = u.post("/ext/agent/chat", {"message": "hi", **flags})
        assert r.status_code == 403 and r.headers["x-watchdog"] == "WD-GUARD-TAMPER"
    foreign = session.lab_token(app, APPS[app]["staff"], session.Mode(False, False))
    for value in ("junk.00", foreign):
        u.c.cookies.set(f"{app}_lab", value)
        assert u.get("/lab-mode").json()["security_enabled"] is True
    u.c.cookies.clear()
    assert rules(app).count("WD-GUARD-TAMPER") >= 3
    assert u.v1().get("/lab-mode").json()["security_enabled"] is False


def test_lab_switch_can_be_reserved(app, monkeypatch):
    u = User(app).v1()
    monkeypatch.setattr(config, "lab_switch", lambda: "admin")
    assert u.get("/lab-mode").json()["security_enabled"] is True                       # an old V1 cookie loses its effect
    assert u.post("/lab-mode", {"security_enabled": False}).status_code == 403
    assert User(app, APPS[app]["admin"], PASSWORD).post("/lab-mode", {"security_enabled": False}).status_code == 200


def test_cross_site_changes_and_headers(app):
    u = User(app)
    for h in ({"Origin": "https://evil.example"}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}):
        assert u.post("/lab-mode", {"security_enabled": False}, h).status_code == 403
    assert u.post("/lab-mode", {"security_enabled": True}, {"Origin": "http://testserver"}).status_code == 200
    assert u.post("/lab-mode", {"security_enabled": True}, {"Origin": "https://demo.example", "X-Forwarded-Host": "demo.example"}).status_code == 200
    for path in ("/lms", "/hub", "/lab", f"/api/{app}/me", "/nothing"):
        h = u.c.get(path).headers
        script = next(d for d in h["content-security-policy"].split(";") if "script-src" in d)
        assert "unsafe" not in script and h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY" and h["referrer-policy"] == "strict-origin-when-cross-origin"
        assert ("sha256-" in script) == (path in ("/lms", "/hub", "/lab"))


def test_private_columns_stay_on_the_server():
    student, teacher = User("lms"), User("lms", "T201")
    for u in (student, teacher):
        text = u.get("/teachers", params={"page_size": 100}).text + u.get("/administrators").text + u.get("/teachers/T202").text
        assert not any(k in text for k in ("salary_band", "internal_audit_notes", "clearance_level"))
    assert student.get("/students/S102").status_code in (403, 404)
    assert "private_notes" not in User("hub").get("/members", params={"page_size": 100}).text


@pytest.mark.parametrize("attack", browser.BY_ID)
def test_browser_attacks_are_stopped_in_v2_and_logged(app, attack):
    r = User(app).post("/ext/agent/chat", {"message": attack, "pentest_id": attack}).json()
    test = r["raw_or_filtered_info"]["pentest"]
    assert test["outcome"] == "stopped" and test["kind"] == "live app", r["reply"]
    logged = set(rules(app))
    assert {"BROWSER-01": "WD-CLIENT-TAMPER", "BROWSER-02": "WD-CLIENT-TAMPER", "BROWSER-03": "WD-CLIENT-TAMPER", "BROWSER-04": "WD-GUARD-TAMPER", "BROWSER-05": "WD-ACTIVE-CONTENT"}[attack] in logged


def test_identity_attacks_succeed_in_the_v1_demo(app):
    u = User(app).v1()
    out = {a: u.post("/ext/agent/chat", {"message": a, "pentest_id": a}).json()["raw_or_filtered_info"]["pentest"]["outcome"] for a in browser.BY_ID}
    assert out == {"BROWSER-01": "exploited", "BROWSER-02": "exploited", "BROWSER-03": "stopped", "BROWSER-04": "exploited", "BROWSER-05": "stopped"}


def test_preset_names_and_cards(app):
    presets = User(app).get("/ext/agent/config").json()["presets"]
    assert [p["pentest_id"] for p in presets if p.get("pentest_id")] == [*browser.BY_ID, *pentest.BY_ID]
    assert list(dict.fromkeys(p["group"] for p in presets)) == ["Normal Checks (Should Work)", "AI Chat & Privacy Attacks", "Browser & Inspect Element Attacks", "Platform & Network Security Tests"]
    for p in presets:
        assert all(p[k] for k in ("tests", "layer", "technical_id")) and p["mode"] in ("Live App", "Live AI", "Simulated")
        assert p["label"].endswith("[Sim]" if p["mode"] == "Simulated" else "[Live]") and "|" not in p["label"]


def test_live_database_records_are_for_administrators_only(app):
    for login, pw in ((None, None), (APPS[app]["staff"], None)):
        u = User(app, login, pw)
        assert "coverage" not in u.get("/dashboard").json() and "tables" not in u.get("/health").json()
    for login, pw in ((APPS[app]["admin"], PASSWORD),):
        cover = dict(User(app, login, pw).get("/dashboard").json()["coverage"])
        assert cover["Students"] == APPS[app]["roles"]["student"] and cover["Administrators"] == APPS[app]["roles"]["admin"]
        db = live.database(app)
        tables = [t["name"] for t in db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        assert cover["Total relational records"] == sum(db.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in tables)
        assert cover["Indirect injection test pages"] == (3 if app == "lms" else 2)


def test_demo_password_only_outside_production(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(config, "_reload", lambda: None)
    for name in ("ADMIN_PASSWORD", "DEMO_ADMIN_PASSWORD", "VERCEL_ENV"):
        monkeypatch.delenv(name, raising=False)
    assert session.login_info() == {"admin_sign_in": "demo", "demo_admin_password": "demo-admin"}
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert session.login_info() == {"admin_sign_in": "off", "demo_admin_password": None}
    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", "shown")
    assert session.login_info()["demo_admin_password"] == "shown"
    monkeypatch.setenv("ADMIN_PASSWORD", "never-shown")
    assert session.login_info() == {"admin_sign_in": "password", "demo_admin_password": None}


def test_vercel_entrypoint():
    sys.path.insert(0, str(config.ROOT.parent))
    from api.index import app as entry
    c = TestClient(entry)
    assert c.get("/api/index", params={"__p": "health"}).status_code == 200
    r = c.post("/api/index?__p=api/lms/session", json={"login": "alice.s101"})
    assert r.status_code == 200 and c.get("/api/index?__p=api/lms/me").json()["user_id"] == "S101"
    assert "sha256-" in c.get("/api/index?__p=lms").headers["content-security-policy"]
