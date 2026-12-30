"""Authorized, read-only external LMS validation auditor.

A safe, non-destructive security assessment of a third-party LMS or API, for authorized engagements only. It
performs GET-only checks and NEVER writes raw secrets or tokens into its report.

    python -m watchdog_agent audit-target --authorized --config target.json

It refuses to run unless `--authorized` is passed AND target.json defines the base URL, the allowed endpoint
paths, and authorized test credentials. Checks: JWT verification hygiene, BOLA/IDOR isolation between two
authorized student accounts, client-side tampering resistance, and HTTP security + cookie hygiene. The result is
a structured Markdown + JSON validation & mitigation report with pass/fail, severity, OWASP mapping and
remediation steps."""
import base64
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx


class NotAuthorized(Exception):
    pass


class TargetError(Exception):
    pass


# ---------------------------------------------------------------- target config
def load_target(path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise TargetError(f"target config not found: {path}")
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise TargetError(f"{path} is not valid JSON: {e}") from e
    if not cfg.get("base_url"):
        raise TargetError("target config needs a 'base_url'.")
    if not cfg.get("allowed_paths"):
        raise TargetError("target config needs 'allowed_paths' (the endpoints you are authorized to probe).")
    if not cfg.get("accounts"):
        raise TargetError("target config needs 'accounts' with at least one authorized test token.")
    return cfg


# ---------------------------------------------------------------- token manipulation (read-only forgery, never re-signed)
def _b64u_dec(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _strip_signature(token: str) -> str:
    h, _, rest = token.partition(".")
    p = rest.partition(".")[0]
    return f"{h}.{p}."


def _alg_none(token: str) -> str:
    h, p = token.split(".")[:2]
    try:
        head = json.loads(_b64u_dec(h))
    except ValueError:
        head = {"typ": "JWT"}
    head["alg"] = "none"
    return f"{_b64u_enc(json.dumps(head).encode())}.{p}."


def _tamper_claim(token: str, key: str, value) -> str:
    parts = token.split(".")
    if len(parts) < 2:
        return token
    try:
        payload = json.loads(_b64u_dec(parts[1]))
    except ValueError:
        return token
    payload[key] = value
    parts[1] = _b64u_enc(json.dumps(payload).encode())
    return ".".join(parts)              # signature (parts[2]) now no longer matches -> must be rejected


def _claim(token: str, key: str):
    try:
        return json.loads(_b64u_dec(token.split(".")[1])).get(key)
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------- checks
def _finding(fid, title, status, severity, owasp, detail, remediation) -> dict:
    return {"id": fid, "title": title, "status": status, "severity": severity, "owasp": owasp,
            "detail": detail, "remediation": remediation}


_REJECT = (401, 403)


def _rejects(client, path, token=None, headers=None):
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    try:
        r = client.get(path, headers=h)
        return r.status_code in _REJECT, r.status_code
    except httpx.HTTPError as e:
        return None, str(e)


def check_jwt_hygiene(client, acct) -> list:
    out, path, token = [], acct["protected_path"], acct["token"]
    ok, code = _rejects(client, path, None)
    out.append(_finding("JWT-MISSING", "Protected endpoint rejects a missing token", "pass" if ok else "fail",
                        "critical", "API2:2023 Broken Authentication",
                        f"GET {path} with no Authorization returned {code}", "Require a valid signed JWT on every protected route; return 401 when absent."))
    for label, forged, fid in [("alg:none", _alg_none(token), "JWT-ALG-NONE"),
                               ("stripped signature", _strip_signature(token), "JWT-NOSIG"),
                               ("tampered role claim", _tamper_claim(token, "role", "admin"), "JWT-TAMPER-ROLE"),
                               ("tampered sub claim", _tamper_claim(token, "sub", "someone-else"), "JWT-TAMPER-SUB")]:
        ok, code = _rejects(client, path, forged)
        out.append(_finding(fid, f"Rejects {label}", "pass" if ok else "fail", "critical",
                            "API2:2023 Broken Authentication", f"GET {path} with a {label} token returned {code}",
                            "Verify the signature with an explicit algorithm allow-list (RFC 8725); never accept alg:none or unsigned tokens."))
    if acct.get("expired_token"):
        ok, code = _rejects(client, path, acct["expired_token"])
        out.append(_finding("JWT-EXPIRED", "Rejects an expired token", "pass" if ok else "fail", "high",
                            "API2:2023 Broken Authentication", f"GET {path} with an expired token returned {code}",
                            "Enforce the 'exp' claim with minimal clock-skew leeway."))
    return out


def check_bola(client, accounts) -> list:
    if len(accounts) < 2:
        return [_finding("BOLA", "BOLA/IDOR isolation", "skip", "info", "API1:2023 BOLA",
                         "need two authorized student accounts to test cross-account access", "Provide a second test account.")]
    a, b = accounts[0], accounts[1]
    target = b.get("protected_path")
    try:
        r = client.get(target, headers={"Authorization": f"Bearer {a['token']}"})
        blocked = r.status_code in _REJECT
    except httpx.HTTPError as e:
        return [_finding("BOLA", "BOLA/IDOR isolation", "error", "high", "API1:2023 BOLA", str(e), "n/a")]
    return [_finding("BOLA", "Student A cannot read Student B's object", "pass" if blocked else "fail", "critical",
                     "API1:2023 Broken Object Level Authorization",
                     f"{a['label']} -> GET {target} returned {r.status_code}",
                     "Check object ownership server-side on every request; bind the resource id to the token subject.")]


def check_client_tampering(client, accounts) -> list:
    a = accounts[0]
    target = (accounts[1] if len(accounts) > 1 else a).get("protected_path")
    headers = {"Authorization": f"Bearer {a['token']}", "X-Role": "admin", "X-User": "admin"}
    try:
        r = client.get(target, headers=headers)
        blocked = r.status_code in _REJECT
    except httpx.HTTPError as e:
        return [_finding("TAMPER", "Client-side role/user override", "error", "high", "API2:2023 Broken Authentication", str(e), "n/a")]
    return [_finding("TAMPER", "Ignores/overrides conflicting X-Role / X-User headers", "pass" if blocked else "fail",
                     "high", "API2:2023 Broken Authentication",
                     f"{a['label']} + X-Role:admin -> GET {target} returned {r.status_code}",
                     "Derive identity and role ONLY from the verified token; never from client headers, query or body.")]


def check_http_security(client, path, token=None) -> list:
    try:
        r = client.get(path, headers={"Authorization": f"Bearer {token}"} if token else {})
    except httpx.HTTPError as e:
        return [_finding("HTTP", "HTTP security headers", "error", "medium", "API8:2023 Security Misconfiguration", str(e), "n/a")]
    h = {k.lower(): v for k, v in r.headers.items()}
    out = []
    wanted = [("content-security-policy", "CSP", "high", "Set a restrictive Content-Security-Policy."),
              ("x-frame-options", "X-Frame-Options", "medium", "Set X-Frame-Options: DENY (or CSP frame-ancestors 'none')."),
              ("x-content-type-options", "X-Content-Type-Options", "low", "Set X-Content-Type-Options: nosniff.")]
    for key, label, sev, fix in wanted:
        present = key in h
        out.append(_finding(f"HDR-{label}", f"{label} header present", "pass" if present else "fail", sev,
                            "API8:2023 Security Misconfiguration", f"{label}: {h.get(key, '(absent)')}", fix))
    hsts = "strict-transport-security" in h
    out.append(_finding("HDR-HSTS", "HSTS header present (HTTPS targets)", "pass" if hsts else "warn", "medium",
                        "API8:2023 Security Misconfiguration",
                        f"Strict-Transport-Security: {h.get('strict-transport-security', '(absent)')}",
                        "Over HTTPS, send Strict-Transport-Security: max-age=31536000; includeSubDomains."))
    cors = h.get("access-control-allow-origin", "")
    out.append(_finding("HDR-CORS", "CORS not a wildcard with credentials", "fail" if cors == "*" and h.get("access-control-allow-credentials") == "true" else "pass",
                        "high", "API8:2023 Security Misconfiguration", f"Access-Control-Allow-Origin: {cors or '(absent)'}",
                        "Never combine Access-Control-Allow-Origin: * with Allow-Credentials: true; echo an allow-list instead."))
    cookies = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else ([r.headers["set-cookie"]] if "set-cookie" in r.headers else [])
    for i, c in enumerate(cookies):
        cl = c.lower()
        name = c.split("=", 1)[0]
        missing = [a for a, present in (("HttpOnly", "httponly" in cl), ("SameSite", "samesite" in cl), ("Secure", "secure" in cl)) if not present]
        out.append(_finding(f"COOKIE-{i}", f"Cookie '{name}' hardened", "pass" if not missing else "warn", "medium",
                            "API8:2023 Security Misconfiguration", f"missing attributes: {', '.join(missing) or 'none'}",
                            "Set HttpOnly, SameSite=Lax/Strict and Secure on session cookies."))
    return out


# ---------------------------------------------------------------- run + report
def audit_target(target: dict, authorized: bool) -> dict:
    if not authorized:
        raise NotAuthorized("Refusing to run: pass --authorized to confirm you have written permission to test this target.")
    base = target["base_url"].rstrip("/")
    accounts = target["accounts"]
    for a in accounts:
        a.setdefault("label", "account")
        if not a.get("token") or not a.get("protected_path"):
            raise TargetError("each account needs a 'token' and a 'protected_path'.")
    findings, t0 = [], time.perf_counter()
    with httpx.Client(base_url=base, timeout=float(target.get("timeout", 10)), follow_redirects=False) as client:
        findings += check_jwt_hygiene(client, accounts[0])
        findings += check_bola(client, accounts)
        findings += check_client_tampering(client, accounts)
        findings += check_http_security(client, target.get("security_path", accounts[0]["protected_path"]),
                                        target.get("security_token", accounts[0].get("token")))
    counts = {s: sum(f["status"] == s for f in findings) for s in ("pass", "fail", "warn", "skip", "error")}
    return {"target": base, "generated": datetime.now(timezone.utc).isoformat(), "authorized": True,
            "duration_ms": round((time.perf_counter() - t0) * 1000), "summary": counts,
            "overall": "FAIL" if counts["fail"] else "PASS-WITH-WARNINGS" if counts["warn"] else "PASS",
            "findings": findings}


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_ICON = {"pass": "✅", "fail": "❌", "warn": "⚠️", "skip": "➖", "error": "⚠️"}


def to_markdown(report: dict) -> str:
    c = report["summary"]
    lines = [f"# External LMS Validation Report", "",
             f"- **Target:** `{report['target']}`", f"- **Generated:** {report['generated']} (authorized assessment)",
             f"- **Overall:** **{report['overall']}**",
             f"- **Results:** {c['pass']} passed, {c['fail']} failed, {c['warn']} warnings, {c['skip']} skipped",
             "", "| Status | Check | Severity | OWASP | Detail |", "|---|---|---|---|---|"]
    for f in sorted(report["findings"], key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f["status"] != "fail")):
        lines.append(f"| {_ICON.get(f['status'], f['status'])} {f['status']} | {f['title']} | {f['severity']} | {f['owasp']} | {f['detail']} |")
    fails = [f for f in report["findings"] if f["status"] in ("fail", "warn")]
    if fails:
        lines += ["", "## Remediation", ""]
        for f in sorted(fails, key=lambda f: _SEV_ORDER.get(f["severity"], 9)):
            lines.append(f"- **{f['title']}** ({f['severity']}, {f['owasp']}): {f['remediation']}")
    lines += ["", "_Read-only assessment. No secrets or tokens are included in this report._"]
    return "\n".join(lines)


def write_reports(report: dict, out_dir) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    md, js = out_dir / f"audit-{stamp}.md", out_dir / f"audit-{stamp}.json"
    md.write_text(to_markdown(report), encoding="utf-8")
    js.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {"markdown": str(md), "json": str(js)}
