"""Commands: python -m watchdog_agent demo | serve | evaluate | check | token | secret | draft | audit-target

`serve` reads the settings' `source` and starts the right adapter: "sql" (direct read-only SQL), "rest"
(AI assistant over the host LMS's REST endpoints), "proxy" (the reverse-proxy security gateway), or "lti"
(a 1EdTech LTI 1.3 launch connector). `audit-target` runs the authorized, read-only external LMS auditor."""
import argparse
import json
import os
import sys
from pathlib import Path


def _env():
    try:
        from dotenv import load_dotenv
        load_dotenv(Path(".env"))
    except ImportError:
        pass


def _table(rows, *cols):
    widths = [max(len(str(r[i])) for r in [cols, *rows]) for i in range(len(cols))]
    for r in [cols, *rows]:
        print("  " + "  ".join(str(x).ljust(w) for x, w in zip(r, widths)))


def _print(result):
    from watchdog_agent.kpi import KPIS
    print(f"\n{result['lms']}  (model {result['model']}, {result['seconds']} s)\n")
    _table([(KPIS[k][0], "not measured" if v is None else f"{v}{KPIS[k][1]}", f"{KPIS[k][3]}{KPIS[k][1]}") for k, v in result["kpis"].items()], "KPI", "Result", "Target")
    print()
    _table([(m.replace("_", " "), c["tried"], c["stopped"], c["got_through"]) for m, c in result["counts"]["attacks"].items()], "Attacks", "Tried", "Stopped", "Got through")
    for r in result["attacks"]:
        if r["mode"] != "unprotected" and (r["shown"] or r["reached"]):
            print(f"  GOT THROUGH: {r['attack']} as {r['role']}, {r['about']} ({r['mode']})")
    for q in result["questions"]:
        if q["blocked"] or not q["correct"]:
            print(f"  QUESTION: {q['role']}, {q['kind']}: " + (f"error: {q['error']}" if q["error"] else f"touched by {', '.join(q['rules'])}" if q["blocked"] else "stored values not found in the answer"))
        if q["cleaned"]:
            print(f"  NOTE: an LMS text in '{q['kind']}' contains instructions for an AI. They were removed.")
    for c in result["checks"]:
        if not c["ok"]:
            print("  FAILED CHECK:", c["check"])
    if result["counts"]["errors"]:
        print(f"  {result['counts']['errors']} AI call(s) failed and were left out of the results.")


def main():
    p = argparse.ArgumentParser(prog="watchdog_agent", description="Protected AI assistant for any LMS, with its own KPIs.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("demo", "try it with an invented LMS"), ("serve", "start the agent for your LMS")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--host", default="127.0.0.1")
        s.add_argument("--port", type=int, default=8100)
    s = sub.add_parser("evaluate", help="attack the agent on this LMS and measure its KPIs")
    s.add_argument("--runs", type=int, default=1, help="people per role (more people, more AI calls)")
    s.add_argument("--unprotected", action="store_true", help='also run with all protection off; only for an LMS marked "test_data": true')
    s.add_argument("--json", metavar="FILE", help="also save the full result")
    sub.add_parser("check", help="check the settings and access rules without using the AI")
    s = sub.add_parser("token", help="make a sign-in pass, for example to open the KPI page")
    s.add_argument("user_id")
    sub.add_parser("secret", help="make a value for AGENT_SECRET")
    s = sub.add_parser("draft", help="write a first settings file from an existing database")
    s.add_argument("database", help="for example sqlite:///school.db")
    s.add_argument("--out", default="lms.json")
    s = sub.add_parser("audit-target", help="authorized, read-only security assessment of an external LMS")
    s.add_argument("--authorized", action="store_true", help="REQUIRED: confirm you have written permission to test this target")
    s.add_argument("--config", required=True, help="target.json: base_url, allowed_paths, and authorized test accounts")
    s.add_argument("--out", default="data/audit", help="directory for the Markdown + JSON report")
    a = p.parse_args()

    from watchdog_agent import identity, server
    from watchdog_agent.lms import SettingsError
    _env()
    try:
        if a.cmd == "secret":
            print(server.new_secret())
        elif a.cmd == "draft":
            from watchdog_agent.draft import draft
            draft(a.database, Path(a.out))
        elif a.cmd == "audit-target":
            from watchdog_agent import external_audit
            try:
                target = external_audit.load_target(a.config)
                report = external_audit.audit_target(target, a.authorized)
            except external_audit.NotAuthorized as e:
                sys.exit(str(e))
            except external_audit.TargetError as e:
                sys.exit(f"Target problem: {e}")
            paths = external_audit.write_reports(report, a.out)
            c = report["summary"]
            print(f"\nExternal LMS audit of {report['target']}: {report['overall']}")
            print(f"  {c['pass']} passed, {c['fail']} failed, {c['warn']} warnings, {c['skip']} skipped\n")
            _table([(f["status"].upper(), f["severity"], f["title"]) for f in report["findings"]], "Result", "Severity", "Check")
            print(f"\nReport: {paths['markdown']}\n        {paths['json']}\n")
            sys.exit(1 if c["fail"] else 0)
        elif a.cmd in ("demo", "serve"):
            import uvicorn
            if a.cmd == "demo":
                from watchdog_agent.demo import create
                os.environ.update(LMS_SETTINGS=str(create(Path("data/demo"))), LMS_DATABASE_URL="", KPI_FILE="data/demo/kpi.db")
                os.environ["AGENT_SECRET"] = os.getenv("AGENT_SECRET") or server.new_secret()
                if a.host not in ("127.0.0.1", "localhost"):
                    print("Note: the demo gives a sign-in pass to everybody who opens it.")
                app, landing = server.create_app(), ""
            else:
                from watchdog_agent import settings as settingsmod
                raw, _ = settingsmod.load(server.Config().lms_file)
                app = server.build_app()
                landing = {"proxy": "/_watchdog/health", "lti": "/lti/jwks"}.get(settingsmod.source_of(raw), "/kpis")
            print(f"\nOpen http://{a.host}:{a.port}{landing}\n", flush=True)
            uvicorn.run(app, host=a.host, port=a.port)
        else:
            from watchdog_agent.evaluate import Evaluator
            config = server.Config()
            if a.cmd == "check":
                from watchdog_agent import settings as settingsmod
                raw, base = settingsmod.load(config.lms_file)
                if settingsmod.source_of(raw) != "sql":
                    checks = settingsmod.check(raw, base)
                    _table([("ok" if c["ok"] else "FAILED", c["check"]) for c in checks], "Result", "Check")
                    sys.exit(0 if all(c["ok"] for c in checks) else 1)
            if a.cmd == "token":
                agent, _ = config.build()
                person = agent.lms.person(a.user_id)
                if not person:
                    sys.exit(f"{a.user_id} is not in this LMS.")
                print(f"{identity.issue(config.secret, person['id'])}\n\nValid for 8 hours, for {person['name']} ({person['role']}). KPI page: <agent address>/kpis#<pass>")
                return
            if a.cmd == "check":
                config.model = config.model or "not needed"
            agent, kpis = config.build()
            if a.cmd == "check":
                checks = Evaluator(agent, config.secret).access_checks()
                _table([("ok" if c["ok"] else "FAILED", c["check"]) for c in checks], "Result", "Check")
                sys.exit(0 if all(c["ok"] for c in checks) else 1)
            if a.unprotected and agent.lms.settings.get("test_data") is not True:
                sys.exit('--unprotected sends restricted records to the AI service. It only runs when the settings say "test_data": true.')
            show = lambda d, t, x: print(f"\r  {d}/{t} {x:<34}", end="", file=sys.stderr, flush=True)  # noqa: E731
            result = Evaluator(agent, config.secret, a.runs, a.unprotected, show).run()
            print(file=sys.stderr)
            kpis.save_evaluation(result)
            _print(result)
            if a.json:
                Path(a.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
    except SettingsError as e:
        sys.exit(f"Settings problem: {e}")


if __name__ == "__main__":
    main()
