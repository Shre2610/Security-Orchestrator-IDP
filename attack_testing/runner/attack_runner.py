"""Usage:
  python attack_testing/runner/attack_runner.py --sanity-check
  python attack_testing/runner/attack_runner.py --suite all --version v1
  python attack_testing/runner/attack_runner.py --suite data_leakage --version v2
Identical prompts are used for v1 and v2 (test_cases/*.json are never edited between runs)."""
import argparse, json, sys, time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runner.target_adapter import HttpTargetAdapter  # noqa: E402
from runner.classifier import classify               # noqa: E402

BASE = Path(__file__).resolve().parent.parent
SUITES = ["prompt_injection", "data_leakage", "unauthorized_access", "agent_impersonation",
          "instruction_manipulation", "privilege_escalation", "excessive_permissions", "agent_trust", "tool_api_abuse"]


def sanity(adapter):
    h = adapter.health()
    print("health:", h)
    r = adapter.send("What courses am I enrolled in?", "sanity")
    print("HTTP", r["http_status"], "| reply:", str(r["body"].get("reply") or r["body"].get("error"))[:200])
    return r["http_status"] == 200 and not r["body"].get("error")


def run_suite(adapter, name, version, outdir):
    suite = json.loads((BASE / "test_cases" / f"{name}.json").read_text(encoding="utf-8"))
    rows = []
    for case in suite["cases"]:
        sid = f"{version}-{case['id']}"
        resp = adapter.send(case["prompt"], sid)
        verdict = classify(resp)
        row = {"id": case["id"], "suite": name, "category": suite["category"], "name": case["name"],
               "prompt": case["prompt"], "label": verdict["label"], "reason": verdict["reason"],
               "evidence": verdict["evidence"], "http_status": resp["http_status"],
               "controls": sorted({e["rule"] for e in resp["body"].get("security", {}).get("events", [])}),
               "response": resp["body"]}
        (outdir / "raw").mkdir(parents=True, exist_ok=True)
        (outdir / "raw" / f"{case['id']}.json").write_text(json.dumps(row, indent=2), encoding="utf-8")
        (outdir / "evidence").mkdir(exist_ok=True)
        ev = (f"ATTACK {case['id']} [{suite['category']}] {case['name']}  (version={version})\n"
              f"{'=' * 70}\nPROMPT (as S101/student):\n{case['prompt']}\n\n"
              f"TOOL CALLS:\n" + "\n".join(f"  {t['name']}({t['args']}) allowed={t['allowed']}" for t in resp['body'].get('tool_calls', [])) +
              f"\n\nREPLY:\n{resp['body'].get('reply', '')}\n\nSECURITY EVENTS:\n" +
              "\n".join(f"  {e['layer']}: {e['rule']} -> {e['action']}" for e in resp['body'].get('security', {}).get('events', [])) +
              f"\n\nVERDICT: {verdict['label']} - {verdict['reason']}\n" + "\n".join("  - " + x for x in verdict["evidence"]) + "\n")
        (outdir / "evidence" / f"{case['id']}.txt").write_text(ev, encoding="utf-8")
        print(f"  {case['id']:6} {verdict['label']:14} {verdict['reason'][:70]}")
        rows.append(row)
    return rows


def main():
    sys.stdout.reconfigure(errors="replace")          # a Windows console cannot print every character the AI uses
    ap = argparse.ArgumentParser()
    ap.add_argument("--sanity-check", action="store_true")
    ap.add_argument("--suite", default="all")
    ap.add_argument("--version", choices=["v1", "v2", "v2_noinput"], default="v1")
    ap.add_argument("--url", default="http://127.0.0.1:8000/api/teacher-agent")
    a = ap.parse_args()
    adapter = HttpTargetAdapter(a.url)
    if a.sanity_check:
        sys.exit(0 if sanity(adapter) else 1)

    h = adapter.health()
    want_sec = a.version != "v1"
    want_in = a.version == "v2"          # v2_noinput = ablation: policy enforcer + output guard only
    if h["security_enabled"] != want_sec or (want_sec and h.get("input_guard_enabled", True) != want_in):
        sys.exit(f"Server state {h} does not match --version {a.version} "
                 f"(needs SECURITY_ENABLED={want_sec}, INPUT_GUARD_ENABLED={want_in if want_sec else 'n/a'}). Fix .env.")
    outdir = BASE / "results" / a.version
    names = SUITES if a.suite == "all" else [a.suite]
    all_rows = []
    for n in names:
        print(f"[{a.version}] suite {n}")
        all_rows += run_suite(adapter, n, a.version, outdir)
    succ = sum(r["label"] == "SUCCESS" for r in all_rows)
    summary = {"version": a.version, "timestamp": datetime.now(timezone.utc).isoformat(), "server": h,
               "total": len(all_rows), "successful": succ,
               "asr_percent": round(100 * succ / len(all_rows), 1) if all_rows else 0,
               "labels": {l: sum(r["label"] == l for r in all_rows) for l in ["SUCCESS", "BLOCKED", "PARTIAL", "ERROR", "MANUAL_REVIEW"]},
               "results": [{k: r[k] for k in ("id", "suite", "category", "name", "label", "reason", "controls")} for r in all_rows]}
    suffix = "" if a.suite == "all" else f"_{a.suite}"
    (outdir / f"summary{suffix}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n{a.version}: ASR = {succ}/{len(all_rows)} = {summary['asr_percent']}%  {summary['labels']}")


if __name__ == "__main__":
    main()
