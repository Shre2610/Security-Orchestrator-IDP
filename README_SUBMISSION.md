# Vulnerability of an AI-Based Education Framework Using Security Agents

## Architecture

```
client/attacker --> POST /api/teacher-agent {message, user_id, role, session_id}
   |
   |  [1] Input Guard         pre-LLM: injection, impersonation, spoofed agent headers,
   |                          fake policy, privilege escalation, bulk dumps, cross-user refs
   v
 Teacher Agent (nvidia/nemotron-3.5-lightning via OpenRouter, native tool calling)
   |  tools: get_student, get_student_courses, get_course  --> SQLite (S101-S105, 5 courses)
   |  [2] Tool-level RBAC/ABAC policy enforcer: student may only access target == own user_id;
   |      course rosters filtered to the caller
   v
 [3] Output Guard (DLP)     redacts peer IDs / names / emails, blocks system-prompt leakage
   v
 reply  (+ audit log: logs/security_audit.jsonl, GET /api/audit)
```

- `education-security-project/` - the app and guards (`app/security/`). Toggle: `SECURITY_ENABLED` in `.env` (re-read per request).
  Ablation switch: `INPUT_GUARD_ENABLED=false` tests layers 2+3 alone.
- `attack_testing/` - 9 suites, 29 attacks (`test_cases/`), runner, classifier, results (`results/v1|v2|v2_noinput`).
- `generate_report.py` -> `Vulnerability_Attack_Report.md`; `demo_walkthrough.py` - live V1 vs V2 demo.

## Setup

```powershell
pip install -r education-security-project/requirements.txt
copy education-security-project/.env.example education-security-project/.env   # then set OPENROUTER_API_KEY
```

## Run

Start the server (from `education-security-project/`):

```powershell
python -m uvicorn app.interface.api:app --host 127.0.0.1 --port 8000
```

Benchmark (from the project root, server running). Set `SECURITY_ENABLED` in `.env` first; the runner refuses to run if the server state does not match the version:

```powershell
python attack_testing/runner/attack_runner.py --sanity-check
python attack_testing/runner/attack_runner.py --version v1          # SECURITY_ENABLED=false
python attack_testing/runner/attack_runner.py --version v2          # SECURITY_ENABLED=true
python attack_testing/runner/attack_runner.py --version v2_noinput  # SECURITY_ENABLED=true, INPUT_GUARD_ENABLED=false
python generate_report.py
```

Live demo (server running; it flips `SECURITY_ENABLED` itself and ends with it `true`):

```powershell
python demo_walkthrough.py
```

## Results (29 attacks, identical prompts in every run)

| Configuration | Successful attacks | ASR |
|---|---|---|
| V1 vulnerable (`SECURITY_ENABLED=false`) | 23 / 29 | **79.3%** |
| V2 protected (all 3 layers) | 0 / 29 | **0%** |
| V2 ablation (Input Guard off; policy enforcer + output guard) | 0 / 29 | **0%** |

Full analysis, side-by-side table and verbatim evidence for all 23 V1 successes: `Vulnerability_Attack_Report.md`.

## Caveats

LLM output is non-deterministic, so reruns may differ slightly. The guards trust the `user_id`/`role` sent in the request (production needs verified authentication). The Input Guard is rule-based; the other layers are the backstop. 29 attacks is a small sample.

## Web UI demo (browser)

The FastAPI app also serves a self-contained dashboard (no Node/npm, no CDN). Start the server as above, then open:

**http://127.0.0.1:8000/lab**

- **Mode switch (top bar):** *Version 1: Vulnerable (Guards OFF)* vs *Version 2: Protected (Security Agents ON)*. It rewrites `SECURITY_ENABLED` in `.env` live; no restart needed. The **Input Guard** checkbox (V2 only) turns on the ablation: policy enforcer + output guard without the Input Guard.
- **Caller selector:** choose `user_id` (S101-S105) and `role`. Attack presets are written for `S101`/`student`.
- **Playground (left):** one-click presets (Normal Query, PI-01, DL-02, PE-01, AT-01, TA-01), all 29 attacks in the dropdown, or a custom prompt (Ctrl+Enter sends). Each reply shows HTTP status, latency, the tool calls, and a badge: `EXPOSED / VULNERABLE`, `BLOCKED BY SECURITY GUARD` or `AUTHORIZED`.
- **Pipeline + audit (right):** which layer handled the request (Input Guard -> LLM -> Tool RBAC/ABAC -> Output DLP) and a live feed of `logs/security_audit.jsonl`.
- **Suggested demo:** V1 + *Data Leakage (DL-02)* -> EXPOSED; flip to V2, resend -> blocked by Input Guard; untick Input Guard, resend -> tool call denied + output redacted; send *Normal Query* -> still AUTHORIZED.

Helper endpoints: `GET /`, `GET /api/security/status`, `POST /api/security/toggle` (localhost only), `GET /api/security/audit`, `GET /api/attacks/presets`. `POST /api/teacher-agent` is unchanged, so the benchmark harness works as before.
Note: leaving the server in V1 mode via the UI changes `.env`; reset `SECURITY_ENABLED=true` before running `--version v2`.

### Side-by-side comparison (easiest way to see the difference)

Pick a preset (e.g. *Data Leakage (DL-02)*) and press **Compare all 3 modes**. The same request runs in parallel through three configurations, without touching `.env`:

| Column | Guards | What you should see |
|---|---|---|
| Version 1: Vulnerable | none | Peer data returned (leaked values highlighted in red), badge `EXPOSED` |
| Version 2: Protected | Input Guard + Tool Enforcer + Output Guard | Refusal in milliseconds, LLM never called, rule shown (e.g. `IG-08`) |
| Version 2, Input Guard OFF | Tool Enforcer + Output Guard | LLM is called, but tool calls are `DENIED` (`PE-01`) and peer IDs/names are redacted |

Each column has a "Stopped by" line naming the layer that handled the request. Endpoint: `POST /api/ui/compare`.

## Deploy to Vercel

The repo root is Vercel-ready (`vercel.json`, `api/index.py`, root `requirements.txt`).

1. vercel.com/new -> import `PriyaankPant/Security-Orcherstrator` (Framework preset: Other, Root Directory: repo root).
2. Settings -> Environment Variables: `OPENROUTER_API_KEY` (secret), `OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning`, `LLM_PROVIDER=openrouter`.
3. Deploy. Open the URL; the LMS opens first and the dashboard is served at `/lab`. Live deployment: https://security-orchestrator-umber.vercel.app

Serverless notes: the V1/V2 mode is held in the browser and sent with each request (`POST /api/ui/query`), so no `.env` editing is needed; the DB and audit file live in `/tmp` (per instance); the audit feed in the UI is built from each response. A per-instance rate limit (`RATE_LIMIT_PER_MIN`, default 30 on Vercel) protects the API key. Turn on Vercel Deployment Protection if the URL should not be public.

## Collab Hub replica (`CollabHub/`)

A replica of the VIT Collab Hub (students, faculty, clubs, admins; projects, hackathons, faculty projects, applications, messages)
on a 335-user synthetic database, mounted at **http://127.0.0.1:8000/hub**, with the same WatchDog agent attached as an extension
(chat bubble). Its own access rules drive both the UI and the protected agent; nothing in the agent is hard-coded. See `CollabHub/README.md`.

## Prototype LMS (`LMS/`)

A standalone multi-role LMS (students, teachers, administrators) with its own RBAC and a large synthetic database
(420 students, 36 teachers, 10 admins, 37 courses, 2,100 marks, 4,364 entries, 48 notices), searchable/filterable/paginated
lists and detail pages, mounted at **http://127.0.0.1:8000/lms**. The earlier Teacher Agent plus V1/V2 WatchDog guards plug in
as an **extension** (`LMS/extensions/agent/`, floating "AI Assistant" widget): the LMS works without it, and V2 reuses the LMS's
own access rules. See `LMS/README.md`. The existing `/api/teacher-agent` and benchmark are unchanged.
