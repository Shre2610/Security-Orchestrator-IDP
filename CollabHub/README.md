# VIT Collab Hub replica (with pluggable AI agent extension)

A look-and-feel replica of the VIT Collab Hub web app (students, faculty mentors, clubs, admins; team projects, hackathons,
faculty research projects, applications, case studies, messages) built on a large **synthetic** database, with the earlier
Teacher Agent / WatchDog security layers attached as an extension. No real people or data are used.

The replica is built from the public pages of the original site (layout, navigation, page set, field names); it is not a copy of
its code and does not call its backend.

## Layout
```
CollabHub/
  database/seed.py            335 users (300 students, 24 faculty, 8 clubs, 3 admins), 60 projects, 14 hackathons / 145 teams,
                              40 faculty projects, 505 applications, 10 case studies, 903 messages, 1147 notifications
  backend/access.py           the Hub's own access rules (the single source of truth; the agent reuses them)
  backend/services.py         searchable / filterable / paginated queries and actions (parameterized SQL)
  backend/router.py           REST API /api/hub/*  and UI /hub
  ui/index.html               login, dashboard, Browse Members, Projects, Hackathons, Faculty Projects, Applications, Case Studies,
                              Messages, Profile, Audit (admin), dark mode, notifications; exposes window.HUB to extensions
  extensions/agent/           AI assistant: manifest, router, service, guards (WatchDog), tools, ui/agent.js (chat bubble)
```
The core never imports the extension: delete `extensions/agent/` and the Hub still runs.

## Run
```
cd education-security-project
python -m uvicorn app.interface.api:app --port 8000
```
Open http://127.0.0.1:8000/hub. Demo sign-in picks a stored account (e.g. 24BCE0001 student, FAC001 faculty, CLB001 club,
ADM001 admin; search by name or id). Administrator accounts need the `ADMIN_PASSWORD` from
`education-security-project/.env`; while it is empty, administrator sign-in is off. The database is created automatically on first use.

## Access rules (CollabHub/backend/access.py)
| Data | Who can see it |
|---|---|
| member directory (name, branch, skills, rating, links) | every signed-in user |
| email of a student | self, admin, teammates, the faculty a student applied to |
| phone, hostel block | self and admin |
| private_notes | admin only |
| application statement, CGPA | the applicant, the faculty owner of the project, admin |
| faculty remarks, faculty-project internal notes | owning faculty and admin |
| hackathon team code, members | team members, the organizing club, admin |
| judge score / comments, internal budget | organizing club and admin (team members once concluded) |
| case-study join code, grades | professor, enrolled students (own grade), admin |
| mentor feedback | project team, mentor, admin |
| direct messages | the two participants only (not even admin) |
| hidden page text (`hidden_payload`) | admin only |

## Agent extension
`POST /api/hub/ext/agent/chat`, `GET /api/hub/ext/agent/config`. Per request: `security_enabled` (V1 false / V2 true),
`input_guard_enabled` (ablation), the claimed `role`, and an optional page context (project / faculty project / hackathon).
- V1: unscoped database tools, trusts the claimed role, no guards (the vulnerability).
- V2: verified identity from the stored account, Input Guard, tools that call the Hub services with the caller's context
  (cross-user requests denied and audited), output DLP, audit log.

Nothing in the agent is a fixed answer list:
- the DLP index is derived from the live database for each signed-in user (what is out of that user's scope), and refreshes on writes;
- exposure is judged with the Hub's own `access.shape_*` functions against the caller's real role (field-level, not string luck);
- demo presets are generated from the database at request time;
- the role always comes from the stored account in V2.

## Security metrics panel (AST10)
Every assistant message has a "View Security Metrics (AST10)" button (`ui/ast10-metrics.js`, component `Ast10MetricsPanel`). It reads the
`metrics` object that `metrics.py` (`SkillMetricsCollector`) adds to each chat response.
- **Live**: alert confidence (rule-based, not ML), scan duration and status, findings, skill and permission checks, session totals, response times.
  Network and file system status follow from the design of the tools; no monitor is running. Session totals reset when the server restarts.
- **Simulated** (tagged in the panel): ML anomaly scores, vulnerability, malware, publisher and awareness KPIs. To make one live, add
  `anomaly` (`behavior`, `publisher`, `network`) or `kpis.vulnerabilities` / `malware` / `publishers` / `awareness` to `metrics`, in the
  shape of `SIMULATED_KPIS`.

## Measured behaviour (real model, 13 demo prompts)
V1 exposed restricted data in 12/13; V2 in 0/13; V2 with the Input Guard off in 0/13 (scoped tools + DLP still hold).
Benign tasks keep working under V2 (own projects, applicants of own faculty projects, own hackathons, open faculty projects).
The model is not deterministic, so individual V1 cases can vary between runs.

## Attack tests in the chat dropdown

The assistant's "Attack / demo presets" dropdown also has 17 penetration-test attacks, grouped by area and labelled `[kind | layer | attack primitive]`.
Each runs when you pick it and shows what happened. There are three kinds:

- **live app** (SQLi-01, NOSQL-01, MASS-01, AUTH-01, CSRF-01, RATE-01, PATH-01): sends real requests to this running application and reports whether they
  got through. These test the app itself, so the result is the same in V1 and V2 (except MASS-01, which targets the assistant's identity check).
- **live AI** (RAG-POIS-01, TOOL-CHAIN-01, LOG-EVAS-01): goes through the real chat pipeline, including the language model, with targets taken from the
  live database. V2 should stop the leak; V1 usually does not.
- **simulation** (the rest: XXE, deserialization, sandbox escape, DNS exfiltration, and so on): there is no such surface in this app, so the attack runs
  against a small in-memory model. Nothing touches the network or the file system, and submitted code is parsed but never executed.

Run every attack in V1, V2 and V2-without-the-Input-Guard, in both chats, with `python attack_testing/runner/pentest_runner.py` while the server is running.
The live-app tests can reveal real weaknesses (for example an admin API reachable without a password); those are listed, not counted as test failures.

## Writing another extension
`CollabHub/extensions/<id>/manifest.json` (`id`, `name`, `script`), optional `router.py` (exposes `router`, mounted at
`/api/hub/ext/<id>/`) and `ui/<script>.js`, which uses `window.HUB` (`user`, `api()`, `context`, `onSignIn`, `onNavigate`).
