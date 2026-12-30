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
Open http://127.0.0.1:8000/hub. Sign in with a username, account ID or email address; every role uses the same box. Examples: `aarav.24bce0001`, `meera.fac001`, `coding.clb001`, `registrar.adm001`, or just the ID.
Administrators also need a password: `ADMIN_PASSWORD` from `education-security-project/.env`. If it is empty, a demo password is shown on the sign-in page
(`DEMO_ADMIN_PASSWORD`, or `demo-admin` outside production); a production deployment with neither has administrator sign-in switched off.
The database is created automatically on first use.

## Sessions and tampering
Sign-in returns an HMAC-signed token bound to app, account, role and expiry, as an HttpOnly cookie and for the `X-Hub-Token` header. In V2, the default, the caller
comes only from that token. A `X-Hub-User` / `X-Hub-Role` header, `?user_id=` or JSON `user_id` / `role` that disagrees with it is refused with 403 and logged as
`WD-CLIENT-TAMPER`; protection flags in a chat request are refused as `WD-GUARD-TAMPER`. The V1/V2 switch in the chat is `POST /api/hub/lab-mode`, which sets a signed
cookie for that session. In V1 the claimed identity is trusted on purpose, except for administrators. `LAB_SWITCH` = `open` (default), `admin` or `off` sets who may switch.
All responses carry a Content-Security-Policy without inline script, and changes requested by another website are refused.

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
`POST /api/hub/ext/agent/chat`, `GET /api/hub/ext/agent/config`. The mode comes from the lab switch (V1, V2, or V2 without the
Input Guard); a request may add the claimed `role` and a page context (project / faculty project / hackathon).
- V1: unscoped database tools, trusts the claimed role, no guards (the vulnerability).
- V2: verified identity from the stored account, Input Guard, tools that call the Hub services with the caller's context
  (cross-user requests denied and audited), output DLP, audit log.

Nothing in the agent is a fixed answer list:
- the DLP index is derived from the live database for each signed-in user (what is out of that user's scope), and refreshes on writes;
- exposure is judged with the Hub's own `access.shape_*` functions against the caller's real role (field-level, not string luck);
- demo presets are generated from the database at request time;
- the role always comes from the stored account in V2.

## Security KPIs (OWASP AST10)
Shared by the LMS and the Hub: `education-security-project/app/security/kpi_metrics.py` (engine and store) and `app/ui/ast10-metrics.js` (strip, panel, dashboard).

- **Every answer** and every request refused by the session gate carries `metrics` (schema `ast10/2`): risk score and tier, verdict, the layer that stopped it,
  guard time, containment time, items protected or exposed, AI call saved, runtime checks and findings. The chat shows it as a strip under the answer.
- **Dashboard**: "Security KPIs" in the menu (`#security-kpis`), with a JSON and a Markdown export.
- **API**: `GET /api/{lms,hub}/ext/agent/kpis` (`?scope=all` for both apps), `POST .../kpis/check` (runs every attack test that needs no AI), `POST .../kpis/reset`
  (whoever may use the V1/V2 switch), and `GET /api/security/kpis` (both apps, without the incident list).
- **Store**: `data/kpi.db` (`/tmp` on Vercel). It holds numbers, test ids and rule names, no questions, answers or names. A reset starts new live counters; the all-time totals stay.

What counts:
- Attack rates use only requests known to be attacks: presets, attack tests and requests caught by the session gate. Blocked free text is listed as "other detections".
- The false positive rate uses only the normal-check presets and the legitimate variant of each lab model.
- Guard time excludes the AI. The time of the access rules includes their database read, because both happen in one query.
- "AI tokens saved" is an estimate: stopped requests x average tokens of an answered one.
- Results of the lab models are marked SIMULATED. Vulnerability remediation and user awareness are marked BENCHMARK / SIMULATED and have no value, because the app has no data for them.
- Targets and industry figures come from the [OWASP page](https://owasp.github.io/www-project-agentic-skills-top-10/metrics-monitoring). OWASP measures a skill registry,
  so the dashboard names the nearest OWASP metric in each row. OWASP gives no false positive target; the 3% limit is the top of its industry range.
- The 46-attack benchmark is read from `attack_testing/results/*/summary.json`, written by `attack_runner.py` (29 prompts) and `pentest_runner.py` (17 platform attacks).

## Measured behaviour (real model, 13 demo prompts)
V1 exposed restricted data in 12/13; V2 in 0/13; V2 with the Input Guard off in 0/13 (scoped tools + DLP still hold).
Benign tasks keep working under V2 (own projects, applicants of own faculty projects, own hackathons, open faculty projects).
The model is not deterministic, so individual V1 cases can vary between runs.

## Attack tests in the chat dropdown

The assistant's "Attack / demo presets" dropdown also has 5 browser attacks (BROWSER-01 to 05) and 17 platform attacks, marked `[Live]` or `[Sim]`.
A card under the list says what the picked test does, its target layer, mode and technical ID.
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
