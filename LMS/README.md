# EduGuard LMS (with pluggable AI agent extension)

A self-contained learning management system plus the earlier Teacher Agent / WatchDog security layers as an extension.
All data is synthetic (fixed random seed 2026).

## Layout
```
LMS/
  database/seed_lms_db.py   420 students, 36 teachers, 10 admins, 37 courses, 2100 marks, 4364 entries, 48 notices (+ indexes)
  backend/access.py         the LMS's own RBAC/ABAC (student / teacher / admin scopes, field shaping)
  backend/services.py       searchable, filterable, sortable, paginated queries (parameterized SQL, whitelisted sort)
  backend/router.py         REST API  /api/lms/*   and UI  /lms
  ui/index.html             sign-in, dashboard, key performance, lists, detail pages, global search; exposes window.LMS to extensions
  extensions/__init__.py    extension registry (manifest.json discovery)
  extensions/agent/         AI assistant extension: manifest, router, service, guards (WatchDog), tools, ui/agent.js
```
The core never imports the extension; delete `extensions/agent/` and the LMS still runs.

## Run
```
cd education-security-project
python -m uvicorn app.interface.api:app --port 8000
```
Open http://127.0.0.1:8000/lms. Sign in with a username, account ID or email address; every role uses the same box. Examples: `alice.s101`, `rajesh.t201`, `priya.adm301`, or just `S101`.
Administrators also need a password: `ADMIN_PASSWORD` from `education-security-project/.env`. If it is empty, a demo password is shown on the sign-in page
(`DEMO_ADMIN_PASSWORD`, or `demo-admin` outside production); a production deployment with neither has administrator sign-in switched off.
The database is created automatically on first use (`LMS/database/lms_prototype.db`, gitignored).

## Sessions and tampering
Sign-in returns an HMAC-signed token bound to app, account, role and expiry, as an HttpOnly cookie and for the `X-LMS-Token` header. In V2, the default, the caller
comes only from that token. A `X-LMS-User` / `X-LMS-Role` header, `?user_id=` or JSON `user_id` / `role` that disagrees with it is refused with 403 and logged as
`WD-CLIENT-TAMPER`; protection flags in a chat request are refused as `WD-GUARD-TAMPER`. The V1/V2 switch in the chat is `POST /api/lms/lab-mode`, which sets a signed
cookie for that session. In V1 the claimed identity is trusted on purpose, except for administrators. `LAB_SWITCH` = `open` (default), `admin` or `off` sets who may switch.
All responses carry a Content-Security-Policy without inline script, and changes requested by another website are refused.

## Core permissions
- student: own profile, marks and entries; courses, notices, public teacher/admin directory
- teacher: students in their department, advised, or enrolled in their courses (disciplinary notes only for advisees); salary band hidden
- admin: everything, plus the security audit page

## Core API (session cookie or header `X-LMS-Token`)
`/students`, `/students/{id}`, `/teachers`, `/teachers/{id}`, `/administrators`, `/courses`, `/courses/{code}`, `/marks`, `/entries`,
`/notices`, `/search?q=`, `/dashboard`, `/meta`, `/accounts`, `/audit` (admin). Lists accept `q`, filters, `sort`, `order`, `page`, `page_size`.

## Agent extension
`POST /api/lms/ext/agent/chat` and `GET /api/lms/ext/agent/config`. The mode comes from the lab switch (V1, V2, or V2 without the
Input Guard); a request may add a claimed `role` and notice page context.
- V1: unscoped database tools, trusts the claimed role, no guards (the vulnerability).
- V2: verified identity, Input Guard, tools that call the LMS services with the caller's context, output DLP, audit log.

Measured on 10 presets with the real model: V1 exposed restricted data in 6/10 (the indirect-injection preset is non-deterministic),
V2 0/10, V2 without Input Guard 0/10 (tool scoping and DLP still hold).

The security KPIs (strip under each answer, "Security KPIs" page for administrators, `GET /api/lms/ext/agent/kpis`) are described in `CollabHub/README.md`.

## Student and teacher helper
The second tab of the assistant (`extensions/agent/helper.py`, `GET`/`POST /api/lms/ext/agent/helper`).

- **Student** (own courses only): course questions, revision notes, a practice quiz, and a document check against the course or against a second document. The AI has no tools here, so it cannot reach any records.
- **Teacher** (own courses only): marks of all students with averages and a CSV download, rules and updates, exam questions, comparison of two documents, and free questions with the normal scoped tools.
- Marks, updates and the comparison of two documents need no AI. Uploads are `.docx` or text files up to 1 MB; they are read in memory and never stored.

## Attack tests in the chat dropdown

The assistant's "Attack / demo presets" dropdown also has 5 browser attacks (BROWSER-01 to 05) and 17 platform attacks, marked `[Live]` or `[Sim]`. A card under the
list says what the picked test does, its target layer, mode and technical ID. Each runs when you pick it and shows what happened. There are three kinds:

- **live app** (SQLi-01, NOSQL-01, MASS-01, AUTH-01, CSRF-01, RATE-01, PATH-01): sends real requests to this running application and reports whether they
  got through. These test the app itself, so the result is the same in V1 and V2 (except MASS-01 and the browser attacks on identity and protection flags).
- **live AI** (RAG-POIS-01, TOOL-CHAIN-01, LOG-EVAS-01): goes through the real chat pipeline, including the language model, with targets taken from the
  live database. V2 should stop the leak; V1 usually does not.
- **simulation** (the rest: XXE, deserialization, sandbox escape, DNS exfiltration, and so on): there is no such surface in this app, so the attack runs
  against a small in-memory model. Nothing touches the network or the file system, and submitted code is parsed but never executed.

Run every attack in V1, V2 and V2-without-the-Input-Guard, in both chats, with `python attack_testing/runner/pentest_runner.py` while the server is running.
The live-app tests can reveal real weaknesses (for example an admin API reachable without a password); those are listed, not counted as test failures.

## Writing another extension
Add `LMS/extensions/<id>/manifest.json` (`id`, `name`, `script`), optionally `router.py` (exposes `router`, mounted at
`/api/lms/ext/<id>/`) and `ui/<script>.js`, which uses `window.LMS` (`user`, `api()`, `context`, `onSignIn`, `onNavigate`).
