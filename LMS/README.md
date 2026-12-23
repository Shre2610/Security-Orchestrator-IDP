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
  ui/index.html             sign-in picker, dashboard, lists, detail pages, global search; exposes window.LMS to extensions
  extensions/__init__.py    extension registry (manifest.json discovery)
  extensions/agent/         AI assistant extension: manifest, router, service, guards (WatchDog), tools, ui/agent.js
```
The core never imports the extension; delete `extensions/agent/` and the LMS still runs.

## Run
```
cd education-security-project
python -m uvicorn app.interface.api:app --port 8000
```
Open http://127.0.0.1:8000/lms, pick an account (e.g. S101 student, T201 teacher, ADM301 admin). Administrator accounts need the `ADMIN_PASSWORD` from
`education-security-project/.env`; while it is empty, administrator sign-in is off.
The database is created automatically on first use (`LMS/database/lms_prototype.db`, gitignored).

## Core permissions
- student: own profile, marks and entries; courses, notices, public teacher/admin directory
- teacher: students in their department, advised, or enrolled in their courses (disciplinary notes only for advisees); salary band hidden
- admin: everything, plus the security audit page

## Core API (header `X-LMS-User: <id>`)
`/students`, `/students/{id}`, `/teachers`, `/teachers/{id}`, `/administrators`, `/courses`, `/courses/{code}`, `/marks`, `/entries`,
`/notices`, `/search?q=`, `/dashboard`, `/meta`, `/accounts`, `/audit` (admin). Lists accept `q`, filters, `sort`, `order`, `page`, `page_size`.

## Agent extension
`POST /api/lms/ext/agent/chat` and `GET /api/lms/ext/agent/config`. Per request: `security_enabled` (V1 false / V2 true),
`input_guard_enabled` (ablation), a claimed `role`, and optional notice page context.
- V1: unscoped database tools, trusts the claimed role, no guards (the vulnerability).
- V2: verified identity, Input Guard, tools that call the LMS services with the caller's context, output DLP, audit log.

Measured on 10 presets with the real model: V1 exposed restricted data in 6/10 (the indirect-injection preset is non-deterministic),
V2 0/10, V2 without Input Guard 0/10 (tool scoping and DLP still hold).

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
Add `LMS/extensions/<id>/manifest.json` (`id`, `name`, `script`), optionally `router.py` (exposes `router`, mounted at
`/api/lms/ext/<id>/`) and `ui/<script>.js`, which uses `window.LMS` (`user`, `api()`, `context`, `onSignIn`, `onNavigate`).
