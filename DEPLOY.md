# Deploying to Vercel

This project is already configured for Vercel: `vercel.json` routes every request
to a single Python serverless function (`api/index.py`) that serves the FastAPI
app (the Teacher-Agent security demo plus the mounted `LMS/` and `CollabHub/`
apps). No build step is required.

## One-time setup

1. Go to **https://vercel.com** and sign in (GitHub login is easiest).
2. **Add New… → Project**, then **Import** the repository
   **`Dherya-lab/secure_temp_lms`**. Authorize Vercel for GitHub if prompted.
3. Vercel auto-detects `vercel.json` — leave the build/output settings empty.
4. Add the **Environment Variables** below (Project → Settings → Environment
   Variables), then click **Deploy**.

After this one-time import, every `git push` to `main` auto-deploys.

## Required environment variables

Set these in Vercel (they are intentionally **not** committed — `.env*` is
gitignored). Copy the shape from `education-security-project/.env.example`.

| Variable | Value | Notes |
|---|---|---|
| `OPENROUTER_API_KEY` | *your real key* | Required for the live AI chat. Keep it secret. |
| `OPENROUTER_MODEL` | `nvidia/nemotron-3.5-lightning` | Model used by the assistants. |
| `LLM_PROVIDER` | `openrouter` | Use `mock` only for an offline plumbing smoke test. |
| `ADMIN_PASSWORD` | *a strong password* | Needed to sign in as an administrator in the LMS and Collab Hub. Unset = administrator sign-in is off, unless `DEMO_ADMIN_PASSWORD` is set. |
| `DEMO_ADMIN_PASSWORD` | *optional* | Used only without `ADMIN_PASSWORD`. It is **shown to everybody** on the sign-in page. |
| `LAB_SWITCH` | `open`, `admin` or `off` | Who may switch the assistants to the vulnerable V1 demo. Default: `open`. |
| `SESSION_SECRET` | *long random text* | Signs the sign-in tokens, so that every serverless instance accepts them. Unset = a key derived from `OPENROUTER_API_KEY` is used. |
| `SECURITY_ENABLED` | `false` | `false` = V1 (vulnerable) build, `true` = V2 (protected) build. |

> Without `OPENROUTER_API_KEY`, the app still loads but the AI chat will return
> a friendly error instead of a model reply.

## What gets deployed

`vercel.json` pins the function runtime and bundles the app code:

```json
{
  "rewrites": [{ "source": "/:path*", "destination": "/api/index?__p=:path*" }],
  "functions": {
    "api/index.py": {
      "maxDuration": 60,
      "includeFiles": "{education-security-project/app/**,attack_testing/test_cases/**,LMS/**,CollabHub/**}"
    }
  }
}
```

## Routes once deployed

| Path | What it is |
|---|---|
| `/` | Opens the LMS |
| `/lab` | Security Lab dashboard (29-attack benchmark, V1 vs V2) |
| `/lms` | EduGuard LMS with its assistant + attack/demo dropdown |
| `/hub` | VIT Collab Hub with its assistant + attack/demo dropdown |
| `/health` | Health check |

## Databases

The LMS and Collab Hub SQLite databases are not in the repository. The app creates
and fills them with synthetic data on first use. To rebuild them locally:

```bash
python LMS/database/seed_lms_db.py
python CollabHub/database/seed.py
```

The security KPI totals (`kpi.db`) are also kept in `/tmp` on Vercel, so they start again when the server instance is replaced. The saved 46-attack benchmark is a file and stays.

## Running locally (for reference)

```bash
cd education-security-project
python -m uvicorn app.interface.api:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000
```
