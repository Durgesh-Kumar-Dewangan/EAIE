# EAIE: Enterprise AI Implementation Engineer
Local: `pip install -r requirements.txt -r requirements-dev.txt` -> `uvicorn app:app --reload` (UI at :8000, API docs /docs) -> `pytest -q tests.py`
Demo users (password `demo123` locally): requester, manager, finance, apmanager, admin.

## Environment variables
| Var | Needed | Purpose |
|---|---|---|
| `JWT_SECRET` | deployed: yes | long random string (app refuses to start on Vercel/Railway without it) |
| `DEMO_PASSWORD` | deployed: yes | password for the 5 demo accounts |
| `DATABASE_URL` | Vercel: yes, Railway: recommended | Postgres URL (Supabase / Neon / Railway Postgres). Tables auto-create |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | optional | free OpenAI-compatible LLM (Groq/Gemini free tier; Ollama is local only) |

## Deploy on Railway
1. Push this folder to GitHub -> Railway: New Project -> Deploy from GitHub repo.
2. Add a Postgres service (New -> Database -> PostgreSQL), then in your app's Variables add `DATABASE_URL` = `${{Postgres.DATABASE_URL}}`.
3. Add `JWT_SECRET` and `DEMO_PASSWORD`. Settings -> Networking -> Generate Domain. (`railway.json`/`Procfile` set the start command and /health check.)
Without Postgres, SQLite is wiped on each deploy unless you mount a volume and set `DB_PATH=/data/fde.db`.

## Deploy on Vercel
1. Create a free Postgres (Supabase: use the *transaction pooler* connection string, port 6543, or Neon).
2. Push to GitHub -> Vercel: Add New Project -> import repo (framework auto-detected as FastAPI via `app.py`; the UI is served from `public/`).
3. Environment Variables: `DATABASE_URL`, `JWT_SECRET`, `DEMO_PASSWORD` -> Deploy. Or CLI: `npm i -g vercel && vercel --prod`.
Vercel's filesystem is not persistent, so SQLite is blocked there on purpose.

## Profile and Settings
- **My profile:** display name, email, theme (system/light/dark), start page, auto-refresh interval, password change (local accounts).
- **Settings (admin edits, everyone can read):** organisation name, default manager/finance limits and invoice tolerance (used only when a requirement doesn't state them), and "require a comment when rejecting". Stored in the `settings` table, works on SQLite and Postgres.

## AI keys (optional) and bring-your-own-key
The AI parser is optional. EAIE tries, in order: **server key** (env `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`) -> **workspace key** (an admin pastes it in *Settings*, no redeploy) -> **the user's own key** (*Profile -> My AI key*) -> **built-in rules**.
If a key is missing, rejected (401/402/403) or rate-limited (429), the next one is used and the builder says why. Rejected keys are flagged so people know to replace them.
- Providers: Groq and Gemini free tiers, OpenAI, OpenRouter, Ollama (local runs only), or any OpenAI-compatible URL. Model names are editable.
- Keys are encrypted at rest (Fernet, derived from `JWT_SECRET`) and never sent back to the browser. **If you change `JWT_SECRET`, saved keys must be pasted again.**
- Provider URLs must be https; private, loopback and cloud-metadata addresses are refused when deployed, and redirects are not followed.
- The AI only drafts a workflow definition; the same validator as any workflow decides whether it can run.

## Supabase setup (about 5 minutes)
1. Create a free project at supabase.com and wait for it to finish starting.
2. **Connect** (top bar) -> **Transaction pooler** -> copy the URI, then replace `[YOUR-PASSWORD]` with your database password (URL-encode special characters: `@` becomes `%40`). Use the pooler string on Vercel and Railway: the direct host needs IPv6.
3. Run `python setup_supabase.py` and paste the string. It checks the connection, creates the tables, turns on row-level security, adds demo data, writes `.env` and prints the three variables to paste into Vercel (Settings -> Environment Variables) or Railway (Variables -> Raw Editor).
   Prefer clicking? Skip the script, set `DATABASE_URL`, `JWT_SECRET` and `DEMO_PASSWORD` on the host: the app creates everything itself on first start. `supabase/schema.sql` is there if you want to run the SQL by hand in the SQL Editor.
4. Sign in as `admin` -> **Settings -> Database** to confirm backend, latency, tables and row-level security.

Notes: row-level security is on with no policies, so Supabase's public REST API cannot read these tables while EAIE (which uses the database role) keeps working. Connections are pooled and retried once if the pooler drops one. Bump `SV` in `app.py` when you change the schema.
