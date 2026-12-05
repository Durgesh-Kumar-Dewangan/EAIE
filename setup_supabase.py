#!/usr/bin/env python3
"""One-command Supabase setup for EAIE.   Usage:  python setup_supabase.py
Checks your connection string, creates the tables, locks them with row-level security,
adds the demo data, writes a local .env and prints the variables to paste into Vercel / Railway."""
import os, secrets, stat, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ENV = os.path.join(HERE, ".env")

def ask(prompt, default=""):
    v = input(f"{prompt}{' [' + default + ']' if default else ''}: ").strip()
    return v or default

def read_env():
    out = {}
    if os.path.exists(ENV):
        for line in open(ENV):
            if "=" in line and not line.lstrip().startswith("#"): k, v = line.strip().split("=", 1); out[k] = v.strip('"').strip("'")
    return out

def main():
    old = read_env()
    url = os.getenv("DATABASE_URL") or old.get("DATABASE_URL") or ask("Paste your Supabase connection string (Project > Connect > Transaction pooler)")
    if "[YOUR-PASSWORD]" in url: sys.exit("Replace [YOUR-PASSWORD] with your database password first (encode special characters, e.g. @ becomes %40).")
    if not url.startswith(("postgresql://", "postgres://")): sys.exit("That does not look like a Postgres connection string. It should start with postgresql://")
    try: import psycopg2
    except ImportError: sys.exit("Run  pip install -r requirements.txt  first.")
    try: psycopg2.connect(url, connect_timeout=10).close()
    except Exception as e:
        print("Could not connect:", str(e).strip().splitlines()[0])
        sys.exit("Check: 1) the password is right and URL-encoded  2) you used the *Transaction pooler* string (port 6543)  3) the Supabase project is not paused.")
    print("✓ Connected to Supabase")
    env = {"DATABASE_URL": url, "JWT_SECRET": old.get("JWT_SECRET") or secrets.token_urlsafe(48),
           "DEMO_PASSWORD": os.getenv("DEMO_PASSWORD") or old.get("DEMO_PASSWORD") or ask("Password for the demo accounts (8+ characters)", secrets.token_urlsafe(9))}
    for k in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        if old.get(k): env[k] = old[k]
    os.environ.update(env)
    sys.path.insert(0, HERE)
    import app  # importing runs init(): creates tables, enables row-level security, seeds demo data
    st = app.setup_status({"name": "setup", "role": "admin"})
    print(f"✓ Tables ready ({sum(st['tables'].values())}/{len(st['tables'])}), latency {st['latency_ms']} ms")
    if st["rls"] is not None: print("✓ Row-level security on for every table" if all(st["rls"].values()) else "! Row-level security is off for some tables")
    for w in st["warnings"]: print("!", w)
    with open(ENV, "w") as f: f.write("# written by setup_supabase.py: never commit this file\n" + "".join(f"{k}={v}\n" for k, v in env.items()))
    os.chmod(ENV, stat.S_IRUSR | stat.S_IWUSR)
    print("\nSaved to .env. Start locally with:  uvicorn app:app --reload\n")
    print("Paste these into Vercel (Settings > Environment Variables) or Railway (Variables > Raw Editor):\n")
    print("".join(f"{k}={v}\n" for k, v in env.items()))
    print(f"Demo logins: requester / manager / finance / apmanager / admin   password: {env['DEMO_PASSWORD']}")

if __name__ == "__main__": main()
