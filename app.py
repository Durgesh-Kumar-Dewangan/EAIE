"""Enterprise AI Implementation Engineer - backend (FastAPI + SQLite, zero paid services)."""
import base64, csv, hashlib, hmac, io, ipaddress, json, os, re, socket, sqlite3, time, urllib.error, urllib.parse, urllib.request, uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FT
from datetime import datetime, timezone
from typing import Literal, Optional
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_envf):  # tiny .env reader: local convenience only, real env vars always win
    for _l in open(_envf):
        _l = _l.strip()
        if _l and not _l.startswith("#") and "=" in _l: _k, _v = _l.split("=", 1); os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))
DB = os.getenv("DB_PATH", "fde.db")
ROLES = {"department_manager", "finance_manager", "ap_manager"}  # approver roles
SENSITIVE = {"erp.update_po_status", "payments.release"}
POOL = ThreadPoolExecutor(8)
ACTIONS = {  # API registry: only these can ever run. No eval / arbitrary code.
    "erp.get_po": dict(method="GET", path="/erp/purchase-orders/{po_id}", requires=["po_id"], desc="Fetch PO"),
    "erp.update_po_status": dict(method="PATCH", path="/erp/purchase-orders/{po_id}", requires=["po_id"], desc="Set PO status (sensitive)"),
    "ap.three_way_match": dict(method="POST", path="/ap/match/{invoice_id}", requires=["invoice_id"], desc="Match invoice vs PO vs receipt"),
    "payments.release": dict(method="POST", path="/payments/{invoice_id}/release", requires=["invoice_id"], desc="Release payment (sensitive)"),
    "notify.send": dict(method="POST", path="/notify", requires=[], desc="Simulated notification"),
    "audit.record": dict(method="POST", path="/audit", requires=[], desc="Write audit record"),
}
OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b,
       "<=": lambda a, b: a <= b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
DEPLOYED = bool(os.getenv("VERCEL") or os.getenv("RAILWAY_ENVIRONMENT") or os.getenv("RAILWAY_PROJECT_ID"))
PG = os.getenv("DATABASE_URL")  # Supabase: Project Settings > Database > connection string
def _sql(s):
    if not PG: return s
    s = s.replace("?", "%s")
    return s.replace("INSERT OR IGNORE", "INSERT") + " ON CONFLICT DO NOTHING" if s.startswith("INSERT OR IGNORE") else s
_pool = None
def _exec(sql, a, fetch):
    if not PG:
        c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
        try:
            cur = c.cursor(); cur.execute(sql, a)
            if fetch: return [dict(r) for r in cur.fetchall()]
            c.commit()
        finally: c.close()
        return None
    global _pool
    import psycopg2, psycopg2.extras, psycopg2.pool
    if _pool is None: _pool = psycopg2.pool.ThreadedConnectionPool(1, int(os.getenv("DB_POOL", "5")), PG, cursor_factory=psycopg2.extras.RealDictCursor, connect_timeout=10)
    for attempt in (0, 1):  # pooled/serverless connections can be dropped while idle: reconnect once
        c = _pool.getconn(); bad = False
        try:
            cur = c.cursor(); cur.execute(_sql(sql), a)
            if fetch: return [dict(r) for r in cur.fetchall()]
            c.commit(); return None
        except (psycopg2.OperationalError, psycopg2.InterfaceError):
            bad = True
            if attempt: raise
        finally: _pool.putconn(c, close=bad)
def q(sql, *a): return _exec(sql, a, True)
def ex(sql, *a): _exec(sql, a, False)
def audit(rid, event, detail=""): ex("INSERT INTO audit(ts,run_id,event,detail) VALUES(?,?,?,?)", now(), rid, event, str(detail))

# ---------- auth: HS256 JWT (set JWT_SECRET = your Supabase JWT secret to accept Supabase Auth tokens) ----------
SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
if DEPLOYED and SECRET == "dev-secret-change-me": raise RuntimeError("Set JWT_SECRET (long random string) in the host's environment variables")
if DEPLOYED and not os.getenv("DEMO_PASSWORD"): raise RuntimeError("Set DEMO_PASSWORD in the host's environment variables (demo accounts are public otherwise)")
if os.getenv("VERCEL") and not PG: raise RuntimeError("Vercel needs DATABASE_URL (Supabase/Neon Postgres): SQLite cannot persist there")
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def _mac(m): return b64(hmac.new(SECRET.encode(), m.encode(), hashlib.sha256).digest())
def sign(claims):
    h, p = b64(b'{"alg":"HS256","typ":"JWT"}'), b64(json.dumps(claims).encode()); return f"{h}.{p}.{_mac(h + '.' + p)}"
def hashpw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120000).hex()
def user(authorization: str = Header(None)):
    try:
        h, p, sg = authorization[7:].split(".")
        if not hmac.compare_digest(sg, _mac(h + "." + p)): raise ValueError
        pad = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
        if json.loads(pad(h)).get("alg") != "HS256": raise ValueError
        c = json.loads(pad(p))
        if c.get("exp", 0) < time.time(): raise ValueError
    except Exception: raise HTTPException(401, "login required or token invalid/expired")
    return {"name": c.get("email") or c.get("sub"), "role": (c.get("app_metadata") or {}).get("role") or c.get("role")}

SCHEMA = """
CREATE TABLE IF NOT EXISTS workflows(id TEXT PRIMARY KEY,name TEXT,version INT,definition TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,wf_id TEXT,status TEXT,input TEXT,cursor INT DEFAULT 0,ikey TEXT UNIQUE,owner TEXT,created TEXT,finished TEXT);
CREATE TABLE IF NOT EXISTS steps(id INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT,node_id TEXT,status TEXT,output TEXT,error TEXT,ms INT,attempts INT,idem TEXT UNIQUE,ts TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,run_id TEXT,node_id TEXT,role TEXT,status TEXT,decider TEXT,decided TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,run_id TEXT,event TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS pos(id TEXT PRIMARY KEY,vendor TEXT,amount REAL,status TEXT);
CREATE TABLE IF NOT EXISTS po_lines(po_id TEXT PRIMARY KEY,unit_price REAL,qty_ordered INT,qty_received INT);
CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY,vendor TEXT,number TEXT,po_id TEXT,qty INT,unit_price REAL,status TEXT);
CREATE TABLE IF NOT EXISTS profiles(username TEXT PRIMARY KEY,display_name TEXT,email TEXT,prefs TEXT);
CREATE TABLE IF NOT EXISTS user_keys(owner TEXT PRIMARY KEY,provider TEXT,base_url TEXT,model TEXT,key_enc TEXT,hint TEXT,status TEXT,checked TEXT,updated TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,role TEXT,salt TEXT,pw TEXT);"""
SV = "5"  # bump when the schema changes
TABLES = ["workflows", "runs", "steps", "approvals", "audit", "pos", "po_lines", "invoices", "profiles", "settings", "user_keys", "users", "meta"]
def init():
    if PG:
        try:
            if q("SELECT v FROM meta WHERE k='schema'")[0]["v"] == SV: return  # already set up: cold starts stay fast
        except Exception: pass
    ddl = SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY").replace(" REAL", " DOUBLE PRECISION") if PG else SCHEMA
    for st in ddl.split(";"):
        if st.strip():
            try: ex(st)
            except Exception as e:
                if not PG: raise
                print("schema:", str(e).strip().splitlines()[0])  # e.g. another cold start created it first
    if PG:
        for t in TABLES: ex(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")  # no policies: Supabase's public REST API cannot read these tables
    for r in [("PO-1001", "Acme Supplies", 40000, "open"), ("PO-1002", "Globex Steel", 120000, "open"), ("PO-1003", "Initech Servers", 350000, "open")]:
        ex("INSERT OR IGNORE INTO pos VALUES(?,?,?,?)", *r)
    for r in [("PO-2001", 100, 10, 10), ("PO-2002", 100, 10, 10), ("PO-2003", 50, 12, 10), ("PO-2004", 100, 5, 5)]:
        ex("INSERT OR IGNORE INTO po_lines VALUES(?,?,?,?)", *r)
    for r in [("INV-1", "Acme", "A-100", "PO-2001", 10, 100), ("INV-2", "Acme", "A-101", "PO-2002", 10, 108), ("INV-3", "Globex", "G-7", "PO-2003", 12, 50),
              ("INV-4", "Acme", "A-102", "PO-2004", 5, 101), ("INV-5", "Initech", "I-9", "PO-9999", 3, 165), ("INV-6", "Acme", "A-100", "PO-2001", 10, 100)]:
        ex("INSERT OR IGNORE INTO invoices VALUES(?,?,?,?,?,?,'open')", *r)
    pw = os.getenv("DEMO_PASSWORD", "demo123")  # demo accounts; change/remove in production
    for u, role in [("requester", "requester"), ("manager", "department_manager"), ("finance", "finance_manager"), ("apmanager", "ap_manager"), ("admin", "admin")]:
        if not q("SELECT 1 x FROM users WHERE username=?", u):
            salt = os.urandom(16).hex(); ex("INSERT INTO users VALUES(?,?,?,?)", u, role, salt, hashpw(pw, salt))
    if PG: ex("DELETE FROM meta WHERE k='schema'"); ex("INSERT INTO meta VALUES('schema',?)", SV)

# ---------- models ----------
class Cond(BaseModel):
    field: str; op: Literal[">", ">=", "<", "<=", "==", "!="]; value: float | str
class Node(BaseModel):
    id: str; type: Literal["validate", "approval", "api", "audit"]; label: str
    action: Optional[str] = None; role: Optional[str] = None; when: Optional[Cond] = None
    retries: int = Field(2, ge=0, le=5); timeout_s: float = Field(5, gt=0, le=60); params: dict = {}
class Workflow(BaseModel):
    name: str; trigger: str; nodes: list[Node]; edges: list[tuple[str, str]]
class ParseIn(BaseModel): text: str
class RunIn(BaseModel): po_id: Optional[str] = None; invoice_id: Optional[str] = None
class Login(BaseModel): username: str; password: str
class NewUser(Login): role: str
class Decision(BaseModel): approve: bool; comment: str = ""

# ---------- requirement intelligence (deterministic, free; swap in a free LLM later) ----------
# ---------- AI keys: server env -> workspace key (admin, set in UI) -> your own key (BYOK) -> built-in rules ----------
WS = "__workspace__"
class LLMError(Exception):
    def __init__(s, code, msg=""): s.code = code; super().__init__(msg)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None  # a provider URL must not bounce us to an internal address
def _f():
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256((SECRET + ":byok").encode()).digest()))
def safe_url(u):
    p = urllib.parse.urlparse(u); host = p.hostname or ""; local = host in ("localhost", "127.0.0.1", "::1")
    if p.scheme not in ("https", "http") or not host: raise HTTPException(422, "enter a full URL such as https://api.groq.com/openai/v1")
    if p.scheme == "http" and not (local and not DEPLOYED): raise HTTPException(422, "use an https:// URL (http only works for localhost when running locally)")
    if DEPLOYED or not local:
        try: infos = socket.getaddrinfo(host, None)
        except OSError: raise HTTPException(422, "that host could not be found")
        for i in infos:
            ip = ipaddress.ip_address(i[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast: raise HTTPException(422, "that address is not allowed")
    return u.strip().rstrip("/")
def _llm_request(base, key, model, messages, json_mode=True):
    body = {"model": model, "temperature": 0, "messages": messages}
    if json_mode: body["response_format"] = {"type": "json_object"}
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json", "Authorization": "Bearer " + key})
    try: return json.loads(urllib.request.build_opener(_NoRedirect).open(req, timeout=30).read())["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as e:
        if e.code == 400 and json_mode: return _llm_request(base, key, model, messages, False)
        raise LLMError(e.code, f"provider returned HTTP {e.code}")
    except (KeyError, IndexError, ValueError): raise LLMError(-1, "unexpected response")
    except Exception as e: raise LLMError(0, type(e).__name__)
def key_row(owner): r = q("SELECT * FROM user_keys WHERE owner=?", owner); return r[0] if r else None
def key_get(owner):
    r = key_row(owner)
    if not r: return None
    try: return r["base_url"], _f().decrypt(r["key_enc"].encode()).decode(), r["model"]
    except Exception: return None  # e.g. JWT_SECRET changed: ask the user to paste the key again
def key_mark(owner, status): ex("UPDATE user_keys SET status=?,checked=? WHERE owner=?", status, now(), owner)
def key_public(owner):
    r = key_row(owner); return None if not r else {k: r[k] for k in ("provider", "base_url", "model", "hint", "status", "checked", "updated")}
def llm_parse(text, user=None):
    srcs = []
    if os.getenv("LLM_BASE_URL"): srcs.append(("server key", None, os.getenv("LLM_BASE_URL"), os.getenv("LLM_API_KEY", "none"), os.getenv("LLM_MODEL", "llama3.2")))
    for lab, owner in (("workspace key", WS), ("your key", user)):
        k = key_get(owner) if owner else None
        if k: srcs.append((lab, owner) + k)
    if not srcs: return None, None, ["No AI key is set, so the built-in rules were used. You can add your own key in Profile (optional)."]
    sysmsg = ("Convert the business requirement to JSON {name,trigger,nodes:[{id,type:validate|approval|api|audit,label,action,role,when:{field,op,value},params}],edges:[[from,to]]}. "
              f"Allowed actions: {list(ACTIONS)}. Approval roles: {sorted(ROLES)}. JSON only.")
    msgs, notes = [{"role": "system", "content": sysmsg}, {"role": "user", "content": text}], []
    for lab, owner, base, key, model in srcs:  # output is only a definition: it must pass the same validator as any workflow
        try:
            if owner: safe_url(base)
            wf = Workflow.model_validate_json(_llm_request(base, key, model, msgs)); order(wf)
            if owner: key_mark(owner, "ok")
            return wf, lab, notes
        except LLMError as e:
            bad = e.code in (401, 402, 403)
            if bad and owner: key_mark(owner, "rejected")
            notes.append(f"{lab.capitalize()} was {'rejected or has expired' if bad else 'rate-limited' if e.code == 429 else 'unavailable'}.")
        except Exception: notes.append(f"{lab.capitalize()} returned a workflow that did not pass validation.")
    notes.append("Used the built-in rules instead.")
    return None, None, notes

SETTING_DEFAULTS = {"org_name": "", "po_manager_limit": None, "po_finance_limit": None, "invoice_tolerance_pct": None, "require_reject_comment": False}
def settings_get(): return {**SETTING_DEFAULTS, **{r["k"]: json.loads(r["v"]) for r in q("SELECT k,v FROM settings")}}

def parse_req(text: str, user: str = None):
    low, amb, S = text.lower(), [], settings_get()
    if "invoice" in low:  # three-way match use case
        m = re.search(r"(\d+(?:\.\d+)?)\s*%", text); tol = float(m.group(1)) if m else S["invoice_tolerance_pct"]
        if tol is None: amb.append("No price tolerance % given (e.g. 'within 2%').")
        nodes = [Node(id="n1", type="validate", label="Three-way match", action="ap.three_way_match", params={"tolerance_pct": tol or 0}),
                 Node(id="n2", type="approval", label="AP manager approval", role="ap_manager", when=Cond(field="match_status", op="==", value="exception")),
                 Node(id="n3", type="api", label="Release payment", action="payments.release"),
                 Node(id="n4", type="audit", label="Audit record", action="audit.record")]
        name, trig, fields = "Invoice Three-Way Match", "invoice_received", ["invoice_id"]
    else:
        amts = sorted({float(a.replace(",", "")) for a in re.findall(r"(?:₹|rs\.?|inr)\s*([\d,]+)", text, re.I)})
        if not amts and S["po_manager_limit"]: amts = [S["po_manager_limit"]]  # workspace defaults fill gaps only
        if "finance" in low and len(amts) < 2 and S["po_finance_limit"]: amts = sorted(amts + [S["po_finance_limit"]])
        nodes = [Node(id="n1", type="validate", label="Validate PO", action="erp.get_po")]
        if not amts: amb.append("No amount threshold found (e.g. 'exceeds ₹50,000').")
        else: nodes.append(Node(id="n2", type="approval", label="Manager approval", role="department_manager", when=Cond(field="amount", op=">", value=amts[0])))
        if "finance" in low:
            if len(amts) < 2: amb.append("Finance approval mentioned but no second threshold given.")
            else: nodes.append(Node(id="n3", type="approval", label="Finance approval", role="finance_manager", when=Cond(field="amount", op=">", value=amts[1])))
        if "approv" not in low: amb.append("No approval rule mentioned.")
        nodes += [Node(id="n4", type="api", label="Update PO status", action="erp.update_po_status"), Node(id="n5", type="audit", label="Audit record", action="audit.record")]
        name, trig, fields = "Purchase Order Approval", "purchase_order_created", ["po_id", "amount"]
    wf = Workflow(name=name, trigger=trig, nodes=nodes, edges=[(a.id, b.id) for a, b in zip(nodes, nodes[1:])])
    ai, label, notes = llm_parse(text, user) if not amb else (None, None, [])
    wf = ai or wf
    return dict(workflow=wf.model_dump(), ambiguities=amb, ready=not amb, required_fields=fields, source=f"AI ({label})" if ai else "rules", llm_notes=notes,
                apis=sorted({n.action for n in wf.nodes if n.action}))

# ---------- deterministic workflow validation ----------
def order(wf: Workflow):
    ids = [n.id for n in wf.nodes]; errs = []
    if len(set(ids)) != len(ids): errs.append("duplicate node ids")
    for a, b in wf.edges:
        if a not in ids or b not in ids: errs.append(f"edge {a}->{b} references unknown node")
    for n in wf.nodes:
        if n.type != "approval" and n.action not in ACTIONS: errs.append(f"{n.id}: unregistered action {n.action}")
        if n.type == "approval" and n.role not in ROLES: errs.append(f"{n.id}: unknown role {n.role}")
    if errs: raise HTTPException(422, "; ".join(errs))
    indeg = {i: 0 for i in ids}
    for _, b in wf.edges: indeg[b] += 1
    out, ready = [], [i for i in ids if indeg[i] == 0]
    while ready:
        i = ready.pop(0); out.append(i)
        for a, b in wf.edges:
            if a == i:
                indeg[b] -= 1
                if indeg[b] == 0: ready.append(b)
    if len(out) != len(ids): raise HTTPException(422, "workflow contains a cycle")
    by = {n.id: n for n in wf.nodes}; nodes = [by[i] for i in out]
    last = max([k for k, n in enumerate(nodes) if n.type == "approval"], default=-1)
    for k, n in enumerate(nodes):
        if n.action in SENSITIVE and (last < 0 or k < last):
            raise HTTPException(422, f"{n.id}: sensitive action must come after all approvals")
    return nodes

# ---------- execution engine ----------
def do_action(name, ctx, rid, params):
    if name == "erp.get_po":
        r = q("SELECT * FROM pos WHERE id=?", ctx.get("po_id"))
        if not r: raise ValueError(f"PO {ctx.get('po_id')} not found")
        ctx.update(amount=r[0]["amount"], vendor=r[0]["vendor"]); return r[0]
    if name == "erp.update_po_status":
        ex("UPDATE pos SET status='approved' WHERE id=?", ctx["po_id"]); return {"po": ctx["po_id"], "status": "approved"}
    if name == "ap.three_way_match":
        iv = q("SELECT * FROM invoices WHERE id=?", ctx.get("invoice_id"))
        if not iv: raise ValueError(f"invoice {ctx.get('invoice_id')} not found")
        iv, issues = iv[0], []
        if q("SELECT 1 x FROM invoices WHERE vendor=? AND number=? AND id<?", iv["vendor"], iv["number"], iv["id"]): issues.append("duplicate")
        po = q("SELECT * FROM po_lines WHERE po_id=?", iv["po_id"])
        if not po: issues.append("missing_po")  # guarded: the PDF's crash on unknown PO cannot happen here
        else:
            if abs(iv["unit_price"] - po[0]["unit_price"]) / po[0]["unit_price"] * 100 > float(params.get("tolerance_pct", 0)): issues.append("price_mismatch")
            if iv["qty"] > po[0]["qty_received"]: issues.append("quantity_mismatch")
        st = "exception" if issues else "matched"
        ex("UPDATE invoices SET status=? WHERE id=?", "on_hold" if issues else "matched", iv["id"])
        ctx.update(match_status=st, issues=issues, amount=iv["qty"] * iv["unit_price"]); return {"match_status": st, "issues": issues}
    if name == "payments.release":
        ex("UPDATE invoices SET status='paid' WHERE id=?", ctx["invoice_id"]); return {"invoice": ctx["invoice_id"], "status": "paid"}
    if name == "notify.send": return {"sent": True}
    if name == "audit.record":
        audit(rid, "business_audit", f"{ctx.get('po_id') or ctx.get('invoice_id')} amount={ctx.get('amount')} issues={ctx.get('issues', [])} finalised"); return {"audited": True}
    raise ValueError("unregistered action")

def step(rid, n, status, out=None, err=None, ms=0, att=1):  # idem key = run:node -> never recorded/executed twice
    ex("INSERT OR IGNORE INTO steps(run_id,node_id,status,output,error,ms,attempts,idem,ts) VALUES(?,?,?,?,?,?,?,?,?)",
       rid, n.id, status, json.dumps(out, default=str), err, ms, att, f"{rid}:{n.id}", now())

def finish(rid, status, detail=""):
    ex("UPDATE runs SET status=?,finished=? WHERE id=?", status, now(), rid); audit(rid, f"run_{status}", detail)

def advance(rid):
    r = q("SELECT * FROM runs WHERE id=?", rid)[0]
    nodes = order(Workflow.model_validate_json(q("SELECT definition d FROM workflows WHERE id=?", r["wf_id"])[0]["d"]))
    ctx, i = json.loads(r["input"]), r["cursor"]
    ex("UPDATE runs SET status='running' WHERE id=?", rid)
    while i < len(nodes):
        if q("SELECT status s FROM runs WHERE id=?", rid)[0]["s"] == "cancelled": return
        n = nodes[i]
        if n.when:
            try: ok = OPS[n.when.op](ctx[n.when.field], n.when.value)
            except Exception as e:
                step(rid, n, "failed", err=str(e)); return finish(rid, "failed", f"condition error: {e}")
            if not ok: step(rid, n, "skipped"); i += 1; continue
        if n.type == "approval":
            ap = q("SELECT * FROM approvals WHERE run_id=? AND node_id=?", rid, n.id)
            if not ap:
                ex("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?)", str(uuid.uuid4())[:8], rid, n.id, n.role, "pending", None, None, now())
                audit(rid, "approval_requested", f"{n.label} ({n.role}) amount={ctx.get('amount')}")
                ex("UPDATE runs SET status='waiting_approval',cursor=?,input=? WHERE id=?", i, json.dumps(ctx), rid); return
            if ap[0]["status"] == "pending": return
            if ap[0]["status"] == "rejected":
                step(rid, n, "rejected"); return finish(rid, "rejected", f"by {ap[0]['decider']}")
            step(rid, n, "success", {"approved_by": ap[0]["decider"]}); i += 1; continue
        t0 = time.time()
        for att in range(1, n.retries + 2):
            try:
                try: out = POOL.submit(do_action, n.action, ctx, rid, n.params).result(timeout=n.timeout_s)
                except FT: raise TimeoutError(f"timed out after {n.timeout_s}s")
                step(rid, n, "success", out, None, int((time.time() - t0) * 1000), att); break
            except Exception as e:
                audit(rid, "step_error", f"{n.id} attempt {att}: {e}")
                if att > n.retries:
                    step(rid, n, "failed", err=str(e), att=att); return finish(rid, "failed", f"{n.id}: {e}")
                time.sleep(0.2 * att)
        ex("UPDATE runs SET input=?,cursor=? WHERE id=?", json.dumps(ctx), i + 1, rid); i += 1
    finish(rid, "completed")

# ---------- API ----------
app = FastAPI(title="EAIE - Enterprise AI Implementation Engineer")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
api = APIRouter(dependencies=[Depends(user)])  # everything except /health and /auth/login needs a valid token
init()
def hint(e): return None if not e else "Check the record ID exists in the ERP." if "not found" in e else "Step timed out: check the integration or raise timeout_s." if "timed out" in e else None

@app.get("/health")
def health(): return {"status": "ok", "db": bool(q("SELECT 1 x")), "backend": "postgres" if PG else "sqlite", "llm": bool(os.getenv("LLM_BASE_URL") or key_row(WS)), "time": now()}
@app.post("/auth/login")
def login(l: Login):
    u = q("SELECT * FROM users WHERE username=?", l.username)
    if not u or not hmac.compare_digest(u[0]["pw"], hashpw(l.password, u[0]["salt"])): raise HTTPException(401, "bad credentials")
    return {"token": sign({"sub": l.username, "role": u[0]["role"], "exp": time.time() + 8 * 3600}), "user": l.username, "role": u[0]["role"]}
@api.post("/auth/users")
def new_user(n: NewUser, u: dict = Depends(user)):
    if u["role"] != "admin": raise HTTPException(403, "admin only")
    if n.username.startswith("__"): raise HTTPException(422, "usernames cannot start with __")
    salt = os.urandom(16).hex(); ex("INSERT INTO users VALUES(?,?,?,?)", n.username, n.role, salt, hashpw(n.password, salt)); return {"ok": True}
DEFAULT_PREFS = {"theme": "system", "landing": "dash", "refresh": 4}
PREF_OK = {"theme": ("system", "light", "dark"), "landing": ("dash", "build", "appr", "runs"), "refresh": (0, 4, 10, 30)}
@api.get("/me")
def me(u: dict = Depends(user)):
    r = (q("SELECT * FROM profiles WHERE username=?", u["name"]) or [{}])[0]
    return {"username": u["name"], "role": u["role"], "display_name": r.get("display_name") or u["name"], "email": r.get("email") or "",
            "prefs": {**DEFAULT_PREFS, **json.loads(r.get("prefs") or "{}")}, "local_account": bool(q("SELECT 1 x FROM users WHERE username=?", u["name"]))}
@api.put("/me")
def put_me(b: dict, u: dict = Depends(user)):
    cur = me(u); dn = str(b.get("display_name", cur["display_name"])).strip()[:60] or u["name"]; em = str(b.get("email", cur["email"])).strip()[:120]
    if em and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", em): raise HTTPException(422, "invalid email address")
    pr = {**cur["prefs"], **{k: v for k, v in (b.get("prefs") or {}).items() if k in PREF_OK}}
    for k, v in pr.items():
        if v not in PREF_OK[k]: raise HTTPException(422, f"invalid value for {k}")
    ex("DELETE FROM profiles WHERE username=?", u["name"]); ex("INSERT INTO profiles VALUES(?,?,?,?)", u["name"], dn, em, json.dumps(pr))
    audit("-", "profile_updated", u["name"]); return me(u)
@api.post("/me/password")
def change_pw(b: dict, u: dict = Depends(user)):
    r = q("SELECT * FROM users WHERE username=?", u["name"])
    if not r: raise HTTPException(400, "Password is managed by your identity provider")
    if not hmac.compare_digest(r[0]["pw"], hashpw(str(b.get("current", "")), r[0]["salt"])): raise HTTPException(403, "current password is wrong")
    if len(str(b.get("new", ""))) < 8: raise HTTPException(422, "new password must be at least 8 characters")
    salt = os.urandom(16).hex(); ex("UPDATE users SET salt=?,pw=? WHERE username=?", salt, hashpw(str(b["new"]), salt), u["name"])
    audit("-", "password_changed", u["name"]); return {"ok": True}
def _owner(scope, u):
    if scope == "workspace":
        if u["role"] != "admin": raise HTTPException(403, "admin only")
        return WS
    if scope == "mine": return u["name"]
    raise HTTPException(404, "unknown key scope")
@api.get("/keys")
def keys(u: dict = Depends(user)): return {"server": bool(os.getenv("LLM_BASE_URL")), "workspace": key_public(WS), "mine": key_public(u["name"])}
@api.put("/keys/{scope}")
def key_put(scope: str, b: dict, u: dict = Depends(user)):
    o = _owner(scope, u); base = safe_url(str(b.get("base_url", "")).strip()); model = str(b.get("model", "")).strip()[:80]; k = str(b.get("api_key", "")).strip()
    if not model: raise HTTPException(422, "model is required")
    old = key_get(o)
    if not k:  # allow changing model/provider URL without retyping the key, but only for the same URL
        if not old or old[0] != base: raise HTTPException(422, "paste your API key")
        k = old[1]
    if len(k) < 4 or len(k) > 400 or any(c.isspace() for c in k): raise HTTPException(422, "that does not look like an API key")
    ex("DELETE FROM user_keys WHERE owner=?", o)
    ex("INSERT INTO user_keys VALUES(?,?,?,?,?,?,?,?,?)", o, str(b.get("provider", "custom"))[:20], base, model, _f().encrypt(k.encode()).decode(), "…" + k[-4:], "untested", None, now())
    audit("-", "ai_key_saved", f"{u['name']} ({scope})"); return keys(u)
@api.delete("/keys/{scope}")
def key_del(scope: str, u: dict = Depends(user)):
    o = _owner(scope, u); ex("DELETE FROM user_keys WHERE owner=?", o); audit("-", "ai_key_removed", f"{u['name']} ({scope})"); return keys(u)
@api.post("/keys/{scope}/test")
def key_test(scope: str, b: dict, u: dict = Depends(user)):
    o = _owner(scope, u); base = str(b.get("base_url", "")).strip(); model = str(b.get("model", "")).strip(); k = str(b.get("api_key", "")).strip(); saved = key_get(o); typed = bool(k)
    if base: base = safe_url(base)
    if not k and saved: k, base, model = saved[1], base or saved[0], model or saved[2]
    if not (base and k and model): raise HTTPException(422, "base URL, model and key are needed")
    try:
        _llm_request(base, k, model, [{"role": "user", "content": "Reply with the single word OK."}], False)
        if saved and not typed: key_mark(o, "ok")
        return {"ok": True, "detail": "Connected. The provider accepted this key."}
    except LLMError as e:
        if e.code in (401, 403):
            if saved and not typed: key_mark(o, "rejected")
            return {"ok": False, "detail": f"Key rejected (HTTP {e.code}). Check it or create a new one."}
        return {"ok": False, "detail": f"Provider error ({e.code or 'network'}). Check the URL and model name."}
@api.get("/setup/status")
def setup_status(u: dict = Depends(user)):
    if u["role"] != "admin": raise HTTPException(403, "admin only")
    t0 = time.time(); q("SELECT 1 x"); ms = int((time.time() - t0) * 1000); warn = []
    if PG:
        have = {r["table_name"] for r in q("SELECT table_name FROM information_schema.tables WHERE table_schema='public'")}
        rls = {r["relname"]: r["relrowsecurity"] for r in q("SELECT relname, relrowsecurity FROM pg_class WHERE relkind='r' AND relnamespace='public'::regnamespace")}
        pu = urllib.parse.urlparse(PG); host = pu.hostname or ""; pooler = "pooler" in host or pu.port == 6543
        if "supabase.co" in host and not pooler: warn.append("You are on the direct Supabase connection. Use the Transaction pooler string (port 6543): it works on Vercel and Railway without IPv6.")
        off = [t for t in TABLES if t in have and not rls.get(t)]
        if off: warn.append("Row-level security is off for: " + ", ".join(off) + ". Anyone with your Supabase anon key could read them through the REST API.")
    else:
        have = {r["name"] for r in q("SELECT name FROM sqlite_master WHERE type='table'")}; rls = None; host = DB; pooler = False
        if DEPLOYED: warn.append("SQLite is not persistent on this host. Set DATABASE_URL to your Supabase connection string.")
    missing = [t for t in TABLES if t not in have]
    if missing: warn.append("Missing tables: " + ", ".join(missing))
    return {"backend": "postgres" if PG else "sqlite", "host": host, "pooler": pooler, "latency_ms": ms, "tables": {t: t in have for t in TABLES},
            "rls": None if rls is None else {t: bool(rls.get(t)) for t in TABLES}, "ready": not missing, "warnings": warn}
@api.get("/settings")
def get_settings(): return settings_get()
@api.put("/settings")
def put_settings(b: dict, u: dict = Depends(user)):
    if u["role"] != "admin": raise HTTPException(403, "admin only")
    for k, v in b.items():
        if k not in SETTING_DEFAULTS: raise HTTPException(422, f"unknown setting {k}")
        if k == "require_reject_comment": v = bool(v)
        elif k == "org_name": v = str(v or "").strip()[:80]
        elif v is not None:
            v = float(v)
            if v < 0 or (k == "invoice_tolerance_pct" and v > 100): raise HTTPException(422, f"{k} out of range")
        b[k] = v
    cur = {**settings_get(), **b}
    if cur["po_manager_limit"] and cur["po_finance_limit"] and cur["po_manager_limit"] >= cur["po_finance_limit"]: raise HTTPException(422, "finance limit must be higher than the manager limit")
    for k, v in b.items(): ex("DELETE FROM settings WHERE k=?", k); ex("INSERT INTO settings VALUES(?,?)", k, json.dumps(v))
    audit("-", "settings_updated", f"{u['name']}: {sorted(b)}"); return settings_get()
@api.get("/apis")
def apis(): return ACTIONS
@api.post("/requirements/parse")
def parse(p: ParseIn, u: dict = Depends(user)): return parse_req(p.text, u["name"])
@api.post("/workflows")
def save_wf(wf: Workflow):
    order(wf); v = (q("SELECT MAX(version) v FROM workflows WHERE name=?", wf.name)[0]["v"] or 0) + 1
    wid = str(uuid.uuid4())[:8]
    ex("INSERT INTO workflows VALUES(?,?,?,?,?)", wid, wf.name, v, wf.model_dump_json(), now()); return {"id": wid, "version": v}
@api.get("/workflows")
def list_wf(): return q("SELECT id,name,version,created FROM workflows ORDER BY created DESC")
@api.post("/workflows/{wid}/run")
def run(wid: str, p: RunIn, idempotency_key: Optional[str] = Header(None), u: dict = Depends(user)):
    if u["role"] not in ("requester", "admin"): raise HTTPException(403, "only requesters can start runs")
    if idempotency_key and (d := q("SELECT id FROM runs WHERE ikey=?", idempotency_key)): return detail(d[0]["id"])
    w = q("SELECT definition d FROM workflows WHERE id=?", wid)
    if not w: raise HTTPException(404, "workflow not found")
    ctx = {k: v for k, v in p.model_dump().items() if v}
    miss = {f for n in order(Workflow.model_validate_json(w[0]["d"])) for f in ACTIONS.get(n.action, {}).get("requires", []) if f not in ctx}
    if miss: raise HTTPException(422, f"missing input: {sorted(miss)}")
    rid = str(uuid.uuid4())[:8]
    ex("INSERT INTO runs(id,wf_id,status,input,ikey,owner,created) VALUES(?,?,?,?,?,?,?)", rid, wid, "pending", json.dumps(ctx), idempotency_key, u["name"], now())
    audit(rid, "run_started", f"{u['name']} {ctx}"); advance(rid); return detail(rid)
def detail(rid):
    r = q("SELECT * FROM runs WHERE id=?", rid)
    if not r: raise HTTPException(404, "run not found")
    r = r[0]; end = datetime.fromisoformat(r["finished"]) if r["finished"] else datetime.now(timezone.utc)
    steps = q("SELECT * FROM steps WHERE run_id=? ORDER BY id", rid)
    for s_ in steps: s_["hint"] = hint(s_["error"])
    return dict(run=r, steps=steps, approvals=q("SELECT * FROM approvals WHERE run_id=?", rid), audit=q("SELECT * FROM audit WHERE run_id=? ORDER BY id", rid),
                duration_s=(end - datetime.fromisoformat(r["created"])).total_seconds())
@api.get("/runs")
def runs(): return q("SELECT * FROM runs ORDER BY created DESC LIMIT 50")
@api.get("/runs/{rid}")
def get_run(rid: str): return detail(rid)
@api.post("/runs/{rid}/cancel")
def cancel(rid: str, u: dict = Depends(user)):
    d = detail(rid)
    if u["role"] != "admin" and d["run"]["owner"] != u["name"]: raise HTTPException(403, "only the owner or admin can cancel")
    ex("UPDATE runs SET status='cancelled',finished=? WHERE id=? AND status IN('waiting_approval','running','pending')", now(), rid)
    audit(rid, "run_cancelled", u["name"]); return detail(rid)
@api.get("/approvals")
def approvals(status: Optional[str] = None):
    return q("SELECT * FROM approvals WHERE status=? ORDER BY created DESC", status) if status else q("SELECT * FROM approvals ORDER BY created DESC")
@api.post("/approvals/{aid}/decision")
def decide(aid: str, d: Decision, u: dict = Depends(user)):
    a = q("SELECT * FROM approvals WHERE id=?", aid)
    if not a: raise HTTPException(404, "approval not found")
    a = a[0]
    if a["status"] != "pending": raise HTTPException(409, "already decided")
    if u["role"] != a["role"]:  # admin deliberately cannot bypass approvals
        audit(a["run_id"], "approval_denied", f"{u['name']} ({u['role']}) tried {a['role']} approval")
        raise HTTPException(403, f"only {a['role']} can decide this approval")
    if q("SELECT 1 x FROM runs WHERE id=? AND owner=?", a["run_id"], u["name"]): raise HTTPException(403, "cannot approve your own request")
    if not d.approve and settings_get()["require_reject_comment"] and not d.comment.strip(): raise HTTPException(422, "a comment is required to reject")
    ex("UPDATE approvals SET status=?,decider=?,decided=? WHERE id=?", "approved" if d.approve else "rejected", u["name"], now(), aid)
    audit(a["run_id"], "approval_" + ("approved" if d.approve else "rejected"), f"{u['name']} ({u['role']}) {d.comment}")
    advance(a["run_id"]); return detail(a["run_id"])
@api.get("/audit")
def audit_log(run_id: Optional[str] = None):
    return q("SELECT * FROM audit WHERE run_id=? ORDER BY id DESC LIMIT 200", run_id) if run_id else q("SELECT * FROM audit ORDER BY id DESC LIMIT 200")
@api.get("/runs/{rid}/report")
def report(rid: str, fmt: str = "json"):
    d = detail(rid)
    d["summary"] = f"Run {rid} {d['run']['status']} in {d['duration_s']:.1f}s: {len(d['steps'])} steps, {len(d['approvals'])} approvals."
    if fmt == "csv":
        b = io.StringIO(); w = csv.writer(b); w.writerow(["node", "status", "attempts", "ms", "error", "ts"])
        for s_ in d["steps"]: w.writerow([s_["node_id"], s_["status"], s_["attempts"], s_["ms"], s_["error"], s_["ts"]])
        return PlainTextResponse(b.getvalue(), media_type="text/csv")
    if fmt == "pdf":
        try: from reportlab.pdfgen import canvas; from reportlab.lib.pagesizes import A4
        except ImportError: raise HTTPException(501, "pip install reportlab")
        L = ["Workflow Execution Report", d["summary"], "", "STEPS"] + [f"{s_['node_id']}  {s_['status']}  attempts={s_['attempts']}  {s_['error'] or ''}" for s_ in d["steps"]] \
            + ["", "APPROVALS"] + [f"{x['role']}  {x['status']}  {x['decider'] or '-'}  {x['decided'] or ''}" for x in d["approvals"]] + ["", "AUDIT TRAIL"] + [f"{x['ts']}  {x['event']}  {x['detail']}" for x in d["audit"]]
        buf = io.BytesIO(); c = canvas.Canvas(buf, pagesize=A4); y = 810
        for line in L:
            c.drawString(40, y, line[:115]); y -= 14
            if y < 40: c.showPage(); y = 810
        c.save(); return Response(buf.getvalue(), media_type="application/pdf")
    return d
@api.get("/erp/purchase-orders")
def pos(): return q("SELECT * FROM pos")
@api.get("/erp/purchase-orders/{pid}")
def po(pid: str):
    r = q("SELECT * FROM pos WHERE id=?", pid)
    if not r: raise HTTPException(404, "PO not found")
    return r[0]
@api.get("/erp/invoices")
def invoices(): return q("SELECT * FROM invoices ORDER BY id")
@api.post("/demo/reset")
def reset(u: dict = Depends(user)):
    if u["role"] != "admin": raise HTTPException(403, "admin only")
    ex("UPDATE pos SET status='open'"); ex("UPDATE invoices SET status='open'"); return {"ok": True}

app.include_router(api)
PUB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")
if not os.getenv("VERCEL") and os.path.isdir(PUB):  # Vercel serves public/ from its CDN itself; locally/Railway FastAPI serves it
    app.mount("/", StaticFiles(directory=PUB, html=True), name="ui")
