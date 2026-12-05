import os, tempfile
os.environ["DB_PATH"] = tempfile.mktemp(suffix=".db")
from fastapi.testclient import TestClient
import app as A
c = TestClient(A.app)
tok = lambda u: {"Authorization": "Bearer " + c.post("/auth/login", json={"username": u, "password": "demo123"}).json()["token"]}
def mk(text):
    h = tok("requester"); p = c.post("/requirements/parse", json={"text": text}, headers=h).json(); assert p["ready"], p
    return c.post("/workflows", json=p["workflow"], headers=h).json()["id"]
PO = "When a purchase order exceeds ₹50,000, send it to the department manager. If it exceeds ₹2,00,000, require finance approval as well. Then update the order status and create an audit record."
INV = "Verify invoices within a 2% price tolerance and send exceptions for approval."
dec = lambda a, u, ok=True: c.post(f"/approvals/{a}/decision", json={"approve": ok}, headers=tok(u))
def test_auth(): assert c.get("/runs").status_code == 401 and c.post("/auth/login", json={"username": "admin", "password": "x"}).status_code == 401
def test_po_flow():
    w = mk(PO); r = c.post(f"/workflows/{w}/run", json={"po_id": "PO-1003"}, headers=tok("requester")).json(); a = r["approvals"][0]
    assert r["run"]["status"] == "waiting_approval"
    assert dec(a["id"], "finance").status_code == 403 and dec(a["id"], "admin").status_code == 403
    r = dec(a["id"], "manager").json(); assert len(r["approvals"]) == 2 and r["run"]["status"] == "waiting_approval"
    assert dec(r["approvals"][1]["id"], "finance").json()["run"]["status"] == "completed"
def test_small_po_needs_no_approval():
    w = mk(PO); assert c.post(f"/workflows/{w}/run", json={"po_id": "PO-1001"}, headers=tok("requester")).json()["run"]["status"] == "completed"
def test_invoices():
    w = mk(INV)
    for i, exp in [("INV-1", "completed"), ("INV-4", "completed"), ("INV-2", "waiting_approval"), ("INV-3", "waiting_approval"), ("INV-5", "waiting_approval"), ("INV-6", "waiting_approval")]:
        assert c.post(f"/workflows/{w}/run", json={"invoice_id": i}, headers=tok("requester")).json()["run"]["status"] == exp, i
    r = c.post(f"/workflows/{w}/run", json={"invoice_id": "INV-2"}, headers=tok("requester")).json()
    assert dec(r["approvals"][0]["id"], "apmanager").json()["run"]["status"] == "completed"
def test_idempotency():
    w = mk(PO); h = {**tok("requester"), "Idempotency-Key": "k1"}
    a = c.post(f"/workflows/{w}/run", json={"po_id": "PO-1002"}, headers=h).json(); b = c.post(f"/workflows/{w}/run", json={"po_id": "PO-1002"}, headers=h).json()
    assert a["run"]["id"] == b["run"]["id"]
def test_reports_and_failure():
    w = mk(PO); r = c.post(f"/workflows/{w}/run", json={"po_id": "PO-0"}, headers=tok("requester")).json()
    assert r["run"]["status"] == "failed" and r["steps"][0]["hint"]
    assert "node" in c.get(f"/runs/{r['run']['id']}/report?fmt=csv", headers=tok("admin")).text
def test_profile_and_settings_http():
    h = tok("requester")
    assert c.get("/me", headers=h).json()["role"] == "requester"
    assert c.put("/me", json={"display_name": "Asha", "prefs": {"theme": "dark"}}, headers=h).json()["prefs"]["theme"] == "dark"
    assert c.put("/me", json={"email": "bad"}, headers=h).status_code == 422
    assert c.put("/settings", json={"org_name": "X"}, headers=h).status_code == 403
    assert c.put("/settings", json={"org_name": "Acme"}, headers=tok("admin")).json()["org_name"] == "Acme"
    assert c.post("/me/password", json={"current": "wrong", "new": "longenough1"}, headers=h).status_code == 403
def test_byok_http(monkeypatch):
    h = tok("requester")
    monkeypatch.setattr(A.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 0))])
    body = {"provider": "groq", "base_url": "https://api.groq.com/openai/v1", "model": "m", "api_key": "gsk_test_abcd"}
    k = c.put("/keys/mine", json=body, headers=h).json()
    assert k["mine"]["hint"].endswith("abcd") and "gsk_test" not in str(k)
    assert c.put("/keys/workspace", json=body, headers=h).status_code == 403
    assert c.put("/keys/mine", json={**body, "base_url": "http://169.254.169.254/v1"}, headers=h).status_code == 422
    assert c.delete("/keys/mine", headers=h).json()["mine"] is None

def test_supabase_files():
    import pathlib
    sql = pathlib.Path("supabase/schema.sql").read_text()
    for t in A.TABLES: assert f"CREATE TABLE IF NOT EXISTS {t}(" in sql and f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY" in sql
def test_setup_status_http():
    assert c.get("/setup/status", headers=tok("requester")).status_code == 403
    s = c.get("/setup/status", headers=tok("admin")).json()
    assert s["ready"] and s["backend"] in ("sqlite", "postgres")
