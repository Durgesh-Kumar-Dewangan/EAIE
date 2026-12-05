-- EAIE schema for Supabase. OPTIONAL: the app creates all of this itself on first start.
-- Use this file if you prefer to set up from Supabase > SQL Editor.
CREATE TABLE IF NOT EXISTS workflows(id TEXT PRIMARY KEY,name TEXT,version INT,definition TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,wf_id TEXT,status TEXT,input TEXT,cursor INT DEFAULT 0,ikey TEXT UNIQUE,owner TEXT,created TEXT,finished TEXT);
CREATE TABLE IF NOT EXISTS steps(id SERIAL PRIMARY KEY,run_id TEXT,node_id TEXT,status TEXT,output TEXT,error TEXT,ms INT,attempts INT,idem TEXT UNIQUE,ts TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,run_id TEXT,node_id TEXT,role TEXT,status TEXT,decider TEXT,decided TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS audit(id SERIAL PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS pos(id TEXT PRIMARY KEY,vendor TEXT,amount DOUBLE PRECISION,status TEXT);
CREATE TABLE IF NOT EXISTS po_lines(po_id TEXT PRIMARY KEY,unit_price DOUBLE PRECISION,qty_ordered INT,qty_received INT);
CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY,vendor TEXT,number TEXT,po_id TEXT,qty INT,unit_price DOUBLE PRECISION,status TEXT);
CREATE TABLE IF NOT EXISTS profiles(username TEXT PRIMARY KEY,display_name TEXT,email TEXT,prefs TEXT);
CREATE TABLE IF NOT EXISTS user_keys(owner TEXT PRIMARY KEY,provider TEXT,base_url TEXT,model TEXT,key_enc TEXT,hint TEXT,status TEXT,checked TEXT,updated TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,role TEXT,salt TEXT,pw TEXT);

-- Lock the tables: Supabase exposes the public schema over its REST API, so enable row-level security with no policies.
-- EAIE connects with the database role (bypasses RLS), so the app keeps working.
ALTER TABLE workflows ENABLE ROW LEVEL SECURITY;
ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE pos ENABLE ROW LEVEL SECURITY;
ALTER TABLE po_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE meta ENABLE ROW LEVEL SECURITY;
