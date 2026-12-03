PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  name TEXT PRIMARY KEY,
  password TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sessions (
  hash TEXT PRIMARY KEY,
  uid TEXT NOT NULL,
  epoch TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_uid ON sessions(uid);
CREATE TABLE IF NOT EXISTS attempts (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS apps (
  uid TEXT PRIMARY KEY,
  app_key TEXT NOT NULL UNIQUE,
  app_id TEXT NOT NULL,
  secret TEXT NOT NULL,
  requested TEXT NOT NULL,
  profile TEXT,
  tenant_scopes TEXT NOT NULL,
  checked INTEGER NOT NULL,
  tenant_token TEXT,
  tenant_expiry INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS grants (
  app_key TEXT NOT NULL REFERENCES apps(app_key) ON DELETE CASCADE,
  slot TEXT NOT NULL,
  scopes TEXT NOT NULL,
  token TEXT NOT NULL,
  expires INTEGER NOT NULL,
  refreshable INTEGER NOT NULL,
  lock TEXT,
  lock_until INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (app_key, slot)
);
CREATE TABLE IF NOT EXISTS upstream_states (
  hash TEXT PRIMARY KEY,
  app_key TEXT NOT NULL REFERENCES apps(app_key) ON DELETE CASCADE,
  session TEXT NOT NULL,
  verifier TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_clients (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  redirects TEXT NOT NULL,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  hash TEXT PRIMARY KEY,
  uid TEXT NOT NULL,
  app_key TEXT NOT NULL REFERENCES apps(app_key) ON DELETE CASCADE,
  epoch TEXT NOT NULL,
  client TEXT NOT NULL,
  redirect TEXT NOT NULL,
  challenge TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
  hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  family TEXT NOT NULL,
  uid TEXT NOT NULL,
  app_key TEXT NOT NULL REFERENCES apps(app_key) ON DELETE CASCADE,
  epoch TEXT NOT NULL,
  client TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS oauth_uid ON oauth_tokens(uid);
CREATE INDEX IF NOT EXISTS oauth_family ON oauth_tokens(family);

CREATE TABLE IF NOT EXISTS mcp_keys (
  id TEXT PRIMARY KEY,
  app_key TEXT NOT NULL REFERENCES apps(app_key) ON DELETE CASCADE,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  generation TEXT NOT NULL,
  rules TEXT NOT NULL,
  updated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_keys_app ON mcp_keys(app_key);
CREATE INDEX IF NOT EXISTS oauth_code_resource ON oauth_codes(resource);
CREATE INDEX IF NOT EXISTS oauth_token_resource ON oauth_tokens(resource);
