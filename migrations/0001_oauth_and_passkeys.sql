-- OAuth 2.1 Authorization Server + WebAuthn passkeys (Phase 1 / 1b)

CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY NOT NULL,
  client_name TEXT,
  client_uri TEXT,
  logo_uri TEXT,
  redirect_uris TEXT NOT NULL, -- JSON array
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  grant_types TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
  response_types TEXT NOT NULL DEFAULT '["code"]',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  created_ip_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_oauth_clients_last_used ON oauth_clients(last_used_at);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_created_ip ON oauth_clients(created_ip_hash);

CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  state TEXT,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  user_id TEXT,
  email TEXT,
  step TEXT NOT NULL DEFAULT 'login', -- login | otp | consent | complete
  csrf_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_auth_requests_expires ON auth_requests(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_requests_client ON auth_requests(client_id);

CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  issued_family_id TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_codes_family ON auth_codes(issued_family_id);

CREATE TABLE IF NOT EXISTS refresh_families (
  family_id TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_refresh_families_client ON refresh_families(client_id);
CREATE INDEX IF NOT EXISTS idx_refresh_families_revoked ON refresh_families(revoked_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash TEXT PRIMARY KEY NOT NULL,
  family_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', -- active | rotated | revoked
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  successor_ciphertext TEXT,
  successor_iv TEXT,
  FOREIGN KEY (family_id) REFERENCES refresh_families(family_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_status ON refresh_tokens(status);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_rotated ON refresh_tokens(rotated_at);

CREATE TABLE IF NOT EXISTS consents (
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, client_id, app_id),
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS oauth_otp (
  app_id TEXT NOT NULL,
  email_hash TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_sent_at INTEGER NOT NULL,
  PRIMARY KEY (app_id, email_hash)
);

CREATE INDEX IF NOT EXISTS idx_oauth_otp_expires ON oauth_otp(expires_at);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  credential_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  device_type TEXT,
  backed_up INTEGER NOT NULL DEFAULT 0,
  friendly_name TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  flagged_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_webauthn_creds_user_app ON webauthn_credentials(user_id, app_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge_id TEXT PRIMARY KEY NOT NULL,
  challenge TEXT NOT NULL,
  purpose TEXT NOT NULL, -- login | enrollment | management
  user_id TEXT,
  app_id TEXT,
  auth_request_id TEXT,
  session_id TEXT,
  csrf_hash TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at);
