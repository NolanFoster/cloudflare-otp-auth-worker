-- OAuth 2.0 Device Authorization Grant (RFC 8628).

CREATE TABLE IF NOT EXISTS device_codes (
  device_code_hash TEXT PRIMARY KEY NOT NULL,
  user_code TEXT NOT NULL UNIQUE, -- 8 letters, stored without the dash
  client_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  scope TEXT NOT NULL, -- requested; narrowed to what the user granted on approval
  resource TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | approved | denied | used | replayed
  user_id TEXT,
  issued_family_id TEXT,
  last_polled_at INTEGER,
  created_ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_client ON device_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_device_codes_ip ON device_codes(created_ip_hash, created_at);

-- Wrong codes typed on the /device page, to slow down guessing.
CREATE TABLE IF NOT EXISTS device_code_misses (
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_code_misses ON device_code_misses(ip_hash, created_at);

-- Set when a sign-in approves a device instead of redirecting to a client.
ALTER TABLE auth_requests ADD COLUMN device_code_hash TEXT;
