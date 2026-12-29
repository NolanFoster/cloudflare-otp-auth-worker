-- SHA-256 of the client secret, for clients that register with one. NULL for public clients.
ALTER TABLE oauth_clients ADD COLUMN client_secret_hash TEXT;
