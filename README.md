# Auth worker (Cloudflare)

OTP over email + JWT session tokens, plus an optional **OAuth 2.1 Authorization Server** (RFC 8414 discovery, DCR, PKCE S256, refresh rotation, per-app branding) and optional **WebAuthn passkeys**, on [Cloudflare Workers](https://developers.cloudflare.com/workers/).

Uses [KV](https://developers.cloudflare.com/kv/) for legacy OTP state, [D1](https://developers.cloudflare.com/d1/) for OAuth/passkeys, and the [`send_email`](https://developers.cloudflare.com/email-routing/email-workers/send-email-workers/) binding for outbound mail.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/nolanfoster/cloudflare-otp-auth-worker)

## Features

### Legacy OTP + JWT (unchanged)

- `POST /otp/generate` — create OTP, store in KV, send code by email  
- `POST /otp/verify` — verify OTP, return HS512 JWT  
- `POST /auth/validate`, `POST /auth/refresh` — JWT helpers (reject `typ: "at+jwt"` and non-HS algorithms)  
- `GET /otp/status/:email`, `DELETE /otp/:email` — KV only (cannot touch D1 `oauth_otp`)  
- Optional `USER_MANAGEMENT_WORKER_URL`, `CORS_ORIGINS`

### OAuth 2.1 Authorization Server

- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata (`issuer` = `JWT_ISSUER` verbatim)
- `GET /.well-known/openid-configuration` — same document (no fake OIDC-only fields)
- `GET /.well-known/jwks.json` — ES256 public keys (`Cache-Control: public, max-age=300`)
- `POST /register` — RFC 7591 public-client DCR
- `GET/POST /authorize` — branded login/consent with PKCE S256
- `POST /device_authorization`, `GET/POST /device` — RFC 8628 device codes, for clients that cannot receive a redirect
- `POST /token` — authorization_code + refresh_token + device_code (rotation, replay protection)
- `POST /revoke` — RFC 7009 (refresh family revocation)
- Per-app branding via `APPS_CONFIG` (logo SVG/URL, accent, email templates)
- Optional WebAuthn passkeys when `PASSKEYS_ENABLED=true`

## Quick start (CLI)

```bash
npm install
cp .dev.vars.example .dev.vars
# Edit .dev.vars — set JWT_SECRET and/or OAUTH_SIGNING_KEY + OAUTH_RETRY_KEY

wrangler kv namespace create OTP_KV
# Put the namespace id in wrangler.toml under [[kv_namespaces]] → id

wrangler d1 create auth-db
# Put the database id in wrangler.toml under [[d1_databases]] → database_id
wrangler d1 migrations apply auth-db --local

wrangler secret put JWT_SECRET          # optional if OAuth-only
wrangler secret put OAUTH_SIGNING_KEY   # PKCS#8 PEM (P-256)
wrangler secret put OAUTH_RETRY_KEY

npm run dev
```

Configure [Email Routing / send_email](https://developers.cloudflare.com/email-routing/email-workers/send-email-workers/) so `FROM_EMAIL` is authorized for your zone.

After the first deploy, set `JWT_ISSUER` in `[vars]` to your real worker URL (e.g. `https://auth.example.com`) so issued tokens validate correctly. Trailing-slash form is preserved verbatim in `iss` and discovery `issuer`.

## Configuring a resource server (e.g. memory-mcp)

Point your MCP (or other) resource server at this authorization server:

| Setting | Value |
|---------|--------|
| `OAUTH_ISSUER` | Exact `JWT_ISSUER` value (including trailing slash if present) |
| `OAUTH_AUDIENCE` | Exact canonical resource URI registered in `APPS_CONFIG` (normalized: lowercase host, no default port, no trailing slash except origin handling per AS rules) |
| `JWT_SECRET` | **Leave unset** — validate ES256 access tokens via JWKS, not HS256/HS512 |

Discovery: `{issuer}/.well-known/oauth-authorization-server`  
JWKS: `{issuer}/.well-known/jwks.json` (or the `jwks_uri` from discovery)

Register a public client with PKCE S256:

```bash
curl -s https://auth.example.com/register \
  -H 'content-type: application/json' \
  -d '{"redirect_uris":["http://127.0.0.1:54321/callback"],"token_endpoint_auth_method":"none","client_name":"Local MCP"}'
```

Clients that ask for `client_secret_post` or `client_secret_basic` (Gemini does) get a `client_secret` in the response. It is shown once, and `/token` and `/device_authorization` then require it. PKCE is still required.

### Clients without a browser redirect

Headless agents can use a device code. Register without a redirect, then ask for a code:

```bash
curl -s https://auth.example.com/register -H 'content-type: application/json' \
  -d '{"client_name":"My agent","grant_types":["urn:ietf:params:oauth:grant-type:device_code","refresh_token"]}'

curl -s https://auth.example.com/device_authorization \
  -d client_id=CLIENT_ID --data-urlencode resource=https://mcp.example.com/mcp
```

Show the user `verification_uri_complete` and `user_code`. While they approve, poll every 5 seconds until the answer is no longer `authorization_pending`:

```bash
curl -s https://auth.example.com/token -d client_id=CLIENT_ID -d device_code=DEVICE_CODE \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:device_code
```

Codes last 10 minutes and work once. Tokens are refreshed as in any other sign-in. When upgrading, apply the new files in `migrations/` before deploying.

## Configuration

| Binding / var | Required | Notes |
|---------------|----------|--------|
| `OTP_KV` | yes | KV namespace (legacy OTP) |
| `AUTH_DB` | for OAuth | D1 database; see `migrations/` |
| `send_email` | yes | Cloudflare Email Workers binding |
| `JWT_ISSUER` | yes | AS issuer URL (verbatim in tokens/discovery) |
| `JWT_SECRET` | legacy OTP/JWT | Omit for pure OAuth AS deployments |
| `JWT_AUDIENCE` | legacy OTP/JWT | HS token audience |
| `OAUTH_SIGNING_KEY` | for OAuth | PKCS#8 PEM, ES256 P-256 |
| `OAUTH_SIGNING_KID` | optional | Defaults to RFC 7638 thumbprint |
| `OAUTH_RETRY_KEY` | for OAuth | Refresh successor AES-GCM key material |
| `OAUTH_EXTRA_PUBLIC_JWKS` | optional | JSON array of public JWKs (pre-rollover) |
| `OAUTH_NEXT_PUBLIC_JWK` | optional | Single next public JWK |
| `APPS_CONFIG` | for OAuth | JSON array of app registry entries |
| `LOGO_HOSTS` | optional | Allowlist for `logo_url` hosts |
| `VERIFIED_FROM_EMAILS` | optional | Allowlist for per-app `from_email` |
| `DCR_MAX_CLIENTS` / `DCR_MAX_CLIENTS_PER_IP` | optional | DCR caps (defaults 10000 / 50) |
| `PASSKEYS_ENABLED` | optional | `true` to enable WebAuthn routes/UI |
| `RP_ID` / `RP_ORIGINS` | for passkeys | WebAuthn rpId + exact origin allowlist |
| `FROM_EMAIL` | recommended | Verified sender |
| `CORS_ORIGINS` | optional | e.g. `https://app.example.com,http://localhost:5173` |

### APPS_CONFIG shape

```json
[{
  "app_id": "demo",
  "resources": ["https://api.example.com"],
  "default_resource": "https://api.example.com",
  "name": "Demo App",
  "accent_color": "#2563eb",
  "support_email": "support@example.com",
  "from_email": "noreply@example.com",
  "email_subject_template": "{{otp}} is your {{app_name}} verification code",
  "allowed_scopes": ["read", "write"],
  "default_scopes": ["read"],
  "scope_descriptions": { "read": "View your data", "write": "Change your data" },
  "sso_mode": "isolated",
  "logo_url": "https://cdn.example.com/logo.png",
  "logo_svg": "<svg xmlns=\"http://www.w3.org/2000/svg\" ...></svg>"
}]
```

The consent page lists each requested scope with a checkbox, so users can grant some and refuse others. `scope_descriptions` (optional) sets the text shown for each scope.

`default_resource` is only allowed when `resources.length === 1`. `sso_mode` defaults to `isolated` (`__Host-as_sess_{app_id}` cookies). Email subject placeholders: `{{otp}}`, `{{app_name}}`, `{{email}}`, `{{expiry_minutes}}`, `{{support_email}}`.

Scheduled cleanup runs daily (`crons = ["0 3 * * *"]`) for unused DCR clients, expired auth state, OTP rows, WebAuthn challenges, and stale refresh retry ciphertexts.

## Scripts

- `npm run dev` — `wrangler dev`  
- `npm run deploy` — `wrangler deploy`  
- `npm run deploy:production` — apply D1 migrations, then deploy with `wrangler.production.toml`  
- `npm run lint` / `npm run typecheck` / `npm run test:coverage`  
- `npm run deploy:test` — deploy + smoke `test-email.js` (set `AUTH_WORKER_BASE_URL` for a remote worker)

## Automatic deploys

The hosted instance is deployed by [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) on every push to `main`, with build command `npm run ci` and deploy command `npm run deploy:production`. If a test or a migration fails, nothing is deployed. The old version keeps running while a migration is applied, so a migration must also work with the code before it.

## License

MIT — see [LICENSE](LICENSE).
