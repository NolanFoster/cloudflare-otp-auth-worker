import type { EmailMessage } from 'cloudflare:email';

export interface SendEmailBinding {
  send(message: EmailMessage): Promise<void>;
}

export interface Env {
  OTP_KV: KVNamespace;

  /** D1 database for OAuth AS + passkeys (optional until OAuth is enabled). */
  AUTH_DB?: D1Database;

  ENVIRONMENT: 'development' | 'preview' | 'staging' | 'production';

  /** If set, post-verify hooks call this worker (user CRUD + login history). Omit for standalone OTP+JWT. */
  USER_MANAGEMENT_WORKER_URL?: string;

  send_email: SendEmailBinding;
  FROM_EMAIL?: string;

  /** Shown in verification email subject and body */
  APP_NAME?: string;
  SUPPORT_EMAIL?: string;

  /** Comma-separated origins for CORS; omit or empty = reflect request origin (permissive). */
  CORS_ORIGINS?: string;

  /**
   * HMAC secret for legacy /otp and /auth JWT endpoints.
   * Optional when operating as a pure OAuth AS (leave unset for resource servers that only
   * validate ES256 access tokens via JWKS).
   */
  JWT_SECRET?: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE?: string;
  /** Optional. JWT signing algorithm: "HS512" (default) or "HS256" for legacy verifiers. */
  JWT_SIGNING_ALG?: string;
  /** Optional. Set to "false" to stop accepting HS256 tokens once legacy tokens have expired. */
  JWT_ACCEPT_HS256?: string;

  // --- OAuth 2.1 Authorization Server ---

  /** PKCS#8 PEM for ES256 (P-256) access-token signing. */
  OAUTH_SIGNING_KEY?: string;
  /** Optional kid; otherwise RFC 7638 JWK thumbprint. */
  OAUTH_SIGNING_KID?: string;
  /** JSON array of public JWKs for pre-rollover publishing. */
  OAUTH_EXTRA_PUBLIC_JWKS?: string;
  /** Single public JWK alias for next signing key. */
  OAUTH_NEXT_PUBLIC_JWK?: string;
  /** AES key material for refresh-token successor retry ciphertexts. */
  OAUTH_RETRY_KEY?: string;
  /** Optional dedicated secret for browser session cookies. */
  OAUTH_SESSION_SECRET?: string;

  /** JSON array of AppConfig objects. */
  APPS_CONFIG?: string;
  /** Comma-separated hosts allowed for app logo_url. */
  LOGO_HOSTS?: string;
  /** Comma-separated verified From addresses for per-app from_email. */
  VERIFIED_FROM_EMAILS?: string;

  DCR_MAX_CLIENTS?: string;
  DCR_MAX_CLIENTS_PER_IP?: string;

  // --- WebAuthn ---
  PASSKEYS_ENABLED?: string;
  RP_ID?: string;
  /** Comma-separated exact origins for WebAuthn expectedOrigin. */
  RP_ORIGINS?: string;
  PASSKEY_USER_VERIFICATION?: string;
}
