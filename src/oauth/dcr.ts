/**
 * Dynamic Client Registration (RFC 7591).
 * Clients are public unless they ask for a secret. PKCE is required either way.
 */

import { randomBase64Url, sha256Hex } from './base64';
import { DEVICE_GRANT } from './device';
import { validateRedirectUriList } from './redirect';

export const CLIENT_AUTH_METHODS = ['none', 'client_secret_post', 'client_secret_basic'] as const;
type ClientAuthMethod = (typeof CLIENT_AUTH_METHODS)[number];

const MAX_CLIENT_NAME = 100;
const MAX_URI_BYTES = 2048;

export interface DcrRequestBody {
  redirect_uris?: unknown;
  token_endpoint_auth_method?: unknown;
  client_name?: unknown;
  client_uri?: unknown;
  logo_uri?: unknown;
  grant_types?: unknown;
  response_types?: unknown;
}

export type DcrResult =
  | {
      ok: true;
      client_id: string;
      /** Shown once; only its hash is stored. */
      client_secret?: string;
      client_name?: string;
      client_uri?: string;
      logo_uri?: string;
      redirect_uris: string[];
      token_endpoint_auth_method: ClientAuthMethod;
      grant_types: string[];
      response_types: string[];
      client_id_issued_at: number;
    }
  | { ok: false; status: number; error: string; error_description: string };

function byteLen(s: string): number {
  return new TextEncoder().encode(s).length;
}

function validateOptionalUri(value: unknown, field: string): string | undefined | { error: string } {
  if (value == null || value === '') {
    return undefined;
  }
  if (typeof value !== 'string') {
    return { error: `${field} must be a string` };
  }
  if (byteLen(value) > MAX_URI_BYTES) {
    return { error: `${field} exceeds 2 KB` };
  }
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      return { error: `${field} must be http(s)` };
    }
  } catch {
    return { error: `${field} is not a valid URL` };
  }
  return value;
}

export async function registerClient(
  db: D1Database,
  body: DcrRequestBody,
  opts: {
    ip: string;
    maxClients: number;
    maxClientsPerIp: number;
    rateLimitWindowMs?: number;
    rateLimitMax?: number;
  },
  now = Date.now()
): Promise<DcrResult> {
  const method = CLIENT_AUTH_METHODS.find((m) => m === (body.token_endpoint_auth_method ?? 'none'));
  if (!method) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_client_metadata',
      error_description: `token_endpoint_auth_method must be one of: ${CLIENT_AUTH_METHODS.join(', ')}`
    };
  }

  // A client that only uses device codes never receives a redirect.
  const asked = Array.isArray(body.grant_types) ? body.grant_types : [];
  const usesDevice = asked.includes(DEVICE_GRANT);
  const noRedirects =
    body.redirect_uris == null || (Array.isArray(body.redirect_uris) && body.redirect_uris.length === 0);
  const deviceOnly = usesDevice && noRedirects && !asked.includes('authorization_code');
  const redirects = deviceOnly
    ? { ok: true as const, uris: [] as string[] }
    : validateRedirectUriList(body.redirect_uris);
  if (!redirects.ok || !redirects.uris) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_redirect_uri',
      error_description: redirects.ok ? 'invalid redirect_uris' : redirects.reason
    };
  }

  let clientName: string | undefined;
  if (body.client_name != null && body.client_name !== '') {
    if (typeof body.client_name !== 'string' || body.client_name.length > MAX_CLIENT_NAME) {
      return {
        ok: false,
        status: 400,
        error: 'invalid_client_metadata',
        error_description: `client_name must be ≤ ${MAX_CLIENT_NAME} characters`
      };
    }
    clientName = body.client_name;
  }

  const clientUriResult = validateOptionalUri(body.client_uri, 'client_uri');
  if (clientUriResult && typeof clientUriResult === 'object' && 'error' in clientUriResult) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_client_metadata',
      error_description: clientUriResult.error
    };
  }
  const logoUriResult = validateOptionalUri(body.logo_uri, 'logo_uri');
  if (logoUriResult && typeof logoUriResult === 'object' && 'error' in logoUriResult) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_client_metadata',
      error_description: logoUriResult.error
    };
  }
  // NEVER server-fetch DCR URLs and NEVER render DCR logo_uri.

  const grantTypes = [
    ...(deviceOnly ? [] : ['authorization_code']),
    'refresh_token',
    ...(usesDevice ? [DEVICE_GRANT] : [])
  ];
  const responseTypes = deviceOnly ? [] : ['code'];

  const ipHash = await sha256Hex(opts.ip || 'unknown');

  // Per-IP rate limit (simple count in window via created_at)
  const windowMs = opts.rateLimitWindowMs ?? 60_000;
  const rateMax = opts.rateLimitMax ?? 10;
  const windowStart = now - windowMs;
  const recent = await db
    .prepare(
      `SELECT COUNT(*) AS c FROM oauth_clients WHERE created_ip_hash = ? AND created_at > ?`
    )
    .bind(ipHash, windowStart)
    .first<{ c: number }>();
  if ((recent?.c ?? 0) >= rateMax) {
    return {
      ok: false,
      status: 429,
      error: 'slow_down',
      error_description: 'Too many registrations from this IP'
    };
  }

  // Global + per-IP caps (after cleanup of unused clients)
  await cleanupUnusedClients(db, now);

  const total = await db
    .prepare(`SELECT COUNT(*) AS c FROM oauth_clients`)
    .first<{ c: number }>();
  if ((total?.c ?? 0) >= opts.maxClients) {
    return {
      ok: false,
      status: 503,
      error: 'temporarily_unavailable',
      error_description: 'Client registration capacity reached'
    };
  }

  const perIp = await db
    .prepare(`SELECT COUNT(*) AS c FROM oauth_clients WHERE created_ip_hash = ?`)
    .bind(ipHash)
    .first<{ c: number }>();
  if ((perIp?.c ?? 0) >= opts.maxClientsPerIp) {
    return {
      ok: false,
      status: 403,
      error: 'invalid_client_metadata',
      error_description: 'Per-IP client registration limit reached'
    };
  }

  const clientId = randomBase64Url(16);
  const clientSecret = method === 'none' ? undefined : randomBase64Url(32);
  await db
    .prepare(
      `INSERT INTO oauth_clients
        (client_id, client_name, client_uri, logo_uri, redirect_uris,
         token_endpoint_auth_method, client_secret_hash, grant_types, response_types,
         created_at, last_used_at, created_ip_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
    )
    .bind(
      clientId,
      clientName ?? null,
      (clientUriResult as string | undefined) ?? null,
      (logoUriResult as string | undefined) ?? null,
      JSON.stringify(redirects.uris),
      method,
      clientSecret ? await sha256Hex(clientSecret) : null,
      JSON.stringify(grantTypes),
      JSON.stringify(responseTypes),
      now,
      ipHash
    )
    .run();

  return {
    ok: true,
    client_id: clientId,
    client_secret: clientSecret,
    client_name: clientName,
    client_uri: clientUriResult as string | undefined,
    logo_uri: logoUriResult as string | undefined,
    redirect_uris: redirects.uris,
    token_endpoint_auth_method: method,
    grant_types: grantTypes,
    response_types: responseTypes,
    client_id_issued_at: Math.floor(now / 1000)
  };
}

/**
 * Predicate selecting unused clients that have no live child rows.
 * Rows without created_ip_hash were added by an operator, not through dynamic
 * registration. Their client_id is fixed in another app's config, so keep them.
 */
const UNUSED_CLIENT_WHERE = `
  created_ip_hash IS NOT NULL
  AND (
    (last_used_at IS NULL AND created_at < ?)
    OR (last_used_at IS NOT NULL AND last_used_at < ?)
  )
  AND NOT EXISTS (
    SELECT 1 FROM auth_requests ar
    WHERE ar.client_id = oauth_clients.client_id AND ar.expires_at > ?
  )
  AND NOT EXISTS (
    SELECT 1 FROM auth_codes ac
    WHERE ac.client_id = oauth_clients.client_id AND ac.expires_at > ? AND ac.used_at IS NULL
  )
  AND NOT EXISTS (
    SELECT 1 FROM device_codes dc
    WHERE dc.client_id = oauth_clients.client_id AND dc.expires_at > ?
  )
  AND NOT EXISTS (
    SELECT 1 FROM refresh_families rf
    WHERE rf.client_id = oauth_clients.client_id
      AND rf.revoked_at IS NULL
      AND rf.absolute_expires_at > ?
  )
`;

/**
 * Race-safe 30-day unused-client cleanup:
 * Delete expired/revoked child rows first, then DELETE clients with NOT EXISTS
 * guards against any live/unexpired children so active clients are never touched.
 * Migration FKs also use ON DELETE CASCADE as a safety net.
 */
export async function cleanupUnusedClients(db: D1Database, now = Date.now()): Promise<number> {
  const cutoff = now - 30 * 24 * 60 * 60 * 1000;
  const binds = [cutoff, cutoff, now, now, now, now] as const;

  // Purge child rows that would otherwise block client deletion under FK constraints
  // (revoked/expired families, expired requests/codes, leftover consents).
  await db
    .prepare(
      `DELETE FROM refresh_tokens WHERE family_id IN (
         SELECT rf.family_id FROM refresh_families rf
         WHERE rf.client_id IN (
           SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
         )
       )`
    )
    .bind(...binds)
    .run();

  await db
    .prepare(
      `DELETE FROM refresh_families WHERE client_id IN (
         SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
       )`
    )
    .bind(...binds)
    .run();

  await db
    .prepare(
      `DELETE FROM auth_codes WHERE client_id IN (
         SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
       )`
    )
    .bind(...binds)
    .run();

  await db
    .prepare(
      `DELETE FROM auth_requests WHERE client_id IN (
         SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
       )`
    )
    .bind(...binds)
    .run();

  await db
    .prepare(
      `DELETE FROM device_codes WHERE client_id IN (
         SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
       )`
    )
    .bind(...binds)
    .run();

  await db
    .prepare(
      `DELETE FROM consents WHERE client_id IN (
         SELECT client_id FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}
       )`
    )
    .bind(...binds)
    .run();

  const result = await db
    .prepare(`DELETE FROM oauth_clients WHERE ${UNUSED_CLIENT_WHERE}`)
    .bind(...binds)
    .run();
  return (result.meta as { changes?: number } | undefined)?.changes ?? 0;
}

export async function touchClientLastUsed(
  db: D1Database,
  clientId: string,
  now = Date.now()
): Promise<void> {
  await db
    .prepare(`UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?`)
    .bind(now, clientId)
    .run();
}
