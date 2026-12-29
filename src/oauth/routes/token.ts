import { Hono } from 'hono';
import { Env } from '../../types/env';
import { sha256Hex } from '../base64';
import { authenticateClient } from '../client-auth';
import { requireAuthDb } from '../config';
import { DEVICE_GRANT, pollDevice, wasReplayed } from '../device';
import { oauthJsonError } from '../errors';
import { verifyPkceS256 } from '../pkce';
import { exactRedirectMatch } from '../redirect';
import { issueNewRefreshFamily, revokeFamily, rotateRefreshToken } from '../refresh';
import { createAccessToken } from '../tokens';
import type { AuthCodeRow } from '../types';

export const tokenRoutes = new Hono<{ Bindings: Env }>();

async function parseTokenBody(c: {
  req: { header: (n: string) => string | undefined; parseBody: () => Promise<Record<string, string | File>>; json: () => Promise<unknown> };
}): Promise<Record<string, string>> {
  const ct = c.req.header('Content-Type') || '';
  if (ct.includes('application/json')) {
    const body = (await c.req.json()) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(body)) {
      if (typeof v === 'string') {
        out[k] = v;
      }
    }
    return out;
  }
  const form = await c.req.parseBody();
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(form)) {
    if (typeof v === 'string') {
      out[k] = v;
    }
  }
  return out;
}

tokenRoutes.post('/token', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const body = await parseTokenBody(c);
    const grantType = body.grant_type;

    // Before any grant is consumed, so a wrong secret can't burn a valid code or refresh token.
    const authorization = c.req.header('Authorization');
    const auth = await authenticateClient(db, body, authorization);
    if (!auth.ok) {
      if (authorization) c.header('WWW-Authenticate', 'Basic realm="token"');
      return oauthJsonError(c, 401, 'invalid_client', 'Client authentication failed');
    }
    if (auth.clientId) body.client_id = auth.clientId;

    if (grantType === 'authorization_code') {
      return handleAuthorizationCode(c, db, body);
    }
    if (grantType === 'refresh_token') {
      return handleRefreshToken(c, db, body);
    }
    if (grantType === DEVICE_GRANT) {
      return await handleDeviceCode(c, db, body);
    }
    return oauthJsonError(
      c,
      400,
      'unsupported_grant_type',
      'Only authorization_code, refresh_token and device_code are supported'
    );
  } catch (err) {
    console.error('token error', err);
    return oauthJsonError(c, 500, 'server_error', 'Token request failed');
  }
});

async function handleAuthorizationCode(
  c: { env: Env; json: (b: unknown, s?: number) => Response },
  db: D1Database,
  body: Record<string, string>
): Promise<Response> {
  const code = body.code;
  const redirectUri = body.redirect_uri;
  const clientId = body.client_id;
  const codeVerifier = body.code_verifier;

  if (!code || !redirectUri || !clientId || !codeVerifier) {
    return oauthJsonError(
      c as never,
      400,
      'invalid_request',
      'code, redirect_uri, client_id, and code_verifier are required'
    );
  }

  const codeHash = await sha256Hex(code);
  const now = Date.now();

  // Atomic consume
  const consumed = await db
    .prepare(
      `UPDATE auth_codes SET used_at = ?
       WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?
       RETURNING *`
    )
    .bind(now, codeHash, now)
    .first<AuthCodeRow>();

  if (!consumed) {
    // Replay? Look up issued_family_id and revoke
    const prior = await db
      .prepare(`SELECT * FROM auth_codes WHERE code_hash = ?`)
      .bind(codeHash)
      .first<AuthCodeRow>();
    if (prior?.issued_family_id) {
      await revokeFamily(db, prior.issued_family_id, now);
    }
    return oauthJsonError(c as never, 400, 'invalid_grant', 'Invalid or expired authorization code');
  }

  if (consumed.client_id !== clientId) {
    return oauthJsonError(c as never, 400, 'invalid_grant', 'client_id mismatch');
  }

  // Exact redirect_uri match including port
  if (!exactRedirectMatch(consumed.redirect_uri, redirectUri)) {
    return oauthJsonError(c as never, 400, 'invalid_grant', 'redirect_uri mismatch');
  }

  const pkceOk = await verifyPkceS256(codeVerifier, consumed.code_challenge);
  if (!pkceOk) {
    return oauthJsonError(c as never, 400, 'invalid_grant', 'PKCE verification failed');
  }

  if (!c.env.OAUTH_RETRY_KEY?.trim()) {
    return oauthJsonError(c as never, 500, 'server_error', 'OAUTH_RETRY_KEY not configured');
  }

  const refresh = await issueNewRefreshFamily(
    db,
    {
      clientId: consumed.client_id,
      appId: consumed.app_id,
      userId: consumed.user_id,
      scope: consumed.scope,
      resource: consumed.resource,
      authCodeHash: codeHash
    },
    now
  );

  const access = await createAccessToken(c.env, {
    sub: consumed.user_id,
    resource: consumed.resource,
    scope: consumed.scope,
    clientId: consumed.client_id
  });

  return c.json({
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: access.expiresIn,
    refresh_token: refresh.refreshToken,
    scope: consumed.scope
  });
}

async function handleDeviceCode(
  c: { env: Env; json: (b: unknown, s?: number) => Response },
  db: D1Database,
  body: Record<string, string>
): Promise<Response> {
  if (!body.device_code || !body.client_id) {
    return oauthJsonError(c as never, 400, 'invalid_request', 'device_code and client_id are required');
  }
  if (!c.env.OAUTH_RETRY_KEY?.trim()) {
    return oauthJsonError(c as never, 500, 'server_error', 'OAUTH_RETRY_KEY not configured');
  }

  const now = Date.now();
  const polled = await pollDevice(db, body.device_code, body.client_id, now);
  if (!polled.ok) {
    if (polled.revokeFamilyId) await revokeFamily(db, polled.revokeFamilyId, now);
    return oauthJsonError(c as never, 400, polled.error, polled.description);
  }

  const { row } = polled;
  const refresh = await issueNewRefreshFamily(
    db,
    {
      familyId: polled.familyId,
      clientId: row.client_id,
      appId: row.app_id,
      userId: row.user_id,
      scope: row.scope,
      resource: row.resource
    },
    now
  );
  if (await wasReplayed(db, polled.hash)) {
    await revokeFamily(db, polled.familyId, now);
    return oauthJsonError(c as never, 400, 'invalid_grant', 'device_code was already used');
  }

  const access = await createAccessToken(c.env, {
    sub: row.user_id,
    resource: row.resource,
    scope: row.scope,
    clientId: row.client_id
  });
  return c.json({
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: access.expiresIn,
    refresh_token: refresh.refreshToken,
    scope: row.scope
  });
}

async function handleRefreshToken(
  c: { env: Env; json: (b: unknown, s?: number) => Response },
  db: D1Database,
  body: Record<string, string>
): Promise<Response> {
  const refreshToken = body.refresh_token;
  const clientId = body.client_id;

  if (!refreshToken || !clientId) {
    return oauthJsonError(
      c as never,
      400,
      'invalid_request',
      'refresh_token and client_id are required'
    );
  }

  if (!c.env.OAUTH_RETRY_KEY?.trim()) {
    return oauthJsonError(c as never, 500, 'server_error', 'OAUTH_RETRY_KEY not configured');
  }

  const rotated = await rotateRefreshToken(db, c.env.OAUTH_RETRY_KEY, refreshToken);
  if (!rotated.ok) {
    return oauthJsonError(c as never, 400, rotated.error, rotated.description);
  }

  if (rotated.family.client_id !== clientId) {
    await revokeFamily(db, rotated.family.family_id);
    return oauthJsonError(c as never, 400, 'invalid_grant', 'client_id mismatch');
  }

  const access = await createAccessToken(c.env, {
    sub: rotated.family.user_id,
    resource: rotated.family.resource,
    scope: rotated.family.scope,
    clientId: rotated.family.client_id
  });

  return c.json({
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: access.expiresIn,
    refresh_token: rotated.refreshToken,
    scope: rotated.family.scope
  });
}
