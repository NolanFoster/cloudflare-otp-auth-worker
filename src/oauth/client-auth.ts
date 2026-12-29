/**
 * Client authentication (RFC 6749 §2.3.1).
 * Clients that registered without a secret identify themselves by client_id only.
 */

import type { Context } from 'hono';
import { timingSafeEqual } from '../utils/crypto';
import { sha256Hex } from './base64';
import { oauthJsonError } from './errors';

function parseBasic(header: string | undefined): { id: string; secret: string } | null {
  const encoded = /^Basic +(\S+)$/i.exec(header ?? '')?.[1];
  if (!encoded) return null;
  try {
    const pair = atob(encoded);
    const colon = pair.indexOf(':');
    if (colon < 0) return null;
    const decode = (s: string) => decodeURIComponent(s.replace(/\+/g, ' '));
    return { id: decode(pair.slice(0, colon)), secret: decode(pair.slice(colon + 1)) };
  } catch {
    return null;
  }
}

/**
 * Checks the secret of a client that has one, sent in the form or a Basic header.
 * Returns the client_id to use; unknown and public clients pass through unchanged.
 */
export async function authenticateClient(
  db: D1Database,
  body: { client_id?: string; client_secret?: string },
  authorization: string | undefined
): Promise<{ ok: true; clientId: string | undefined } | { ok: false }> {
  const basic = parseBasic(authorization);
  const clientId = body.client_id || basic?.id;
  if (!clientId) return { ok: true, clientId: undefined };

  const client = await db
    .prepare(`SELECT client_secret_hash FROM oauth_clients WHERE client_id = ?`)
    .bind(clientId)
    .first<{ client_secret_hash: string | null }>();
  if (!client?.client_secret_hash) return { ok: true, clientId };

  if (basic && basic.id !== clientId) return { ok: false };
  const secret = basic?.secret ?? body.client_secret;
  if (!secret || !timingSafeEqual(await sha256Hex(secret), client.client_secret_hash)) {
    return { ok: false };
  }
  return { ok: true, clientId };
}

export function clientAuthFailed(c: Context): Response {
  if (c.req.header('Authorization')) c.header('WWW-Authenticate', 'Basic realm="oauth"');
  return oauthJsonError(c, 401, 'invalid_client', 'Client authentication failed');
}
