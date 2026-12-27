import { Hono } from 'hono';
import { Env } from '../../types/env';
import { sha256Hex } from '../base64';
import { requireAuthDb } from '../config';
import { revokeFamily } from '../refresh';

export const revokeRoutes = new Hono<{ Bindings: Env }>();

/**
 * RFC 7009 Token Revocation — revoking any refresh token revokes its entire family.
 * Return 200 for unknown tokens.
 */
revokeRoutes.post('/revoke', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const ct = c.req.header('Content-Type') || '';
    let token = '';
    let tokenTypeHint = '';

    if (ct.includes('application/json')) {
      const body = (await c.req.json()) as { token?: string; token_type_hint?: string };
      token = body.token || '';
      tokenTypeHint = body.token_type_hint || '';
    } else {
      const form = await c.req.parseBody();
      token = typeof form.token === 'string' ? form.token : '';
      tokenTypeHint = typeof form.token_type_hint === 'string' ? form.token_type_hint : '';
    }

    if (!token) {
      // RFC 7009: invalid_request if token missing
      return c.json({ error: 'invalid_request' }, 400);
    }

    // Access tokens are not stored server-side; only refresh tokens are revocable.
    if (tokenTypeHint === 'access_token') {
      return c.body(null, 200);
    }

    const tokenHash = await sha256Hex(token);
    const row = await db
      .prepare(`SELECT family_id FROM refresh_tokens WHERE token_hash = ?`)
      .bind(tokenHash)
      .first<{ family_id: string }>();

    if (row) {
      await revokeFamily(db, row.family_id);
    }

    return c.body(null, 200);
  } catch (err) {
    console.error('revoke error', err);
    // Still return 200 for resilience per common AS practice? Spec allows 503.
    // Prefer 200 for unknown/failure opacity on revoke of refresh.
    return c.body(null, 200);
  }
});
