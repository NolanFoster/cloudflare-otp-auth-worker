/**
 * Refresh token rotation with loser-path retry ciphertext and family revocation.
 */

import { sha256Hex, randomBase64Url } from './base64';
import { encryptSuccessor, decryptSuccessor } from './refresh-crypto';
import type { RefreshFamilyRow, RefreshTokenRow } from './types';

const SLIDING_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30d
const ABSOLUTE_MAX_MS = 90 * 24 * 60 * 60 * 1000; // 90d
const RETRY_WINDOW_MS = 30 * 1000;

export function absoluteExpiryFromNow(now = Date.now()): number {
  return now + ABSOLUTE_MAX_MS;
}

export function slidingExpiry(now: number, absoluteExpiresAt: number): number {
  return Math.min(now + SLIDING_TTL_MS, absoluteExpiresAt);
}

export async function hashRefreshToken(token: string): Promise<string> {
  return sha256Hex(token);
}

export function newRefreshTokenValue(): string {
  return randomBase64Url(32);
}

export interface IssueRefreshResult {
  familyId: string;
  refreshToken: string;
  refreshExpiresAt: number;
}

export async function issueNewRefreshFamily(
  db: D1Database,
  params: {
    clientId: string;
    appId: string;
    userId: string;
    scope: string;
    resource: string;
    authCodeHash?: string;
    /** Set when the id must be known before the family exists. */
    familyId?: string;
  },
  now = Date.now()
): Promise<IssueRefreshResult> {
  const familyId = params.familyId ?? randomBase64Url(16);
  const refreshToken = newRefreshTokenValue();
  const tokenHash = await hashRefreshToken(refreshToken);
  const absoluteExpiresAt = absoluteExpiryFromNow(now);
  const expiresAt = slidingExpiry(now, absoluteExpiresAt);

  await db
    .prepare(
      `INSERT INTO refresh_families
        (family_id, client_id, app_id, user_id, scope, resource, absolute_expires_at, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
    )
    .bind(
      familyId,
      params.clientId,
      params.appId,
      params.userId,
      params.scope,
      params.resource,
      absoluteExpiresAt,
      now
    )
    .run();

  await db
    .prepare(
      `INSERT INTO refresh_tokens
        (token_hash, family_id, status, expires_at, created_at, rotated_at, successor_ciphertext, successor_iv)
       VALUES (?, ?, 'active', ?, ?, NULL, NULL, NULL)`
    )
    .bind(tokenHash, familyId, expiresAt, now)
    .run();

  if (params.authCodeHash) {
    await db
      .prepare(`UPDATE auth_codes SET issued_family_id = ? WHERE code_hash = ?`)
      .bind(familyId, params.authCodeHash)
      .run();
  }

  return { familyId, refreshToken, refreshExpiresAt: expiresAt };
}

export async function revokeFamily(db: D1Database, familyId: string, now = Date.now()): Promise<void> {
  await db
    .prepare(`UPDATE refresh_families SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`)
    .bind(now, familyId)
    .run();
  await db
    .prepare(`UPDATE refresh_tokens SET status = 'revoked' WHERE family_id = ? AND status = 'active'`)
    .bind(familyId)
    .run();
}

export type RotateResult =
  | {
      ok: true;
      refreshToken: string;
      refreshExpiresAt: number;
      family: RefreshFamilyRow;
    }
  | { ok: false; error: string; description: string };

/**
 * Atomic rotation. Loser path: if rotated within 30s and successor_ciphertext present,
 * decrypt with AAD (token_hash, family_id) and return same successor; else revoke family.
 * If family.revoked_at is set, reject immediately (never return successor).
 */
export async function rotateRefreshToken(
  db: D1Database,
  retryKey: string,
  presentedToken: string,
  now = Date.now()
): Promise<RotateResult> {
  const tokenHash = await hashRefreshToken(presentedToken);

  const newToken = newRefreshTokenValue();
  const newHash = await hashRefreshToken(newToken);

  // Peek family first via join for absolute expiry (needed for new expiry)
  const current = await db
    .prepare(
      `SELECT t.token_hash, t.family_id, t.status, t.expires_at, t.created_at, t.rotated_at,
              t.successor_ciphertext, t.successor_iv,
              f.client_id, f.app_id, f.user_id, f.scope, f.resource,
              f.absolute_expires_at, f.created_at AS family_created_at, f.revoked_at
       FROM refresh_tokens t
       JOIN refresh_families f ON f.family_id = t.family_id
       WHERE t.token_hash = ?`
    )
    .bind(tokenHash)
    .first<
      RefreshTokenRow & {
        client_id: string;
        app_id: string;
        user_id: string;
        scope: string;
        resource: string;
        absolute_expires_at: number;
        family_created_at: number;
        revoked_at: number | null;
      }
    >();

  if (!current) {
    return { ok: false, error: 'invalid_grant', description: 'Unknown refresh token' };
  }

  if (current.revoked_at != null) {
    return { ok: false, error: 'invalid_grant', description: 'Refresh token revoked' };
  }

  if (current.expires_at <= now) {
    await revokeFamily(db, current.family_id, now);
    return { ok: false, error: 'invalid_grant', description: 'Refresh token expired' };
  }

  if (current.absolute_expires_at <= now) {
    await revokeFamily(db, current.family_id, now);
    return { ok: false, error: 'invalid_grant', description: 'Refresh family expired' };
  }

  const newExpiresAt = slidingExpiry(now, current.absolute_expires_at);
  const encrypted = await encryptSuccessor(retryKey, tokenHash, current.family_id, newToken);

  // Atomic claim of active token
  const update = await db
    .prepare(
      `UPDATE refresh_tokens
       SET status = 'rotated', rotated_at = ?, successor_ciphertext = ?, successor_iv = ?
       WHERE token_hash = ? AND status = 'active'`
    )
    .bind(now, encrypted.ciphertext, encrypted.iv, tokenHash)
    .run();

  const changes = (update.meta as { changes?: number } | undefined)?.changes ?? 0;

  if (changes === 0) {
    // Loser path
    const row = await db
      .prepare(
        `SELECT t.*, f.revoked_at
         FROM refresh_tokens t
         JOIN refresh_families f ON f.family_id = t.family_id
         WHERE t.token_hash = ?`
      )
      .bind(tokenHash)
      .first<RefreshTokenRow & { revoked_at: number | null }>();

    if (!row || row.revoked_at != null) {
      return { ok: false, error: 'invalid_grant', description: 'Refresh token revoked' };
    }

    if (
      row.status === 'rotated' &&
      row.rotated_at != null &&
      now - row.rotated_at <= RETRY_WINDOW_MS &&
      row.successor_ciphertext &&
      row.successor_iv
    ) {
      const successor = await decryptSuccessor(
        retryKey,
        tokenHash,
        row.family_id,
        row.successor_ciphertext,
        row.successor_iv
      );
      if (successor) {
        const family = await db
          .prepare(`SELECT * FROM refresh_families WHERE family_id = ?`)
          .bind(row.family_id)
          .first<RefreshFamilyRow>();
        if (!family || family.revoked_at != null) {
          return { ok: false, error: 'invalid_grant', description: 'Refresh token revoked' };
        }
        // Find successor token expiry
        const succHash = await hashRefreshToken(successor);
        const succRow = await db
          .prepare(`SELECT expires_at FROM refresh_tokens WHERE token_hash = ?`)
          .bind(succHash)
          .first<{ expires_at: number }>();
        return {
          ok: true,
          refreshToken: successor,
          refreshExpiresAt: succRow?.expires_at ?? slidingExpiry(now, family.absolute_expires_at),
          family
        };
      }
    }

    await revokeFamily(db, row.family_id, now);
    return { ok: false, error: 'invalid_grant', description: 'Refresh token reuse detected' };
  }

  // Winner: insert successor
  await db
    .prepare(
      `INSERT INTO refresh_tokens
        (token_hash, family_id, status, expires_at, created_at, rotated_at, successor_ciphertext, successor_iv)
       VALUES (?, ?, 'active', ?, ?, NULL, NULL, NULL)`
    )
    .bind(newHash, current.family_id, newExpiresAt, now)
    .run();

  const family: RefreshFamilyRow = {
    family_id: current.family_id,
    client_id: current.client_id,
    app_id: current.app_id,
    user_id: current.user_id,
    scope: current.scope,
    resource: current.resource,
    absolute_expires_at: current.absolute_expires_at,
    created_at: current.family_created_at,
    revoked_at: current.revoked_at
  };

  return {
    ok: true,
    refreshToken: newToken,
    refreshExpiresAt: newExpiresAt,
    family
  };
}

/** Clear retry ciphertexts older than 30s (scheduled cleanup helper). */
export async function clearStaleRetryCiphertexts(db: D1Database, now = Date.now()): Promise<number> {
  const cutoff = now - RETRY_WINDOW_MS;
  const result = await db
    .prepare(
      `UPDATE refresh_tokens
       SET successor_ciphertext = NULL, successor_iv = NULL
       WHERE status = 'rotated' AND rotated_at IS NOT NULL AND rotated_at < ?
         AND successor_ciphertext IS NOT NULL`
    )
    .bind(cutoff)
    .run();
  return (result.meta as { changes?: number } | undefined)?.changes ?? 0;
}
