/**
 * Device Authorization Grant (RFC 8628): sign-in for clients that cannot receive
 * a redirect. The client shows a short code; the user approves it in any browser.
 */

import { randomBase64Url, sha256Hex } from './base64';
import type { AuthRequestRow, DeviceCodeRow } from './types';

export const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
export const DEVICE_CODE_TTL_MS = 10 * 60 * 1000;
export const POLL_INTERVAL_SECONDS = 5;

/** Time left to collect the tokens after an approval at the last moment. */
const COLLECT_WINDOW_MS = 5 * 60 * 1000;
/** Allowed early arrival, so network jitter does not count as polling too fast. */
const POLL_TOLERANCE_MS = 1000;
const MAX_REQUESTS_PER_MINUTE = 10;
const MAX_MISSES = 10;

/** No vowels or lookalikes: codes are easy to type and never spell words (RFC 8628 §6.1). */
const ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

export function newUserCode(): string {
  let code = '';
  while (code.length < 8) {
    for (const b of crypto.getRandomValues(new Uint8Array(16))) {
      // 240 is the largest multiple of 20 in a byte; skipping the rest keeps letters even.
      if (b < 240 && code.length < 8) code += ALPHABET[b % 20];
    }
  }
  return code;
}

export function formatUserCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

export function normalizeUserCode(input: string): string {
  return input.toUpperCase().replace(/[^A-Z]/g, '');
}

export async function createDeviceCode(
  db: D1Database,
  p: { clientId: string; appId: string; scope: string; resource: string; ip: string },
  now = Date.now()
): Promise<{ deviceCode: string; userCode: string } | null> {
  const ipHash = await sha256Hex(p.ip);
  const recent = await db
    .prepare(`SELECT COUNT(*) AS c FROM device_codes WHERE created_ip_hash = ? AND created_at > ?`)
    .bind(ipHash, now - 60_000)
    .first<{ c: number }>();
  if ((recent?.c ?? 0) >= MAX_REQUESTS_PER_MINUTE) return null;

  await cleanupDeviceCodes(db, now);
  const deviceCode = randomBase64Url(32);
  const hash = await sha256Hex(deviceCode);
  for (let attempt = 0; attempt < 5; attempt++) {
    const userCode = newUserCode();
    const created = await db
      .prepare(
        `INSERT INTO device_codes
          (device_code_hash, user_code, client_id, app_id, scope, resource, created_ip_hash, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_code) DO NOTHING RETURNING user_code`
      )
      .bind(hash, userCode, p.clientId, p.appId, p.scope, p.resource, ipHash, now, now + DEVICE_CODE_TTL_MS)
      .first();
    if (created) return { deviceCode, userCode };
  }
  throw new Error('could not allocate a user code');
}

/** Finds a waiting request by the code a person typed. */
export async function findByUserCode(
  db: D1Database,
  input: string,
  ip: string,
  now = Date.now()
): Promise<{ row: DeviceCodeRow } | { error: 'unknown' | 'too_many' }> {
  const ipHash = await sha256Hex(ip);
  const misses = await db
    .prepare(`SELECT COUNT(*) AS c FROM device_code_misses WHERE ip_hash = ? AND created_at > ?`)
    .bind(ipHash, now - DEVICE_CODE_TTL_MS)
    .first<{ c: number }>();
  if ((misses?.c ?? 0) >= MAX_MISSES) return { error: 'too_many' };

  const row = await db
    .prepare(`SELECT * FROM device_codes WHERE user_code = ? AND status = 'pending' AND expires_at > ?`)
    .bind(normalizeUserCode(input), now)
    .first<DeviceCodeRow>();
  if (row) return { row };
  await db
    .prepare(`INSERT INTO device_code_misses (ip_hash, created_at) VALUES (?, ?)`)
    .bind(ipHash, now)
    .run();
  return { error: 'unknown' };
}

/** The code to show on the permission page, for sign-ins that approve a device. */
export async function userCodeFor(
  db: D1Database,
  request: AuthRequestRow
): Promise<string | undefined> {
  if (!request.device_code_hash) return undefined;
  const row = await db
    .prepare(`SELECT user_code FROM device_codes WHERE device_code_hash = ?`)
    .bind(request.device_code_hash)
    .first<{ user_code: string }>();
  // Expired codes may already be deleted. The page must still say it is for a device.
  return row ? formatUserCode(row.user_code) : 'expired';
}

/** Records the user's decision, once. False when the code expired or was already decided. */
export async function decideDevice(
  db: D1Database,
  hash: string,
  decision: { userId: string; scope: string } | 'denied',
  now = Date.now()
): Promise<boolean> {
  const live = `WHERE device_code_hash = ? AND status = 'pending' AND expires_at > ? RETURNING device_code_hash`;
  const statement =
    decision === 'denied'
      ? db.prepare(`UPDATE device_codes SET status = 'denied' ${live}`).bind(hash, now)
      : db
          .prepare(`UPDATE device_codes SET status = 'approved', user_id = ?, scope = ?, expires_at = ? ${live}`)
          .bind(decision.userId, decision.scope, now + COLLECT_WINDOW_MS, hash, now);
  return (await statement.first()) !== null;
}

export type PollResult =
  | { ok: true; hash: string; familyId: string; row: DeviceCodeRow & { user_id: string } }
  | { ok: false; error: string; description: string; revokeFamilyId?: string };

/** One poll of the token endpoint. An approved code is handed out once. */
export async function pollDevice(
  db: D1Database,
  deviceCode: string,
  clientId: string,
  now = Date.now()
): Promise<PollResult> {
  const hash = await sha256Hex(deviceCode);
  const row = await db
    .prepare(`SELECT * FROM device_codes WHERE device_code_hash = ?`)
    .bind(hash)
    .first<DeviceCodeRow>();
  const no = (error: string, description: string): PollResult => ({ ok: false, error, description });

  if (!row || row.client_id !== clientId) return no('invalid_grant', 'Unknown device_code');
  if (row.status === 'used' || row.status === 'replayed') return replayed(db, hash);
  if (row.expires_at <= now) return no('expired_token', 'The code expired. Start again.');
  if (row.status === 'denied') return no('access_denied', 'The user denied the request');
  if (row.status === 'pending') {
    await db
      .prepare(`UPDATE device_codes SET last_polled_at = ? WHERE device_code_hash = ?`)
      .bind(now, hash)
      .run();
    const tooSoon =
      row.last_polled_at !== null &&
      now - row.last_polled_at < POLL_INTERVAL_SECONDS * 1000 - POLL_TOLERANCE_MS;
    return tooSoon
      ? no('slow_down', 'Wait 5 seconds longer between requests')
      : no('authorization_pending', 'The user has not approved the request yet');
  }

  const familyId = randomBase64Url(16);
  const claimed = await db
    .prepare(
      `UPDATE device_codes SET status = 'used', issued_family_id = ?
       WHERE device_code_hash = ? AND status = 'approved' RETURNING *`
    )
    .bind(familyId, hash)
    .first<DeviceCodeRow>();
  if (!claimed?.user_id) return replayed(db, hash);
  return { ok: true, hash, familyId, row: { ...claimed, user_id: claimed.user_id } };
}

/**
 * A code presented twice may be stolen, so the tokens it gave out must stop working.
 * They may not exist yet. The mark is written before the caller revokes the family, and
 * the winning request checks it after creating the family, so one of them always acts.
 */
async function replayed(db: D1Database, hash: string): Promise<PollResult> {
  const row = await db
    .prepare(
      `UPDATE device_codes SET status = 'replayed' WHERE device_code_hash = ? RETURNING issued_family_id`
    )
    .bind(hash)
    .first<{ issued_family_id: string | null }>();
  return {
    ok: false,
    error: 'invalid_grant',
    description: 'device_code was already used',
    revokeFamilyId: row?.issued_family_id ?? undefined
  };
}

/** Whether the code was presented again while its tokens were being created. */
export async function wasReplayed(db: D1Database, hash: string): Promise<boolean> {
  const row = await db
    .prepare(`SELECT status FROM device_codes WHERE device_code_hash = ?`)
    .bind(hash)
    .first<{ status: string }>();
  return row?.status !== 'used';
}

export async function cleanupDeviceCodes(db: D1Database, now = Date.now()): Promise<number> {
  await db
    .prepare(`DELETE FROM device_code_misses WHERE created_at < ?`)
    .bind(now - DEVICE_CODE_TTL_MS)
    .run();
  // Keep expired codes briefly so clients hear "expired" and replays are noticed.
  const result = await db
    .prepare(`DELETE FROM device_codes WHERE expires_at < ?`)
    .bind(now - 60 * 60 * 1000)
    .run();
  return (result.meta as { changes?: number } | undefined)?.changes ?? 0;
}
