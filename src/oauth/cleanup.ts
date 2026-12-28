/**
 * Scheduled daily cleanup for OAuth/passkey state.
 */

import { cleanupUnusedClients } from './dcr';
import { cleanupDeviceCodes } from './device';
import { clearStaleRetryCiphertexts } from './refresh';

export async function runScheduledCleanup(db: D1Database, now = Date.now()): Promise<{
  clients: number;
  authRequests: number;
  authCodes: number;
  deviceCodes: number;
  otp: number;
  challenges: number;
  retryCiphertexts: number;
}> {
  // Delete child rows before unused-client cleanup so FK constraints do not block.
  const ar = await db
    .prepare(`DELETE FROM auth_requests WHERE expires_at < ?`)
    .bind(now)
    .run();
  const ac = await db
    .prepare(`DELETE FROM auth_codes WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)`)
    .bind(now, now - 24 * 60 * 60 * 1000)
    .run();
  const deviceCodes = await cleanupDeviceCodes(db, now);
  const otp = await db
    .prepare(`DELETE FROM oauth_otp WHERE expires_at < ?`)
    .bind(now)
    .run();
  const ch = await db
    .prepare(`DELETE FROM webauthn_challenges WHERE expires_at < ? OR used_at IS NOT NULL`)
    .bind(now)
    .run();
  const retryCiphertexts = await clearStaleRetryCiphertexts(db, now);
  const clients = await cleanupUnusedClients(db, now);

  const changes = (r: D1Result) => (r.meta as { changes?: number } | undefined)?.changes ?? 0;

  return {
    clients,
    authRequests: changes(ar),
    authCodes: changes(ac),
    deviceCodes,
    otp: changes(otp),
    challenges: changes(ch),
    retryCiphertexts
  };
}
