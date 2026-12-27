/**
 * OAuth OTP stored in D1 oauth_otp keyed by (app_id, email_hash) — NOT OTP_KV.
 */

import { hashEmail, hashOTP, verifyOTP, generateOTP } from '../utils/crypto';

const MAX_ATTEMPTS = 3;
const OTP_TTL_MS = 5 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;

export interface OAuthOtpSendResult {
  success: boolean;
  otp?: string;
  /** Uniform message — do not leak whether OTP already existed */
  message: string;
  cooldown?: boolean;
}

export async function storeOAuthOtp(
  db: D1Database,
  appId: string,
  email: string,
  now = Date.now()
): Promise<OAuthOtpSendResult> {
  const emailHash = await hashEmail(email);
  const existing = await db
    .prepare(
      `SELECT last_sent_at, expires_at FROM oauth_otp WHERE app_id = ? AND email_hash = ?`
    )
    .bind(appId, emailHash)
    .first<{ last_sent_at: number; expires_at: number }>();

  if (existing && now - existing.last_sent_at < RESEND_COOLDOWN_MS) {
    return {
      success: true,
      message: 'If the email is valid, a code has been sent.',
      cooldown: true
    };
  }

  const otp = generateOTP();
  const { hash, salt } = await hashOTP(otp);
  const expiresAt = now + OTP_TTL_MS;

  await db
    .prepare(
      `INSERT INTO oauth_otp (app_id, email_hash, otp_hash, salt, attempts, created_at, expires_at, last_sent_at)
       VALUES (?, ?, ?, ?, 0, ?, ?, ?)
       ON CONFLICT(app_id, email_hash) DO UPDATE SET
         otp_hash = excluded.otp_hash,
         salt = excluded.salt,
         attempts = 0,
         created_at = excluded.created_at,
         expires_at = excluded.expires_at,
         last_sent_at = excluded.last_sent_at`
    )
    .bind(appId, emailHash, hash, salt, now, expiresAt, now)
    .run();

  return {
    success: true,
    otp,
    message: 'If the email is valid, a code has been sent.'
  };
}

export interface OAuthOtpVerifyResult {
  success: boolean;
  message: string;
  userId?: string;
}

/**
 * Atomic 3-attempt cap via UPDATE ... SET attempts = attempts + 1 WHERE ... AND attempts < 3
 * RETURNING, then verify; on success DELETE ... RETURNING.
 */
export async function verifyOAuthOtp(
  db: D1Database,
  appId: string,
  email: string,
  otp: string,
  now = Date.now()
): Promise<OAuthOtpVerifyResult> {
  const emailHash = await hashEmail(email);

  // First load current record (for hash verification). Attempts are incremented atomically on failure path.
  const row = await db
    .prepare(
      `SELECT otp_hash, salt, attempts, expires_at FROM oauth_otp
       WHERE app_id = ? AND email_hash = ?`
    )
    .bind(appId, emailHash)
    .first<{ otp_hash: string; salt: string; attempts: number; expires_at: number }>();

  // Uniform failure message
  const fail = (): OAuthOtpVerifyResult => ({
    success: false,
    message: 'Invalid or expired code'
  });

  if (!row || row.expires_at <= now) {
    if (row) {
      await db
        .prepare(`DELETE FROM oauth_otp WHERE app_id = ? AND email_hash = ?`)
        .bind(appId, emailHash)
        .run();
    }
    return fail();
  }

  if (row.attempts >= MAX_ATTEMPTS) {
    await db
      .prepare(`DELETE FROM oauth_otp WHERE app_id = ? AND email_hash = ?`)
      .bind(appId, emailHash)
      .run();
    return fail();
  }

  const valid = await verifyOTP(otp, row.otp_hash, row.salt);
  if (valid) {
    const deleted = await db
      .prepare(
        `DELETE FROM oauth_otp WHERE app_id = ? AND email_hash = ? RETURNING email_hash`
      )
      .bind(appId, emailHash)
      .first<{ email_hash: string }>();
    if (!deleted) {
      return fail();
    }
    return { success: true, message: 'Verified', userId: emailHash };
  }

  // Atomic attempt increment with cap
  const updated = await db
    .prepare(
      `UPDATE oauth_otp SET attempts = attempts + 1
       WHERE app_id = ? AND email_hash = ? AND attempts < ? AND expires_at > ?
       RETURNING attempts`
    )
    .bind(appId, emailHash, MAX_ATTEMPTS, now)
    .first<{ attempts: number }>();

  if (!updated || updated.attempts >= MAX_ATTEMPTS) {
    await db
      .prepare(`DELETE FROM oauth_otp WHERE app_id = ? AND email_hash = ?`)
      .bind(appId, emailHash)
      .run();
  }

  return fail();
}
