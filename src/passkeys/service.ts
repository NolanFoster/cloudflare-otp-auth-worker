/**
 * WebAuthn passkeys via @simplewebauthn/server.
 * Disabled completely unless PASSKEYS_ENABLED=true.
 */

import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type VerifiedRegistrationResponse,
  type VerifiedAuthenticationResponse
} from '@simplewebauthn/server';
import { Env } from '../types/env';
import { base64UrlToBytes, bytesToBase64Url, randomBase64Url, sha256Hex } from '../oauth/base64';
import {
  parseRpOrigins,
  passkeyUserVerification,
  requireAuthDb
} from '../oauth/config';

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

export interface StoredCredential {
  credential_id: string;
  user_id: string;
  app_id: string;
  public_key: string;
  counter: number;
  transports: string | null;
  device_type: string | null;
  backed_up: number;
  friendly_name: string | null;
  created_at: number;
  last_used_at: number | null;
  flagged_at: number | null;
}

function rpId(env: Env): string {
  if (!env.RP_ID?.trim()) {
    throw new Error('RP_ID not configured');
  }
  return env.RP_ID.trim();
}

export async function storeChallenge(
  db: D1Database,
  params: {
    challenge: string;
    purpose: 'login' | 'enrollment' | 'management';
    userId?: string;
    appId?: string;
    authRequestId?: string;
    sessionId?: string;
    csrfHash?: string;
  },
  now = Date.now()
): Promise<string> {
  const challengeId = randomBase64Url(16);
  await db
    .prepare(
      `INSERT INTO webauthn_challenges
        (challenge_id, challenge, purpose, user_id, app_id, auth_request_id, session_id, csrf_hash, created_at, expires_at, used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
    )
    .bind(
      challengeId,
      params.challenge,
      params.purpose,
      params.userId ?? null,
      params.appId ?? null,
      params.authRequestId ?? null,
      params.sessionId ?? null,
      params.csrfHash ?? null,
      now,
      now + CHALLENGE_TTL_MS
    )
    .run();
  return challengeId;
}

/** Atomic challenge consumption. */
export async function consumeChallenge(
  db: D1Database,
  challengeId: string,
  purpose: string,
  now = Date.now()
): Promise<{
  challenge: string;
  user_id: string | null;
  app_id: string | null;
  auth_request_id: string | null;
  session_id: string | null;
  csrf_hash: string | null;
} | null> {
  const row = await db
    .prepare(
      `UPDATE webauthn_challenges
       SET used_at = ?
       WHERE challenge_id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?
       RETURNING challenge, user_id, app_id, auth_request_id, session_id, csrf_hash`
    )
    .bind(now, challengeId, purpose, now)
    .first<{
      challenge: string;
      user_id: string | null;
      app_id: string | null;
      auth_request_id: string | null;
      session_id: string | null;
      csrf_hash: string | null;
    }>();
  return row ?? null;
}

export async function beginRegistration(
  env: Env,
  params: {
    userId: string;
    userName: string;
    appId: string;
    authRequestId?: string;
    sessionId?: string;
    csrfHash?: string;
  }
) {
  const db = requireAuthDb(env);
  const existing = await db
    .prepare(
      `SELECT credential_id, transports FROM webauthn_credentials
       WHERE user_id = ? AND app_id = ? AND flagged_at IS NULL`
    )
    .bind(params.userId, params.appId)
    .all<{ credential_id: string; transports: string | null }>();

  const options = await generateRegistrationOptions({
    rpName: env.APP_NAME || 'Auth',
    rpID: rpId(env),
    userID: new TextEncoder().encode(params.userId),
    userName: params.userName,
    userDisplayName: params.userName,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: passkeyUserVerification(env),
      requireResidentKey: false
    },
    excludeCredentials: (existing.results || []).map((r) => ({
      id: r.credential_id,
      transports: r.transports ? (JSON.parse(r.transports) as AuthenticatorTransport[]) : undefined
    }))
  });

  const challengeId = await storeChallenge(db, {
    challenge: options.challenge,
    purpose: 'enrollment',
    userId: params.userId,
    appId: params.appId,
    authRequestId: params.authRequestId,
    sessionId: params.sessionId,
    csrfHash: params.csrfHash
  });

  return { options, challengeId };
}

export async function finishRegistration(
  env: Env,
  params: {
    challengeId: string;
    response: unknown;
    friendlyName?: string;
    expectedOrigin: string;
  }
): Promise<{ ok: true; credentialId: string } | { ok: false; error: string }> {
  const db = requireAuthDb(env);
  const origins = parseRpOrigins(env);
  if (!origins.includes(params.expectedOrigin)) {
    return { ok: false, error: 'Invalid origin' };
  }

  const ch = await consumeChallenge(db, params.challengeId, 'enrollment');
  if (!ch || !ch.user_id || !ch.app_id) {
    return { ok: false, error: 'Invalid or expired challenge' };
  }

  let verification: VerifiedRegistrationResponse;
  try {
    verification = await verifyRegistrationResponse({
      response: params.response as Parameters<typeof verifyRegistrationResponse>[0]['response'],
      expectedChallenge: ch.challenge,
      expectedOrigin: params.expectedOrigin,
      expectedRPID: rpId(env),
      requireUserVerification: passkeyUserVerification(env) === 'required'
    });
  } catch (err) {
    console.error('passkey registration verify failed', err);
    return { ok: false, error: 'Verification failed' };
  }

  if (!verification.verified || !verification.registrationInfo) {
    return { ok: false, error: 'Verification failed' };
  }

  const { credential, credentialDeviceType, credentialBackedUp } =
    verification.registrationInfo;

  const credentialId =
    typeof credential.id === 'string'
      ? credential.id
      : bytesToBase64Url(new Uint8Array(credential.id as ArrayBuffer | Uint8Array));

  const publicKey = bytesToBase64Url(
    new Uint8Array(credential.publicKey as ArrayBuffer | Uint8Array)
  );
  const now = Date.now();

  await db
    .prepare(
      `INSERT INTO webauthn_credentials
        (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`
    )
    .bind(
      credentialId,
      ch.user_id,
      ch.app_id,
      publicKey,
      credential.counter,
      credential.transports ? JSON.stringify(credential.transports) : null,
      credentialDeviceType ?? null,
      credentialBackedUp ? 1 : 0,
      params.friendlyName ?? null,
      now
    )
    .run();

  return { ok: true, credentialId };
}

/**
 * Discoverable login (default) + email-first lookup.
 * NEVER leak via allowCredentials whether an email is registered or OTP-only —
 * always use discoverable allowCredentials: [] for uniform behavior.
 */
export async function beginLogin(
  env: Env,
  params: {
    appId: string;
    authRequestId: string;
    email?: string;
    csrfHash?: string;
  }
) {
  const db = requireAuthDb(env);

  // Uniform response: always discoverable empty allowCredentials
  const options = await generateAuthenticationOptions({
    rpID: rpId(env),
    userVerification: passkeyUserVerification(env),
    allowCredentials: []
  });

  // Optionally bind email hash into challenge metadata without changing allowCredentials
  let userId: string | undefined;
  if (params.email) {
    userId = await sha256Hex(params.email.toLowerCase().trim());
  }

  const challengeId = await storeChallenge(db, {
    challenge: options.challenge,
    purpose: 'login',
    userId,
    appId: params.appId,
    authRequestId: params.authRequestId,
    csrfHash: params.csrfHash
  });

  return { options, challengeId };
}

export async function finishLogin(
  env: Env,
  params: {
    challengeId: string;
    response: unknown;
    expectedOrigin: string;
    authRequestId: string;
  }
): Promise<
  | { ok: true; userId: string; emailHint?: string }
  | { ok: false; error: string }
> {
  const db = requireAuthDb(env);
  const origins = parseRpOrigins(env);
  if (!origins.includes(params.expectedOrigin)) {
    return { ok: false, error: 'Authentication failed' };
  }

  const ch = await consumeChallenge(db, params.challengeId, 'login');
  if (!ch || ch.auth_request_id !== params.authRequestId) {
    return { ok: false, error: 'Authentication failed' };
  }

  const credId =
    (params.response as { id?: string })?.id ||
    (params.response as { rawId?: string })?.rawId;
  if (!credId || typeof credId !== 'string') {
    return { ok: false, error: 'Authentication failed' };
  }

  const stored = await db
    .prepare(`SELECT * FROM webauthn_credentials WHERE credential_id = ?`)
    .bind(credId)
    .first<StoredCredential>();

  // Flagged credentials return generic authentication failure
  if (!stored || stored.flagged_at != null) {
    return { ok: false, error: 'Authentication failed' };
  }

  if (ch.app_id && stored.app_id !== ch.app_id) {
    return { ok: false, error: 'Authentication failed' };
  }

  let verification: VerifiedAuthenticationResponse;
  try {
    verification = await verifyAuthenticationResponse({
      response: params.response as Parameters<typeof verifyAuthenticationResponse>[0]['response'],
      expectedChallenge: ch.challenge,
      expectedOrigin: params.expectedOrigin,
      expectedRPID: rpId(env),
      credential: {
        id: stored.credential_id,
        publicKey: base64UrlToBytes(stored.public_key),
        counter: stored.counter,
        transports: stored.transports
          ? (JSON.parse(stored.transports) as AuthenticatorTransport[])
          : undefined
      },
      requireUserVerification: passkeyUserVerification(env) === 'required'
    });
  } catch (err) {
    console.error('passkey auth verify failed', err);
    return { ok: false, error: 'Authentication failed' };
  }

  if (!verification.verified || !verification.authenticationInfo) {
    return { ok: false, error: 'Authentication failed' };
  }

  const { newCounter } = verification.authenticationInfo;

  // Sign-count regression: if stored counter > 0 and new <= stored, reject + flag
  if (stored.counter > 0 && newCounter <= stored.counter) {
    await db
      .prepare(`UPDATE webauthn_credentials SET flagged_at = ? WHERE credential_id = ?`)
      .bind(Date.now(), stored.credential_id)
      .run();
    return { ok: false, error: 'Authentication failed' };
  }

  // Conditional update MUST require AND flagged_at IS NULL
  const updated = await db
    .prepare(
      `UPDATE webauthn_credentials
       SET counter = ?, last_used_at = ?
       WHERE credential_id = ? AND flagged_at IS NULL AND (counter = 0 OR counter < ?) `
    )
    .bind(newCounter, Date.now(), stored.credential_id, newCounter)
    .run();

  const changes = (updated.meta as { changes?: number } | undefined)?.changes ?? 0;
  if (changes === 0) {
    // Race or flagged — generic failure
    return { ok: false, error: 'Authentication failed' };
  }

  return { ok: true, userId: stored.user_id };
}

export async function listCredentials(
  db: D1Database,
  userId: string,
  appId: string
): Promise<
  Array<{
    credential_id: string;
    friendly_name: string | null;
    created_at: number;
    last_used_at: number | null;
  }>
> {
  const rows = await db
    .prepare(
      `SELECT credential_id, friendly_name, created_at, last_used_at
       FROM webauthn_credentials
       WHERE user_id = ? AND app_id = ? AND flagged_at IS NULL
       ORDER BY created_at DESC`
    )
    .bind(userId, appId)
    .all<{
      credential_id: string;
      friendly_name: string | null;
      created_at: number;
      last_used_at: number | null;
    }>();
  return rows.results || [];
}

export async function renameCredential(
  db: D1Database,
  userId: string,
  credentialId: string,
  friendlyName: string
): Promise<boolean> {
  const name = friendlyName.slice(0, 64);
  const result = await db
    .prepare(
      `UPDATE webauthn_credentials SET friendly_name = ?
       WHERE credential_id = ? AND user_id = ? AND flagged_at IS NULL`
    )
    .bind(name, credentialId, userId)
    .run();
  return ((result.meta as { changes?: number } | undefined)?.changes ?? 0) > 0;
}

export async function deleteCredential(
  db: D1Database,
  userId: string,
  credentialId: string
): Promise<boolean> {
  const result = await db
    .prepare(
      `DELETE FROM webauthn_credentials WHERE credential_id = ? AND user_id = ?`
    )
    .bind(credentialId, userId)
    .run();
  return ((result.meta as { changes?: number } | undefined)?.changes ?? 0) > 0;
}
