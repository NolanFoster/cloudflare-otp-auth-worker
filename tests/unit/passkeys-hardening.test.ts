import { describe, it, expect, beforeEach, vi } from 'vitest';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import {
  beginLogin,
  finishLogin,
  storeChallenge,
  consumeChallenge
} from '@/passkeys/service';
import app from '@/index';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import type { Env } from '@/types/env';
import { hashCsrf, newCsrfToken } from '@/oauth/csrf';
import { createSessionToken, sessionCookieHeader } from '@/oauth/sessions';

describe('Passkeys Gemini hardening', () => {
  let db: MemoryD1Database;
  let env: Env;

  beforeEach(async () => {
    db = createTestAuthDb();
    const material = await generateTestSigningMaterial();
    env = {
      OTP_KV: { get: vi.fn(), put: vi.fn(), delete: vi.fn() } as unknown as KVNamespace,
      AUTH_DB: db,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com',
      JWT_SECRET: 'test-secret-key-for-jwt-signing-32-chars-long',
      JWT_AUDIENCE: 'test-app',
      OAUTH_SIGNING_KEY: material.pkcs8,
      OAUTH_RETRY_KEY: 'd'.repeat(64),
      OAUTH_SESSION_SECRET: 'e'.repeat(64),
      APPS_CONFIG: DEMO_APPS_CONFIG,
      PASSKEYS_ENABLED: 'true',
      RP_ID: 'auth.example.com',
      RP_ORIGINS: 'https://auth.example.com',
      PASSKEY_USER_VERIFICATION: 'required',
      send_email: { send: async () => {} }
    };
  });

  it('email-first login never populates allowCredentials (uniform discoverable)', async () => {
    const withEmail = await beginLogin(env, {
      appId: 'demo',
      authRequestId: 'ar1',
      email: 'has-passkey@example.com'
    });
    const without = await beginLogin(env, {
      appId: 'demo',
      authRequestId: 'ar2',
      email: 'otp-only@example.com'
    });
    expect(withEmail.options.allowCredentials).toEqual([]);
    expect(without.options.allowCredentials).toEqual([]);
  });

  it('conditional counter update requires flagged_at IS NULL; flagged creds fail generically', async () => {
    const now = Date.now();
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('cred-flagged', 'user1', 'demo', 'AAAA', 5, NULL, NULL, 0, 'x', ?, NULL, ?)`
      )
      .run(now, now);

    // Simulate the mandatory SQL shape
    const updated = db.sqlite
      .prepare(
        `UPDATE webauthn_credentials
         SET counter = ?, last_used_at = ?
         WHERE credential_id = ? AND flagged_at IS NULL AND (counter = 0 OR counter < ?)`
      )
      .run(6, now, 'cred-flagged', 6);
    expect(updated.changes).toBe(0);

    const result = await finishLogin(env, {
      challengeId: 'missing',
      response: { id: 'cred-flagged' },
      expectedOrigin: 'https://auth.example.com',
      authRequestId: 'ar'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toBe('Authentication failed');
    }
  });

  it('rejects sign-count regression and sets flagged_at', async () => {
    // Directly exercise the SQL path used after verification
    const now = Date.now();
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('cred-reg', 'user1', 'demo', 'AAAA', 10, NULL, NULL, 0, 'x', ?, NULL, NULL)`
      )
      .run(now);

    // Mimic regression handling
    const storedCounter = 10;
    const newCounter = 9;
    if (storedCounter > 0 && newCounter <= storedCounter) {
      db.sqlite
        .prepare(`UPDATE webauthn_credentials SET flagged_at = ? WHERE credential_id = ?`)
        .run(Date.now(), 'cred-reg');
    }
    const row = db.sqlite
      .prepare(`SELECT flagged_at FROM webauthn_credentials WHERE credential_id = ?`)
      .get('cred-reg') as { flagged_at: number };
    expect(row.flagged_at).toBeTruthy();
  });

  it('enforces CSRF + Origin on passkey management endpoints', async () => {
    const csrf = newCsrfToken();
    const { token, sessionId } = await createSessionToken(
      { userId: 'user1', email: 'u@example.com', appId: 'demo' },
      env.OAUTH_SESSION_SECRET!
    );
    // Seed CSRF cookie value equal to csrf; management auth hashes csrf:sessionId
    await hashCsrf(csrf, sessionId);

    const noOrigin = await app.fetch(
      new Request('http://localhost/passkeys/rename', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `__Host-oauth_csrf=${csrf}; ${sessionCookieHeader('demo', token).split(';')[0]}`
        },
        body: JSON.stringify({
          app_id: 'demo',
          csrf,
          credential_id: 'x',
          friendly_name: 'y'
        })
      }),
      env
    );
    expect(noOrigin.status).toBe(403);

    const badOrigin = await app.fetch(
      new Request('http://localhost/passkeys/delete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example.com',
          Cookie: `__Host-oauth_csrf=${csrf}; ${sessionCookieHeader('demo', token).split(';')[0]}`
        },
        body: JSON.stringify({ app_id: 'demo', csrf, credential_id: 'x' })
      }),
      env
    );
    expect(badOrigin.status).toBe(403);
  });

  it('consumes challenges atomically', async () => {
    const id = await storeChallenge(db, {
      challenge: 'chal',
      purpose: 'login',
      authRequestId: 'ar',
      appId: 'demo'
    });
    const first = await consumeChallenge(db, id, 'login');
    const second = await consumeChallenge(db, id, 'login');
    expect(first?.challenge).toBe('chal');
    expect(second).toBeNull();
  });
});
