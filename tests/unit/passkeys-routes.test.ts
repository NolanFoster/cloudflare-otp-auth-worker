import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('@simplewebauthn/server', () => ({
  generateRegistrationOptions: vi.fn(async () => ({
    challenge: 'reg-chal',
    rp: { name: 'Auth', id: 'auth.example.com' },
    user: { id: 'u', name: 'u@example.com', displayName: 'u' },
    pubKeyCredParams: [],
    excludeCredentials: []
  })),
  verifyRegistrationResponse: vi.fn(async () => ({
    verified: true,
    registrationInfo: {
      credential: {
        id: 'route-cred',
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: ['internal']
      },
      credentialDeviceType: 'singleDevice',
      credentialBackedUp: false
    }
  })),
  generateAuthenticationOptions: vi.fn(async () => ({
    challenge: 'auth-chal',
    allowCredentials: [],
    rpId: 'auth.example.com'
  })),
  verifyAuthenticationResponse: vi.fn(async () => ({
    verified: true,
    authenticationInfo: { newCounter: 1, credentialID: 'route-cred' }
  }))
}));

import app from '@/index';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import { hashCsrf, newCsrfToken, csrfCookieHeader } from '@/oauth/csrf';
import { createSessionToken, sessionCookieHeader } from '@/oauth/sessions';
import { bytesToBase64Url } from '@/oauth/base64';
import type { Env } from '@/types/env';

describe('passkeys routes HTTP', () => {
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
      OAUTH_RETRY_KEY: 'h'.repeat(64),
      OAUTH_SESSION_SECRET: 'i'.repeat(64),
      APPS_CONFIG: DEMO_APPS_CONFIG,
      PASSKEYS_ENABLED: 'true',
      RP_ID: 'auth.example.com',
      RP_ORIGINS: 'https://auth.example.com',
      PASSKEY_USER_VERIFICATION: 'preferred',
      send_email: { send: async () => {} }
    };
  });

  async function seedAuthRequest(id = 'ar-pk'): Promise<{ csrf: string }> {
    const csrf = newCsrfToken();
    const csrfHash = await hashCsrf(csrf, id);
    const now = Date.now();
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients (client_id, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES ('c-pk', ?, 'none', '[]', '[]', ?)`
      )
      .run(JSON.stringify(['https://app.example.com/cb']), now);
    db.sqlite
      .prepare(
        `INSERT INTO auth_requests
          (id, client_id, app_id, redirect_uri, state, code_challenge, code_challenge_method, scope, resource, user_id, email, step, csrf_hash, created_at, expires_at)
         VALUES (?, 'c-pk', 'demo', 'https://app.example.com/cb', NULL, 'challengechallengechallengechallengechalleng', 'S256', 'read', 'https://api.example.com', NULL, NULL, 'login', ?, ?, ?)`
      )
      .run(id, csrfHash, now, now + 600_000);
    return { csrf };
  }

  it('starts and finishes discoverable login', async () => {
    const { csrf } = await seedAuthRequest();
    const start = await app.fetch(
      new Request(
        'http://localhost/passkeys/login/start?auth_request_id=ar-pk&email=u%40example.com',
        { headers: { Cookie: `__Host-oauth_csrf=${csrf}` } }
      ),
      env
    );
    expect(start.status).toBe(200);
    const started = (await start.json()) as { challenge_id: string; options: { allowCredentials: unknown[] } };
    expect(started.options.allowCredentials).toEqual([]);

    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('route-cred', 'user-pk', 'demo', ?, 0, NULL, NULL, 0, 'x', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([1, 2, 3])), Date.now());

    const finish = await app.fetch(
      new Request('http://localhost/passkeys/login/finish', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: JSON.stringify({
          challenge_id: started.challenge_id,
          auth_request_id: 'ar-pk',
          csrf,
          response: { id: 'route-cred' }
        })
      }),
      env
    );
    expect(finish.status).toBe(200);
  });

  it('lists passkeys and manages register/rename/delete with CSRF+Origin', async () => {
    const csrf = newCsrfToken();
    const { token, sessionId } = await createSessionToken(
      { userId: 'user-pk', email: 'u@example.com', appId: 'demo' },
      env.OAUTH_SESSION_SECRET!
    );
    // Management auth expects csrf === cookie and hash(csrf, sessionId)
    const cookie = [
      csrfCookieHeader(csrf).split(';')[0],
      sessionCookieHeader('demo', token).split(';')[0]
    ].join('; ');

    // Ensure hash binding works: requireManagementAuth uses hashCsrf(cookie, sessionId)
    expect(await hashCsrf(csrf, sessionId)).toBeTruthy();

    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('list-cred', 'user-pk', 'demo', ?, 0, NULL, NULL, 0, 'Old', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([9])), Date.now());

    const page = await app.fetch(
      new Request('http://localhost/passkeys?app_id=demo', { headers: { Cookie: cookie } }),
      env
    );
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('Passkeys');

    const regStart = await app.fetch(
      new Request('http://localhost/passkeys/register/start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({ app_id: 'demo', csrf })
      }),
      env
    );
    expect(regStart.status).toBe(200);
    const reg = (await regStart.json()) as { challenge_id: string };

    const regFinish = await app.fetch(
      new Request('http://localhost/passkeys/register/finish', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({
          app_id: 'demo',
          csrf,
          challenge_id: reg.challenge_id,
          response: { id: 'route-cred' },
          friendly_name: 'Phone'
        })
      }),
      env
    );
    expect(regFinish.status).toBe(200);

    const rename = await app.fetch(
      new Request('http://localhost/passkeys/rename', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({
          app_id: 'demo',
          csrf,
          credential_id: 'list-cred',
          friendly_name: 'New name'
        })
      }),
      env
    );
    expect(rename.status).toBe(200);

    const del = await app.fetch(
      new Request('http://localhost/passkeys/delete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({ app_id: 'demo', csrf, credential_id: 'list-cred' })
      }),
      env
    );
    expect(del.status).toBe(200);

    // HTML form delete
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('form-cred', 'user-pk', 'demo', ?, 0, NULL, NULL, 0, 'F', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([8])), Date.now());

    const formDel = await app.fetch(
      new Request('http://localhost/passkeys/delete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: new URLSearchParams({
          app_id: 'demo',
          credential_id: 'form-cred',
          csrf
        }),
        redirect: 'manual'
      }),
      env
    );
    expect([303, 302]).toContain(formDel.status);
  });
});
