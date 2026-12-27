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
import { renderLoginPage, newNonce } from '@/oauth/ui';
import { parseAppsConfig } from '@/oauth/apps';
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

  async function sessionCookie(userId = 'user-pk'): Promise<{ cookie: string; csrf: string }> {
    const csrf = newCsrfToken();
    const { token } = await createSessionToken(
      { userId, email: 'u@example.com', appId: 'demo' },
      env.OAUTH_SESSION_SECRET!
    );
    const cookie = [
      csrfCookieHeader(csrf).split(';')[0],
      sessionCookieHeader('demo', token).split(';')[0]
    ].join('; ');
    return { cookie, csrf };
  }

  it('login HTML includes nonce-scoped passkey ceremony script', () => {
    const apps = parseAppsConfig(DEMO_APPS_CONFIG);
    expect(apps.ok).toBe(true);
    if (!apps.ok) {
      return;
    }
    const nonce = newNonce();
    const page = renderLoginPage({
      app: apps.apps[0]!,
      authRequestId: 'ar-login',
      csrfToken: 'csrf-token-value',
      nonce,
      passkeysEnabled: true
    });
    expect(page.html).toContain(`nonce="${nonce}"`);
    expect(page.html).toContain('id="passkey-login"');
    expect(page.html).toContain('navigator.credentials.get');
    expect(page.html).toContain('/passkeys/login/start');
    expect(page.html).toContain('/passkeys/login/finish');
    expect(page.html).toContain('/authorize/continue');
    expect(page.html).toContain('addEventListener');
    expect(page.html).not.toContain('onclick=');
    const headers = page.headers as Record<string, string>;
    expect(headers['Content-Security-Policy']).toContain(`script-src 'nonce-${nonce}'`);
  });

  it('starts and finishes discoverable login then continues to consent', async () => {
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
    const finished = (await finish.json()) as { success: boolean; continue_url: string };
    expect(finished.success).toBe(true);
    expect(finished.continue_url).toContain('/authorize/continue');

    const row = db.sqlite
      .prepare(`SELECT step, user_id FROM auth_requests WHERE id = ?`)
      .get('ar-pk') as { step: string; user_id: string };
    expect(row.step).toBe('consent');
    expect(row.user_id).toBe('user-pk');

    const cont = await app.fetch(
      new Request('http://localhost/authorize/continue?auth_request_id=ar-pk', {
        headers: { Cookie: `__Host-oauth_csrf=${csrf}` }
      }),
      env
    );
    expect(cont.status).toBe(200);
    const html = await cont.text();
    expect(html).toContain('Consent');
    expect(html).toContain('/authorize/consent');
  });

  it('lists passkeys with escaped names and enroll page ceremony script', async () => {
    const { cookie, csrf } = await sessionCookie();

    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('<img src=x onerror=alert(1)>', 'user-pk', 'demo', ?, 0, NULL, NULL, 0, '<script>evil</script>', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([9])), Date.now());

    const page = await app.fetch(
      new Request('http://localhost/passkeys?app_id=demo', { headers: { Cookie: cookie } }),
      env
    );
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('Passkeys');
    expect(html).toContain('/passkeys/enroll');
    expect(html).toContain('pk-delete');
    expect(html).toContain('pk-rename');
    expect(html).toContain("'/passkeys/delete'");
    expect(html).toContain("'/passkeys/rename'");
    expect(html).toContain(csrf);
    expect(html).not.toContain('<script>evil</script>');
    expect(html).toContain('&lt;script&gt;evil&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).toContain('addEventListener');
    expect(html).not.toContain('onclick=');

    const enroll = await app.fetch(
      new Request('http://localhost/passkeys/enroll?app_id=demo', { headers: { Cookie: cookie } }),
      env
    );
    expect(enroll.status).toBe(200);
    const enrollHtml = await enroll.text();
    expect(enrollHtml).toContain('navigator.credentials.create');
    expect(enrollHtml).toContain('/passkeys/register/start');
    expect(enrollHtml).toContain('/passkeys/register/finish');
    expect(enrollHtml).toContain('id="enroll-start"');
    expect(enrollHtml).toContain(csrf);
  });

  it('manages register/rename/delete with CSRF+Origin and rejects missing checks', async () => {
    const { cookie, csrf } = await sessionCookie();

    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('list-cred', 'user-pk', 'demo', ?, 0, NULL, NULL, 0, 'Old', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([9])), Date.now());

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

    // Missing Origin
    const noOrigin = await app.fetch(
      new Request('http://localhost/passkeys/delete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie
        },
        body: JSON.stringify({ app_id: 'demo', csrf, credential_id: 'list-cred' })
      }),
      env
    );
    expect(noOrigin.status).toBe(403);

    // Bad CSRF
    const badCsrf = await app.fetch(
      new Request('http://localhost/passkeys/rename', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://auth.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({
          app_id: 'demo',
          csrf: 'wrong',
          credential_id: 'list-cred',
          friendly_name: 'x'
        })
      }),
      env
    );
    expect(badCsrf.status).toBe(403);

    // Bad Origin
    const badOrigin = await app.fetch(
      new Request('http://localhost/passkeys/register/start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example.com',
          Cookie: cookie
        },
        body: JSON.stringify({ app_id: 'demo', csrf })
      }),
      env
    );
    expect(badOrigin.status).toBe(403);
  });
});
