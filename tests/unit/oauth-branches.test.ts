import { describe, it, expect, beforeEach, vi } from 'vitest';
import app from '@/index';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import { computeS256Challenge } from '@/oauth/pkce';
import { hashCsrf, newCsrfToken } from '@/oauth/csrf';
import { storeOAuthOtp } from '@/oauth/oauth-otp';
import { hashEmail, hashOTP } from '@/utils/crypto';
import { sanitizeLogoSvg } from '@/oauth/svg';
import { normalizeResource, pickSingleResource } from '@/oauth/resource';
import { validateRedirectUri, redirectUriMatchesRegistered } from '@/oauth/redirect';
import { parseAppsConfig } from '@/oauth/apps';
import { buildAuthorizationServerMetadata } from '@/oauth/discovery';
import { loadSigningKey } from '@/oauth/jwks';
import { createAccessToken } from '@/oauth/tokens';
import type { Env } from '@/types/env';

describe('branch coverage sweeps', () => {
  let db: MemoryD1Database;
  let env: Env;
  let material: Awaited<ReturnType<typeof generateTestSigningMaterial>>;

  beforeEach(async () => {
    db = createTestAuthDb();
    material = await generateTestSigningMaterial();
    env = {
      OTP_KV: { get: vi.fn(), put: vi.fn(), delete: vi.fn() } as unknown as KVNamespace,
      AUTH_DB: db,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com/',
      JWT_SECRET: 'test-secret-key-for-jwt-signing-32-chars-long',
      JWT_AUDIENCE: 'test-app',
      OAUTH_SIGNING_KEY: material.pkcs8,
      OAUTH_RETRY_KEY: 'j'.repeat(64),
      OAUTH_SESSION_SECRET: 'k'.repeat(64),
      APPS_CONFIG: DEMO_APPS_CONFIG,
      LOGO_HOSTS: 'cdn.example.com',
      VERIFIED_FROM_EMAILS: 'noreply@example.com',
      FROM_EMAIL: 'noreply@example.com',
      PASSKEYS_ENABLED: 'true',
      RP_ID: 'auth.example.com',
      RP_ORIGINS: 'https://auth.example.com',
      send_email: { send: vi.fn().mockResolvedValue(undefined) }
    };
  });

  async function seedClient(id = 'c-br'): Promise<void> {
    db.sqlite
      .prepare(
        `INSERT OR REPLACE INTO oauth_clients (client_id, client_name, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES (?, 'Branch Client', ?, 'none', '[]', '[]', ?)`
      )
      .run(id, JSON.stringify(['https://app.example.com/cb', 'http://127.0.0.1:9/cb']), Date.now());
  }

  it('hits resource/redirect/apps edge branches', () => {
    expect(normalizeResource('').ok).toBe(false);
    expect(normalizeResource('ftp://x').ok).toBe(false);
    expect(normalizeResource('http://API.EXAMPLE.COM:80/path').ok).toBe(true);
    expect(pickSingleResource(undefined).ok).toBe(true);
    expect(pickSingleResource('').ok).toBe(true);
    expect(validateRedirectUri('').ok).toBe(false);
    expect(validateRedirectUri('data:text/html,x').ok).toBe(false);
    expect(validateRedirectUri('not a url').ok).toBe(false);
    expect(redirectUriMatchesRegistered('https://a.com/x', ['https://a.com/x'])).toBe(true);
    expect(redirectUriMatchesRegistered('%%%', ['https://a.com'])).toBe(false);
    expect(sanitizeLogoSvg('')).toBeNull();
    expect(sanitizeLogoSvg('nope')).toBeNull();
    expect(sanitizeLogoSvg('x'.repeat(60_000))).toBeNull();
    expect(parseAppsConfig('[]').ok).toBe(true);
    expect(
      parseAppsConfig(
        JSON.stringify([
          {
            app_id: 'dup',
            resources: ['https://api.example.com'],
            name: 'D',
            accent_color: '#000',
            support_email: 's@example.com',
            allowed_scopes: ['read'],
            default_scopes: ['write']
          }
        ])
      ).ok
    ).toBe(false);
  });

  it('authorize: bad client, bad redirect, missing challenge, default_resource via app_id', async () => {
    await seedClient();
    const challenge = await computeS256Challenge('v'.repeat(43));

    const unknownClient = new URL('http://localhost/authorize');
    unknownClient.searchParams.set('client_id', 'nope');
    unknownClient.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    unknownClient.searchParams.set('response_type', 'code');
    unknownClient.searchParams.set('code_challenge', challenge);
    unknownClient.searchParams.set('code_challenge_method', 'S256');
    unknownClient.searchParams.set('resource', 'https://api.example.com');
    expect((await app.fetch(new Request(unknownClient), env)).status).toBe(400);

    const badRedirect = new URL('http://localhost/authorize');
    badRedirect.searchParams.set('client_id', 'c-br');
    badRedirect.searchParams.set('redirect_uri', 'https://evil.example.com/cb');
    badRedirect.searchParams.set('response_type', 'code');
    badRedirect.searchParams.set('code_challenge', challenge);
    badRedirect.searchParams.set('code_challenge_method', 'S256');
    badRedirect.searchParams.set('resource', 'https://api.example.com');
    expect((await app.fetch(new Request(badRedirect), env)).status).toBe(400);

    const shortChallenge = new URL('http://localhost/authorize');
    shortChallenge.searchParams.set('client_id', 'c-br');
    shortChallenge.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    shortChallenge.searchParams.set('response_type', 'code');
    shortChallenge.searchParams.set('code_challenge', 'short');
    shortChallenge.searchParams.set('code_challenge_method', 'S256');
    shortChallenge.searchParams.set('resource', 'https://api.example.com');
    expect((await app.fetch(new Request(shortChallenge), env)).status).toBe(302);

    const viaApp = new URL('http://localhost/authorize');
    viaApp.searchParams.set('client_id', 'c-br');
    viaApp.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    viaApp.searchParams.set('response_type', 'code');
    viaApp.searchParams.set('code_challenge', challenge);
    viaApp.searchParams.set('code_challenge_method', 'S256');
    viaApp.searchParams.set('app_id', 'demo');
    const viaAppRes = await app.fetch(new Request(viaApp), env);
    expect(viaAppRes.status).toBe(200);

    const viaAppMulti = new URL('http://localhost/authorize');
    viaAppMulti.searchParams.set('client_id', 'c-br');
    viaAppMulti.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    viaAppMulti.searchParams.set('response_type', 'code');
    viaAppMulti.searchParams.set('code_challenge', challenge);
    viaAppMulti.searchParams.set('code_challenge_method', 'S256');
    viaAppMulti.searchParams.set('app_id', 'other');
    expect((await app.fetch(new Request(viaAppMulti), env)).status).toBe(302);

    const multiResource = new URL('http://localhost/authorize');
    multiResource.searchParams.set('client_id', 'c-br');
    multiResource.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    multiResource.searchParams.set('response_type', 'code');
    multiResource.searchParams.set('code_challenge', challenge);
    multiResource.searchParams.set('code_challenge_method', 'S256');
    multiResource.searchParams.append('resource', 'https://api.example.com');
    multiResource.searchParams.append('resource', 'https://other.example.com/v1');
    expect((await app.fetch(new Request(multiResource), env)).status).toBe(302);
  });

  it('authorize login/otp/consent deny + CSRF failures + passkey button', async () => {
    await seedClient();
    const challenge = await computeS256Challenge('v'.repeat(43));
    const url = new URL('http://localhost/authorize');
    url.searchParams.set('client_id', 'c-br');
    url.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('resource', 'https://api.example.com');
    url.searchParams.set('scope', 'read write');

    const page = await app.fetch(new Request(url), env);
    const html = await page.text();
    expect(html).toContain('Sign in with passkey');
    expect(html).toContain('id="passkey-login"');
    expect(html).toContain('navigator.credentials.get');
    expect(html).toContain('addEventListener');
    const csrf = /__Host-oauth_csrf=([^;]+)/.exec(page.headers.get('Set-Cookie') || '')?.[1]!;
    const authRequestId = /name="auth_request_id" value="([^"]+)"/.exec(html)?.[1]!;

    const badCsrf = await app.fetch(
      new Request('http://localhost/authorize/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf: 'wrong',
          email: 'a@example.com',
          action: 'otp'
        })
      }),
      env
    );
    expect(badCsrf.status).toBe(403);

    const badEmail = await app.fetch(
      new Request('http://localhost/authorize/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          email: 'not-an-email',
          action: 'otp'
        })
      }),
      env
    );
    expect(badEmail.status).toBe(400);

    const passkey = await app.fetch(
      new Request('http://localhost/authorize/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          email: 'a@example.com',
          action: 'passkey'
        })
      }),
      env
    );
    expect(passkey.status).toBe(200);
    const passkeyHtml = await passkey.text();
    expect(passkeyHtml).toContain('id="passkey-login"');
    expect(passkeyHtml).toContain('navigator.credentials.get');

    const otpPage = await app.fetch(
      new Request('http://localhost/authorize/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          email: 'ok@example.com',
          action: 'otp'
        })
      }),
      env
    );
    expect(otpPage.status).toBe(200);

    const resend = await app.fetch(
      new Request('http://localhost/authorize/otp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          action: 'resend'
        })
      }),
      env
    );
    expect(resend.status).toBe(200);

    const emailHash = await hashEmail('ok@example.com');
    const { hash, salt } = await hashOTP('111222');
    const now = Date.now();
    db.sqlite
      .prepare(
        `INSERT INTO oauth_otp (app_id, email_hash, otp_hash, salt, attempts, created_at, expires_at, last_sent_at)
         VALUES ('demo', ?, ?, ?, 0, ?, ?, ?)
         ON CONFLICT(app_id, email_hash) DO UPDATE SET otp_hash=excluded.otp_hash, salt=excluded.salt, attempts=0, expires_at=excluded.expires_at`
      )
      .run(emailHash, hash, salt, now, now + 300000, now);

    const verify = await app.fetch(
      new Request('http://localhost/authorize/otp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          otp: '111222'
        })
      }),
      env
    );
    expect(verify.status).toBe(200);

    const deny = await app.fetch(
      new Request('http://localhost/authorize/consent', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: `__Host-oauth_csrf=${csrf}`
        },
        body: new URLSearchParams({
          auth_request_id: authRequestId,
          csrf,
          decision: 'deny'
        }),
        redirect: 'manual'
      }),
      env
    );
    expect(deny.status).toBe(302);
    expect(deny.headers.get('Location')).toContain('access_denied');
  });

  it('branding forbidden host, discovery without issuer, token mismatches', async () => {
    env.APPS_CONFIG = JSON.stringify([
      {
        ...JSON.parse(DEMO_APPS_CONFIG)[0],
        logo_url: 'https://evil.example.com/x.png',
        logo_svg: undefined
      }
    ]);
    const forbidden = await app.fetch(new Request('http://localhost/branding/demo/logo'), env);
    expect(forbidden.status).toBe(403);

    expect(() => buildAuthorizationServerMetadata({ ...env, JWT_ISSUER: '' })).toThrow();
    await expect(createAccessToken({ ...env, JWT_ISSUER: '' }, {
      sub: 'x',
      resource: 'https://api.example.com',
      scope: 'read',
      clientId: 'c'
    })).rejects.toThrow();
    await expect(loadSigningKey({ ...env, OAUTH_SIGNING_KEY: undefined })).rejects.toThrow();

    const tokenMissing = await app.fetch(
      new Request('http://localhost/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'authorization_code' })
      }),
      env
    );
    expect(tokenMissing.status).toBe(400);

    const refreshMissing = await app.fetch(
      new Request('http://localhost/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'refresh_token' })
      }),
      env
    );
    expect(refreshMissing.status).toBe(400);

    // DCR invalid auth method + rate-ish path
    const secretClient = await app.fetch(
      new Request('http://localhost/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.50' },
        body: JSON.stringify({
          redirect_uris: ['https://app.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_basic'
        })
      }),
      env
    );
    expect(secretClient.status).toBe(400);

    const cooldown = await storeOAuthOtp(db, 'demo', 'cool@example.com');
    expect(cooldown.otp).toBeTruthy();
    const again = await storeOAuthOtp(db, 'demo', 'cool@example.com');
    expect(again.cooldown).toBe(true);
  });

  it('well-known and health with AUTH_DB', async () => {
    const jwks = await app.fetch(new Request('http://localhost/.well-known/jwks.json'), env);
    expect(jwks.status).toBe(200);
    const health = await app.fetch(new Request('http://localhost/health'), {
      ...env,
      OTP_KV: {
        put: vi.fn().mockResolvedValue(undefined),
        get: vi.fn().mockResolvedValue('ok'),
        delete: vi.fn()
      } as unknown as KVNamespace
    });
    expect([200, 503]).toContain(health.status);
  });
});
