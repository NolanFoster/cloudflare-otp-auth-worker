import { describe, it, expect, beforeEach, vi } from 'vitest';
import app from '@/index';
import { runScheduledCleanup } from '@/oauth/cleanup';
import { redirectWithError, redirectWithCode, oauthJsonError } from '@/oauth/errors';
import { clearStaleRetryCiphertexts, issueNewRefreshFamily, rotateRefreshToken } from '@/oauth/refresh';
import { parseAppsConfig, parseVerifiedFromEmails, parseLogoHosts } from '@/oauth/apps';
import {
  createSessionToken,
  verifySessionToken,
  sessionCookieName,
  readSessionCookie,
  sessionSecret
} from '@/oauth/sessions';
import { clearCsrfCookieHeader, readCookie, csrfCookieHeader } from '@/oauth/csrf';
import { collectPublicJwks, jwksResponse } from '@/oauth/jwks';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import { computeS256Challenge } from '@/oauth/pkce';
import type { Env } from '@/types/env';
import type { Context } from 'hono';

describe('coverage boosters', () => {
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
      OAUTH_SIGNING_KID: material.kid,
      OAUTH_RETRY_KEY: 'f'.repeat(64),
      OAUTH_SESSION_SECRET: 'g'.repeat(64),
      OAUTH_EXTRA_PUBLIC_JWKS: 'not-json',
      OAUTH_NEXT_PUBLIC_JWK: '{bad',
      APPS_CONFIG: DEMO_APPS_CONFIG,
      LOGO_HOSTS: 'cdn.example.com',
      VERIFIED_FROM_EMAILS: 'noreply@example.com',
      DCR_MAX_CLIENTS: '2',
      DCR_MAX_CLIENTS_PER_IP: '2',
      PASSKEYS_ENABLED: 'false',
      FROM_EMAIL: 'noreply@example.com',
      send_email: { send: vi.fn().mockResolvedValue(undefined) }
    };
  });

  it('runs scheduled cleanup and clears retry ciphertexts', async () => {
    const now = Date.now();
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients (client_id, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES ('c-clean', '[]', 'none', '[]', '[]', ?)`
      )
      .run(now - 40 * 24 * 60 * 60 * 1000);
    db.sqlite
      .prepare(
        `INSERT INTO auth_requests
          (id, client_id, app_id, redirect_uri, state, code_challenge, code_challenge_method, scope, resource, step, csrf_hash, created_at, expires_at)
         VALUES ('ar-exp', 'c-clean', 'demo', 'https://app.example.com/cb', NULL, 'x', 'S256', 'read', 'https://api.example.com', 'login', 'h', ?, ?)`
      )
      .run(now - 10000, now - 1000);
    db.sqlite
      .prepare(
        `INSERT INTO oauth_otp (app_id, email_hash, otp_hash, salt, attempts, created_at, expires_at, last_sent_at)
         VALUES ('demo', 'eh', 'oh', 's', 0, ?, ?, ?)`
      )
      .run(now - 10000, now - 1, now - 10000);
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_challenges (challenge_id, challenge, purpose, created_at, expires_at)
         VALUES ('ch1', 'c', 'login', ?, ?)`
      )
      .run(now - 10000, now - 1);

    const result = await runScheduledCleanup(db, now);
    expect(result.authRequests).toBeGreaterThanOrEqual(1);
    expect(result.otp).toBeGreaterThanOrEqual(1);
    expect(result.challenges).toBeGreaterThanOrEqual(1);

    // seed rotated token with stale ciphertext (re-create client if cleanup removed it)
    db.sqlite
      .prepare(
        `INSERT OR IGNORE INTO oauth_clients (client_id, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES ('c-clean', '[]', 'none', '[]', '[]', ?)`
      )
      .run(now);
    db.sqlite
      .prepare(
        `INSERT INTO refresh_families (family_id, client_id, app_id, user_id, scope, resource, absolute_expires_at, created_at)
         VALUES ('fam-stale', 'c-clean', 'demo', 'u', 'read', 'https://api.example.com', ?, ?)`
      )
      .run(now + 1e12, now);
    db.sqlite
      .prepare(
        `INSERT INTO refresh_tokens (token_hash, family_id, status, expires_at, created_at, rotated_at, successor_ciphertext, successor_iv)
         VALUES ('th1', 'fam-stale', 'rotated', ?, ?, ?, 'ct', 'iv')`
      )
      .run(now + 10000, now, now - 60_000);
    const cleared = await clearStaleRetryCiphertexts(db, now);
    expect(cleared).toBeGreaterThanOrEqual(1);

    await app.fetch(
      // invoke scheduled via exported default
      new Request('http://localhost/health'),
      env
    );
    const mod = await import('@/index');
    await mod.default.scheduled({} as ScheduledEvent, env, {} as ExecutionContext);
  });

  it('covers redirect helpers, csrf cookies, sessions, jwks parse errors', async () => {
    const err = redirectWithError('https://app.example.com/cb', {
      error: 'access_denied',
      error_description: 'nope',
      state: 's',
      iss: 'https://auth.example.com'
    });
    expect(err.status).toBe(302);
    expect(err.headers.get('Location')).toContain('access_denied');

    const ok = redirectWithCode('https://app.example.com/cb', {
      code: 'abc',
      state: 's',
      iss: 'https://auth.example.com'
    });
    expect(ok.headers.get('Location')).toContain('code=abc');

    const fakeCtx = {
      json: (body: unknown, status?: number) =>
        new Response(JSON.stringify(body), { status: status ?? 200 })
    } as unknown as Context;
    const jsonErr = oauthJsonError(fakeCtx, 400, 'invalid_request', 'x');
    expect(jsonErr.status).toBe(400);

    expect(clearCsrfCookieHeader()).toContain('Max-Age=0');
    expect(csrfCookieHeader('tok')).toContain('__Host-oauth_csrf=tok');
    expect(readCookie(null, 'x')).toBeUndefined();
    expect(readCookie('a=1; b=2', 'b')).toBe('2');
    expect(readCookie('novalue', 'x')).toBeUndefined();

    expect(sessionCookieName('demo', 'shared')).toBe('__Host-as_sess');
    expect(sessionCookieName('demo!', 'isolated')).toContain('__Host-as_sess_');
    expect(sessionSecret({})).toBe('');
    expect(sessionSecret({ JWT_SECRET: 'x' })).toBe('x');

    const { token } = await createSessionToken(
      { userId: 'u', email: 'e@example.com', appId: 'demo' },
      'secret'
    );
    expect(await verifySessionToken(token, 'secret', 'demo')).toBeTruthy();
    expect(await verifySessionToken(token, 'wrong')).toBeNull();
    expect(await verifySessionToken('bad', 'secret')).toBeNull();
    expect(await verifySessionToken(undefined, 'secret')).toBeNull();
    expect(readSessionCookie(`x=${token}`, 'demo')).toBeUndefined();

    const keys = await collectPublicJwks(env);
    expect(keys.length).toBeGreaterThanOrEqual(1);
    const res = jwksResponse(keys);
    expect(res.headers.get('Cache-Control')).toContain('max-age=300');
  });

  it('keeps the Grok callback in the browser, and only that one', () => {
    const go = (uri: string) =>
      new URL(
        redirectWithCode(uri, { code: 'c', state: 's', iss: 'https://auth.example' }).headers.get('Location')!
      ).searchParams;
    const grok = go('https://grok.com/connectors/callback?x=1');
    expect(grok.get('stay_in_browser')).toBe('true');
    expect([grok.get('code'), grok.get('state'), grok.get('x')]).toEqual(['c', 's', '1']);
    for (const other of ['https://claude.ai/cb', 'https://grok.com.example.org/cb', 'https://notgrok.com/cb']) {
      expect(go(other).has('stay_in_browser')).toBe(false);
    }
  });

  it('returns to Google by page, since a redirected form would be blocked', async () => {
    const google = 'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-1';
    const params = { state: 'a"b&c', iss: 'https://auth.example' };
    for (const [res, expected] of [
      [redirectWithCode(google, { code: 'c', ...params }), ['code', 'c']],
      [redirectWithError(google, { error: 'access_denied', ...params }), ['error', 'access_denied']]
    ] as const) {
      expect(res.status).toBe(200);
      expect(res.headers.has('Location')).toBe(false);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      const href = /content="0;url=([^"]+)"/.exec(await res.text())![1]!.replace(/&amp;/g, '&');
      const url = new URL(href);
      expect(url.origin + url.pathname).toBe(google);
      expect([url.searchParams.get(expected[0]), url.searchParams.get('state')]).toEqual([expected[1], 'a"b&c']);
    }
    for (const other of ['https://claude.ai/cb', 'https://oauth-redirect.googleusercontent.com.example.org/r/1']) {
      expect(redirectWithCode(other, { code: 'c', ...params }).status).toBe(302);
    }
  });

  it('covers apps parse edge cases and logo branding redirect', async () => {
    expect(parseAppsConfig(undefined).ok).toBe(true);
    expect(parseAppsConfig('not-json').ok).toBe(false);
    expect(parseAppsConfig('{}').ok).toBe(false);
    expect(parseLogoHosts(' a.com , b.com ')).toEqual(['a.com', 'b.com']);
    expect(parseVerifiedFromEmails('A@example.com, b@example.com').has('a@example.com')).toBe(
      true
    );

    const badAccent = parseAppsConfig(
      JSON.stringify([
        {
          app_id: 'x',
          resources: ['https://api.example.com'],
          name: 'X',
          accent_color: 'blue',
          support_email: 's@example.com',
          allowed_scopes: ['read'],
          default_scopes: ['read']
        }
      ])
    );
    expect(badAccent.ok).toBe(false);

    const withLogo = {
      ...JSON.parse(DEMO_APPS_CONFIG)[0],
      logo_url: 'https://cdn.example.com/logo.png',
      logo_svg: undefined
    };
    env.APPS_CONFIG = JSON.stringify([withLogo, JSON.parse(DEMO_APPS_CONFIG)[1]]);
    const logo = await app.fetch(new Request('http://localhost/branding/demo/logo'), env);
    expect(logo.status).toBe(302);

    const missing = await app.fetch(new Request('http://localhost/branding/nope/logo.svg'), env);
    expect(missing.status).toBe(404);
  });

  it('covers DCR caps and authorize error redirects', async () => {
    for (let i = 0; i < 2; i++) {
      const r = await app.fetch(
        new Request('http://localhost/register', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': '198.51.100.9'
          },
          body: JSON.stringify({
            redirect_uris: [`https://app.example.com/cb${i}`],
            token_endpoint_auth_method: 'none'
          })
        }),
        env
      );
      expect(r.status).toBe(201);
    }
    const capped = await app.fetch(
      new Request('http://localhost/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.9'
        },
        body: JSON.stringify({
          redirect_uris: ['https://app.example.com/cbx'],
          token_endpoint_auth_method: 'none'
        })
      }),
      env
    );
    expect([403, 503]).toContain(capped.status);

    const badJson = await app.fetch(
      new Request('http://localhost/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{bad'
      }),
      env
    );
    expect(badJson.status).toBe(400);

    // authorize with unknown resource
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients (client_id, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES ('c-auth', ?, 'none', '[]', '[]', ?)`
      )
      .run(JSON.stringify(['https://app.example.com/cb']), Date.now());

    const verifier = 'v'.repeat(43);
    const challenge = await computeS256Challenge(verifier);
    const url = new URL('http://localhost/authorize');
    url.searchParams.set('client_id', 'c-auth');
    url.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('resource', 'https://unknown.example.com');
    const auth = await app.fetch(new Request(url), env);
    expect(auth.status).toBe(302);

    const plain = new URL('http://localhost/authorize');
    plain.searchParams.set('client_id', 'c-auth');
    plain.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    plain.searchParams.set('response_type', 'code');
    plain.searchParams.set('code_challenge', challenge);
    plain.searchParams.set('code_challenge_method', 'plain');
    plain.searchParams.set('resource', 'https://api.example.com');
    const plainRes = await app.fetch(new Request(plain), env);
    expect(plainRes.status).toBe(302);

    const multi = new URL('http://localhost/authorize');
    multi.searchParams.set('client_id', 'c-auth');
    multi.searchParams.set('redirect_uri', 'https://app.example.com/cb');
    multi.searchParams.set('response_type', 'token');
    multi.searchParams.set('code_challenge', challenge);
    multi.searchParams.set('code_challenge_method', 'S256');
    multi.searchParams.set('resource', 'https://api.example.com');
    const multiRes = await app.fetch(new Request(multi), env);
    expect(multiRes.status).toBe(302);
  });

  it('covers refresh grant success and revoke access_token hint', async () => {
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients (client_id, redirect_uris, token_endpoint_auth_method, grant_types, response_types, created_at)
         VALUES ('c-ref', '["https://app.example.com/cb"]', 'none', '[]', '[]', ?)`
      )
      .run(Date.now());
    const issued = await issueNewRefreshFamily(db, {
      clientId: 'c-ref',
      appId: 'demo',
      userId: 'user-ref',
      scope: 'read',
      resource: 'https://api.example.com'
    });
    const refreshRes = await app.fetch(
      new Request('http://localhost/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          refresh_token: issued.refreshToken,
          client_id: 'c-ref'
        })
      }),
      env
    );
    expect(refreshRes.status).toBe(200);
    const body = (await refreshRes.json()) as { refresh_token: string };
    expect(body.refresh_token).toBeTruthy();

    // loser path within window
    const loser = await rotateRefreshToken(db, env.OAUTH_RETRY_KEY!, issued.refreshToken);
    expect(loser.ok).toBe(true);

    const revokeAccess = await app.fetch(
      new Request('http://localhost/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'x', token_type_hint: 'access_token' })
      }),
      env
    );
    expect(revokeAccess.status).toBe(200);

    const revokeMissing = await app.fetch(
      new Request('http://localhost/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({})
      }),
      env
    );
    expect(revokeMissing.status).toBe(400);

    const unsupported = await app.fetch(
      new Request('http://localhost/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'password' })
      }),
      env
    );
    expect(unsupported.status).toBe(400);
  });
});
