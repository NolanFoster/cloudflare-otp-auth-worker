import { beforeEach, describe, expect, it, vi } from 'vitest';
import { decodeJwt } from 'jose';
import app from '@/index';
import { cleanupDeviceCodes, DEVICE_GRANT, newUserCode, pollDevice } from '@/oauth/device';
import { createSessionToken, sessionCookieHeader } from '@/oauth/sessions';
import { hashEmail, hashOTP } from '@/utils/crypto';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import type { Env } from '@/types/env';

const RESOURCE = 'https://api.example.com';

describe('device authorization (RFC 8628)', () => {
  let db: MemoryD1Database & D1Database;
  let env: Env;
  let clientId: string;
  let session: string;

  const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) =>
    app.fetch(
      new Request(`http://localhost${path}`, {
        method: 'POST',
        headers: { 'CF-Connecting-IP': '198.51.100.1', ...headers },
        body: new URLSearchParams(body)
      }),
      env
    );
  const register = async (body: Record<string, unknown>) => {
    const res = await app.fetch(
      new Request('http://localhost/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.1' },
        body: JSON.stringify(body)
      }),
      env
    );
    return { status: res.status, body: (await res.json()) as any };
  };
  const start = async (extra: Record<string, string> = {}) => {
    const res = await post('/device_authorization', { client_id: clientId, resource: RESOURCE, ...extra });
    return { status: res.status, body: (await res.json()) as any };
  };
  const poll = async (deviceCode: string, client = clientId) => {
    const res = await post('/token', { grant_type: DEVICE_GRANT, device_code: deviceCode, client_id: client });
    return { status: res.status, body: (await res.json()) as any };
  };
  /** Types the code while signed in, and returns the permission page. */
  const enter = async (userCode: string, cookie = session) => {
    const res = await post('/device', { user_code: userCode }, { Cookie: cookie });
    const html = await res.text();
    const csrf = /__Host-oauth_csrf=([^;]+)/.exec(res.headers.get('Set-Cookie') ?? '')?.[1] ?? '';
    const id = /name="auth_request_id" value="([^"]+)"/.exec(html)?.[1] ?? '';
    return { status: res.status, html, csrf, id };
  };
  const decide = async (p: { csrf: string; id: string }, fields: Record<string, string>) => {
    const res = await post(
      '/authorize/consent',
      { auth_request_id: p.id, csrf: p.csrf, ...fields },
      { Cookie: `__Host-oauth_csrf=${p.csrf}` }
    );
    return { status: res.status, html: await res.text(), location: res.headers.get('Location') };
  };
  const approve = { decision: 'approve', 'grant:read': '1' };
  const age = (ms: number) =>
    db.sqlite.prepare('UPDATE device_codes SET expires_at = expires_at - ?, last_polled_at = last_polled_at - ?').run(ms, ms);

  beforeEach(async () => {
    db = createTestAuthDb();
    const material = await generateTestSigningMaterial();
    env = {
      AUTH_DB: db,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com/',
      OAUTH_SIGNING_KEY: material.pkcs8,
      OAUTH_SIGNING_KID: material.kid,
      OAUTH_RETRY_KEY: 'b'.repeat(64),
      OAUTH_SESSION_SECRET: 'c'.repeat(64),
      APPS_CONFIG: DEMO_APPS_CONFIG,
      VERIFIED_FROM_EMAILS: 'noreply@example.com',
      FROM_EMAIL: 'noreply@example.com',
      PASSKEYS_ENABLED: 'false',
      send_email: { send: vi.fn().mockResolvedValue(undefined) }
    } as unknown as Env;
    clientId = (await register({ client_name: 'Agent <b>', grant_types: [DEVICE_GRANT, 'refresh_token'] })).body
      .client_id;
    const { token } = await createSessionToken({ userId: 'user-1', email: 'u@example.com', appId: 'demo' }, 'c'.repeat(64));
    session = sessionCookieHeader('demo', token, 'isolated').split(';')[0];
  });

  it('is advertised, and lets a client register without a redirect', async () => {
    const meta = (await (
      await app.fetch(new Request('http://localhost/.well-known/oauth-authorization-server'), env)
    ).json()) as any;
    expect(meta.device_authorization_endpoint).toBe('https://auth.example.com/device_authorization');
    expect(meta.grant_types_supported).toContain(DEVICE_GRANT);

    const only = await register({ grant_types: [DEVICE_GRANT] });
    expect(only.status).toBe(201);
    expect(only.body).toMatchObject({ redirect_uris: [], response_types: [], grant_types: ['refresh_token', DEVICE_GRANT] });
    const both = await register({ redirect_uris: ['https://a.example/cb'], grant_types: ['authorization_code', DEVICE_GRANT] });
    expect(both.body.grant_types).toEqual(['authorization_code', 'refresh_token', DEVICE_GRANT]);
    expect((await register({ grant_types: ['authorization_code', DEVICE_GRANT] })).status).toBe(400);
    expect((await register({})).status).toBe(400);
  });

  it('signs in by email, grants only what was ticked, and hands out tokens once', async () => {
    const started = await start({ scope: 'read write' });
    expect(started.body).toMatchObject({ verification_uri: 'https://auth.example.com/device', expires_in: 600, interval: 5 });
    const { device_code: code, user_code: userCode, verification_uri_complete: link } = started.body;
    expect(userCode).toMatch(/^[B-DF-HJ-NP-TV-XZ]{4}-[B-DF-HJ-NP-TV-XZ]{4}$/);
    expect((await poll(code)).body.error).toBe('authorization_pending');

    // The link fills the code in, but the person still has to continue.
    const entry = await (await app.fetch(new Request(link.replace('https://auth.example.com', 'http://localhost')), env)).text();
    expect(entry).toContain(`value="${userCode}"`);

    const login = await enter(userCode.toLowerCase().replace('-', ' '), '');
    expect(login.html).toContain('Continue with email');
    const step = (path: string, fields: Record<string, string>) =>
      post(path, { auth_request_id: login.id, csrf: login.csrf, ...fields }, { Cookie: `__Host-oauth_csrf=${login.csrf}` });
    await step('/authorize/login', { email: 'u@example.com' });
    const { hash, salt } = await hashOTP('424242');
    db.sqlite.prepare('UPDATE oauth_otp SET otp_hash = ?, salt = ?').run(hash, salt);
    const consent = await (await step('/authorize/otp', { otp: '424242' })).text();
    expect(consent).toContain(`<p class="code">${userCode}</p>`);
    expect(consent).toContain('Agent &lt;b&gt;');
    expect(consent).toContain('only if you started this');

    const none = await decide(login, { decision: 'approve' });
    expect(none.status).toBe(400);
    expect(none.html).toContain(userCode);
    const done = await decide(login, approve);
    expect(done).toMatchObject({ status: 200, location: null });
    expect(done.html).toContain('is connected');

    const tokens = await poll(code);
    expect(tokens.status).toBe(200);
    expect(tokens.body.scope).toBe('read');
    expect(decodeJwt(tokens.body.access_token)).toMatchObject({
      sub: await hashEmail('u@example.com'),
      aud: RESOURCE,
      scope: 'read'
    });
    const refresh = (t: string) => post('/token', { grant_type: 'refresh_token', refresh_token: t, client_id: clientId });
    const next = (await (await refresh(tokens.body.refresh_token)).json()) as any;
    expect(next.scope).toBe('read');

    // A second use may be theft: refuse it, and stop the tokens already issued.
    expect((await poll(code)).body.error).toBe('invalid_grant');
    expect((await refresh(next.refresh_token)).status).toBe(400);
  });

  it('tells the client when the user says no, and lets nobody change that', async () => {
    const { device_code: code, user_code: userCode } = (await start()).body;
    const page = await enter(userCode);
    const other = await enter(userCode);
    expect((await decide(page, { decision: 'deny' })).html).toContain('was not given access');
    expect((await poll(code)).body.error).toBe('access_denied');
    expect((await decide(other, approve)).status).toBe(400);
    expect((await poll(code)).body.error).toBe('access_denied');
    expect((await enter(userCode)).status).toBe(400);
  });

  it('does not claim an app was refused when it was already approved', async () => {
    const { device_code: code, user_code: userCode } = (await start()).body;
    const [page, other] = [await enter(userCode), await enter(userCode)];
    await decide(page, approve);
    const late = await decide(other, { decision: 'deny' });
    expect(late.status).toBe(400);
    expect(late.html).toContain('already used');
    expect(late.html).not.toContain('was not given access');
    expect((await poll(code)).status).toBe(200);
  });

  it('gives no working tokens when a code is collected twice at once', async () => {
    const live = () =>
      (db.sqlite.prepare('SELECT COUNT(*) AS c FROM refresh_families WHERE revoked_at IS NULL').get() as { c: number }).c;

    // The second request lands after the first claimed the code, before its tokens exist.
    const first = (await start()).body;
    await decide(await enter(first.user_code), approve);
    const prepare = db.prepare.bind(db);
    let second: Awaited<ReturnType<typeof pollDevice>> | undefined;
    vi.spyOn(db, 'prepare').mockImplementation((sql: string) => {
      const statement = prepare(sql);
      if (second || !sql.includes('INSERT INTO refresh_families')) return statement;
      const bind = statement.bind.bind(statement);
      statement.bind = (...args: unknown[]) => {
        const bound = bind(...args);
        const run = bound.run.bind(bound);
        bound.run = (async () => {
          second = await pollDevice(db, first.device_code, clientId);
          return run();
        }) as typeof bound.run;
        return bound;
      };
      return statement;
    });
    expect((await poll(first.device_code)).body.error).toBe('invalid_grant');
    expect(second).toMatchObject({ ok: false, error: 'invalid_grant' });
    expect(live()).toBe(0);
    vi.restoreAllMocks();

    // Both requests at the same moment.
    const next = (await start()).body;
    await decide(await enter(next.user_code), approve);
    await Promise.all([poll(next.device_code), poll(next.device_code)]);
    expect(live()).toBe(0);
  });

  it('expires codes, and slows down clients that poll too fast', async () => {
    const { device_code: code, user_code: userCode } = (await start()).body;
    expect((await poll(code)).body.error).toBe('authorization_pending');
    expect((await poll(code)).body.error).toBe('slow_down');
    age(5000);
    expect((await poll(code)).body.error).toBe('authorization_pending');

    const page = await enter(userCode);
    age(600_000);
    expect((await decide(page, approve)).html).toContain('expired');
    expect((await poll(code)).body.error).toBe('expired_token');
    expect((await enter(userCode)).status).toBe(400);
    expect(await cleanupDeviceCodes(db)).toBe(0);
    age(3_600_000);
    expect(await cleanupDeviceCodes(db)).toBe(1);
  });

  it('needs a client registered for it, a known resource, and the same client to collect', async () => {
    const browser = (await register({ redirect_uris: ['https://a.example/cb'] })).body.client_id;
    expect((await start({ client_id: browser })).body.error).toBe('unauthorized_client');
    expect((await start({ client_id: 'nope' })).body.error).toBe('invalid_client');
    expect((await start({ resource: 'https://other.example' })).body.error).toBe('invalid_target');
    expect((await start({ resource: '' })).status).toBe(400);

    const { device_code: code, user_code: userCode } = (await start()).body;
    await decide(await enter(userCode), approve);
    expect((await poll(code, browser)).body.error).toBe('invalid_grant');
    expect((await poll('wrong')).body.error).toBe('invalid_grant');
    expect((await poll(code)).status).toBe(200);
  });

  it('limits guessing and new codes per address', async () => {
    const { user_code: userCode } = (await start()).body;
    for (let i = 0; i < 10; i++) expect((await enter('BBBB-BBBB')).status).toBe(400);
    const blocked = await enter(userCode);
    expect(blocked.status).toBe(429);
    for (let i = 0; i < 9; i++) expect((await start()).status).toBe(200);
    expect((await start()).status).toBe(429);
  });

  it('refuses a decision without the matching CSRF cookie', async () => {
    const { device_code: code, user_code: userCode } = (await start()).body;
    const page = await enter(userCode);
    const res = await post('/authorize/consent', { auth_request_id: page.id, csrf: page.csrf, ...approve });
    expect(res.status).toBe(403);
    expect((await poll(code)).body.error).toBe('authorization_pending');
  });

  it('makes varied codes and escapes what was typed', async () => {
    expect(new Set(Array.from({ length: 200 }, newUserCode)).size).toBe(200);
    const res = await enter('"><script>');
    expect(res.html).not.toContain('"><script>');
  });
});
