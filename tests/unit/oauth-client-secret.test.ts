import { beforeEach, describe, expect, it, vi } from 'vitest';
import app from '@/index';
import { sha256Hex } from '@/oauth/base64';
import { DEVICE_GRANT } from '@/oauth/device';
import { computeS256Challenge } from '@/oauth/pkce';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { DEMO_APPS_CONFIG, generateTestSigningMaterial } from '../helpers/oauth-keys';
import type { Env } from '@/types/env';

// The body Gemini sends when a custom app is added by URL.
const ID = 'user_bound_custom-mcp-test';
const REDIRECTS = ['r', 'a'].flatMap((path) =>
  ['-sandbox', '-test', ''].map((h) => `https://oauth-redirect${h}.googleusercontent.com/${path}/${ID}`)
);
const REDIRECT = `https://oauth-redirect.googleusercontent.com/r/${ID}`;
const GEMINI = {
  client_name: 'Google',
  redirect_uris: REDIRECTS,
  response_types: ['code'],
  grant_types: ['authorization_code', 'refresh_token'],
  token_endpoint_auth_method: 'client_secret_post'
};
const VERIFIER = 'v'.repeat(43);

describe('clients with a secret (Gemini)', () => {
  let db: MemoryD1Database & D1Database;
  let env: Env;

  const register = async (body: Record<string, unknown> = GEMINI) => {
    const res = await app.fetch(
      new Request('http://localhost/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.1' },
        body: JSON.stringify(body)
      }),
      env
    );
    expect(res.status).toBe(201);
    return (await res.json()) as any;
  };
  const token = async (body: Record<string, string>, headers: Record<string, string> = {}) => {
    const res = await app.fetch(
      new Request('http://localhost/token', { method: 'POST', headers, body: new URLSearchParams(body) }),
      env
    );
    return { status: res.status, headers: res.headers, body: (await res.json()) as any };
  };
  /** Puts an approved authorization code in the database. */
  const approvedCode = async (clientId: string) => {
    const code = crypto.randomUUID();
    db.sqlite
      .prepare(
        `INSERT INTO auth_codes (code_hash, client_id, app_id, user_id, redirect_uri, scope, resource,
           code_challenge, created_at, expires_at)
         VALUES (?, ?, 'demo', 'user', ?, 'read', 'https://api.example.com', ?, ?, ?)`
      )
      .run(await sha256Hex(code), clientId, REDIRECT, await computeS256Challenge(VERIFIER), Date.now(), Date.now() + 60_000);
    return { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: VERIFIER };
  };
  const basic = (id: string, secret: string) => ({ Authorization: `Basic ${btoa(`${id}:${secret}`)}` });

  beforeEach(async () => {
    db = createTestAuthDb() as MemoryD1Database & D1Database;
    const { pkcs8 } = await generateTestSigningMaterial();
    env = {
      AUTH_DB: db,
      JWT_ISSUER: 'https://auth.example.com/',
      OAUTH_SIGNING_KEY: pkcs8,
      OAUTH_RETRY_KEY: '0123456789abcdef'.repeat(4),
      APPS_CONFIG: DEMO_APPS_CONFIG,
      send_email: { send: vi.fn() }
    } as unknown as Env;
  });

  it('registers all six redirects and stores only the hash of the secret', async () => {
    const client = await register();
    expect(client).toMatchObject({
      redirect_uris: REDIRECTS,
      token_endpoint_auth_method: 'client_secret_post',
      client_secret_expires_at: 0
    });
    const row = db.sqlite.prepare('SELECT * FROM oauth_clients').get() as any;
    expect(row.client_secret_hash).toBe(await sha256Hex(client.client_secret));
    expect(JSON.stringify(row)).not.toContain(client.client_secret);
  });

  it('opens the sign-in page for the registered redirect', async () => {
    const client = await register();
    const query = new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: REDIRECT,
      response_type: 'code',
      code_challenge: await computeS256Challenge(VERIFIER),
      code_challenge_method: 'S256',
      resource: 'https://api.example.com'
    });
    const res = await app.fetch(new Request(`http://localhost/authorize?${query}`), env);
    expect(res.status).toBe(200);
  });

  it('needs the secret for the code and for refreshes, without burning either', async () => {
    const { client_id, client_secret } = await register();
    const grant = await approvedCode(client_id);

    for (const wrong of [{ client_id }, { client_id, client_secret: 'wrong' }]) {
      const res = await token({ ...grant, ...(wrong as Record<string, string>) });
      expect([res.status, res.body.error]).toEqual([401, 'invalid_client']);
    }
    const first = await token({ ...grant, client_id, client_secret });
    expect(first.status).toBe(200);

    const refresh = { grant_type: 'refresh_token', refresh_token: first.body.refresh_token };
    expect((await token({ ...refresh, client_id })).status).toBe(401);
    expect((await token({ ...refresh, client_id, client_secret })).status).toBe(200);
  });

  it('accepts the secret in a Basic header', async () => {
    const { client_id, client_secret } = await register({
      ...GEMINI,
      token_endpoint_auth_method: 'client_secret_basic'
    });
    const grant = await approvedCode(client_id);

    const wrong = await token(grant, basic(client_id, 'wrong'));
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get('WWW-Authenticate')).toContain('Basic');
    expect((await token({ ...grant, client_id }, basic('other', client_secret))).status).toBe(401);
    expect((await token(grant, { Authorization: 'Basic %%%' })).status).toBe(400);
    expect((await token(grant, basic(client_id, client_secret))).status).toBe(200);
  });

  it('needs the secret to start and poll a device sign-in', async () => {
    const { client_id, client_secret } = await register({
      grant_types: [DEVICE_GRANT, 'refresh_token'],
      token_endpoint_auth_method: 'client_secret_basic'
    });
    const start = (body: Record<string, string>, headers: Record<string, string> = {}) =>
      app.fetch(
        new Request('http://localhost/device_authorization', {
          method: 'POST',
          headers,
          body: new URLSearchParams({ resource: 'https://api.example.com', ...body })
        }),
        env
      );
    expect((await start({ client_id })).status).toBe(401);
    const started = await start({}, basic(client_id, client_secret));
    expect(started.status).toBe(200);

    const { device_code } = (await started.json()) as { device_code: string };
    const poll = { grant_type: DEVICE_GRANT, device_code };
    expect((await token({ ...poll, client_id })).body.error).toBe('invalid_client');
    expect((await token(poll, basic(client_id, client_secret))).body.error).toBe('authorization_pending');
  });

  it('gives public clients no secret and asks them for none', async () => {
    const client = await register({ ...GEMINI, token_endpoint_auth_method: 'none' });
    expect(client).not.toHaveProperty('client_secret');
    const grant = await approvedCode(client.client_id);
    expect((await token({ ...grant, client_id: client.client_id })).status).toBe(200);
  });
});
