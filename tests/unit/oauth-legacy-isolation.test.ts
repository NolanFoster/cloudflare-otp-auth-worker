import { describe, it, expect, vi, beforeEach } from 'vitest';
import { JWTService } from '@/services/jwt-service';
import { createAccessToken } from '@/oauth/tokens';
import { generateTestSigningMaterial } from '../helpers/oauth-keys';
import { createTestAuthDb } from '../helpers/memory-d1';
import { storeOAuthOtp } from '@/oauth/oauth-otp';
import { hashEmail } from '@/utils/crypto';
import app from '@/index';
import type { Env } from '@/types/env';

describe('legacy isolation', () => {
  let oauthEnv: Env;
  let legacyEnv: Env;

  beforeEach(async () => {
    const material = await generateTestSigningMaterial();
    const db = createTestAuthDb();
    oauthEnv = {
      OTP_KV: {
        get: vi.fn().mockResolvedValue(null),
        put: vi.fn(),
        delete: vi.fn()
      } as unknown as KVNamespace,
      AUTH_DB: db,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com',
      JWT_SECRET: 'test-secret-key-for-jwt-signing-32-chars-long',
      JWT_AUDIENCE: 'test-app',
      OAUTH_SIGNING_KEY: material.pkcs8,
      OAUTH_SIGNING_KID: material.kid,
      OAUTH_RETRY_KEY: 'a'.repeat(64),
      send_email: { send: vi.fn().mockResolvedValue(undefined) }
    };
    legacyEnv = oauthEnv;
  });

  it('rejects typ at+jwt on /auth/refresh and JWTService.verifyToken', async () => {
    const access = await createAccessToken(oauthEnv, {
      sub: 'sub1',
      resource: 'https://api.example.com',
      scope: 'read',
      clientId: 'c1'
    });

    const jwt = new JWTService(legacyEnv as Env & { JWT_SECRET: string; JWT_AUDIENCE: string });
    const verified = await jwt.verifyToken(access.token);
    expect(verified.success).toBe(false);

    const res = await app.fetch(
      new Request('http://localhost/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: access.token })
      }),
      legacyEnv
    );
    const body = (await res.json()) as { success: boolean };
    expect(res.status).toBe(400);
    expect(body.success).toBe(false);
  });

  it('rejects non-HS algorithms on legacy verify', async () => {
    const jwt = new JWTService(legacyEnv as Env & { JWT_SECRET: string; JWT_AUDIENCE: string });
    // Fabricate a header-only check with an ES256-looking compact JWT structure using access token
    const access = await createAccessToken(oauthEnv, {
      sub: 'sub1',
      resource: 'https://api.example.com',
      scope: 'read',
      clientId: 'c1'
    });
    const result = await jwt.verifyToken(access.token);
    expect(result.success).toBe(false);
  });

  it('GET /otp/status and DELETE /otp do not touch D1 oauth_otp', async () => {
    const db = oauthEnv.AUTH_DB!;
    await storeOAuthOtp(db, 'demo', 'iso@example.com');
    const emailHash = await hashEmail('iso@example.com');
    const sqlite = (oauthEnv.AUTH_DB as unknown as {
      sqlite: { prepare: (s: string) => { get: (...a: unknown[]) => { c: number } } };
    }).sqlite;
    const countBefore = sqlite
      .prepare(`SELECT COUNT(*) AS c FROM oauth_otp WHERE email_hash = ?`)
      .get(emailHash);
    expect(countBefore.c).toBe(1);

    await app.fetch(
      new Request('http://localhost/otp/status/iso@example.com'),
      oauthEnv
    );
    await app.fetch(
      new Request('http://localhost/otp/iso@example.com', { method: 'DELETE' }),
      oauthEnv
    );

    const countAfter = sqlite
      .prepare(`SELECT COUNT(*) AS c FROM oauth_otp WHERE email_hash = ?`)
      .get(emailHash);
    expect(countAfter.c).toBe(1);
  });
});
