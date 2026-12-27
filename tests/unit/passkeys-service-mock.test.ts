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
        id: 'new-cred-id',
        publicKey: new Uint8Array([1, 2, 3, 4]),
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
    authenticationInfo: {
      newCounter: 2,
      credentialID: 'cred-ok'
    }
  }))
}));

import {
  beginRegistration,
  finishRegistration,
  beginLogin,
  finishLogin,
  listCredentials,
  renameCredential,
  deleteCredential,
  storeChallenge
} from '@/passkeys/service';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import type { Env } from '@/types/env';
import { bytesToBase64Url } from '@/oauth/base64';

describe('passkeys service with mocked webauthn', () => {
  let db: MemoryD1Database;
  let env: Env;

  beforeEach(() => {
    db = createTestAuthDb();
    env = {
      OTP_KV: {} as KVNamespace,
      AUTH_DB: db,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com',
      APP_NAME: 'Demo',
      PASSKEYS_ENABLED: 'true',
      RP_ID: 'auth.example.com',
      RP_ORIGINS: 'https://auth.example.com',
      PASSKEY_USER_VERIFICATION: 'required',
      send_email: { send: async () => {} }
    };
  });

  it('registers, lists, renames, deletes credentials', async () => {
    const started = await beginRegistration(env, {
      userId: 'user-1',
      userName: 'u@example.com',
      appId: 'demo'
    });
    expect(started.challengeId).toBeTruthy();

    const finished = await finishRegistration(env, {
      challengeId: started.challengeId,
      response: { id: 'new-cred-id' },
      expectedOrigin: 'https://auth.example.com',
      friendlyName: 'Laptop'
    });
    expect(finished.ok).toBe(true);

    const badOrigin = await finishRegistration(env, {
      challengeId: 'x',
      response: {},
      expectedOrigin: 'https://evil.example.com'
    });
    expect(badOrigin.ok).toBe(false);

    const list = await listCredentials(db, 'user-1', 'demo');
    expect(list.length).toBe(1);
    expect(await renameCredential(db, 'user-1', 'new-cred-id', 'Renamed')).toBe(true);
    expect(await deleteCredential(db, 'user-1', 'new-cred-id')).toBe(true);
  });

  it('completes login and rejects regression / flagged credentials', async () => {
    const login = await beginLogin(env, {
      appId: 'demo',
      authRequestId: 'ar-1',
      email: 'u@example.com'
    });

    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('cred-ok', 'user-1', 'demo', ?, 1, NULL, NULL, 0, 'x', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([1, 2, 3])), Date.now());

    const ok = await finishLogin(env, {
      challengeId: login.challengeId,
      response: { id: 'cred-ok' },
      expectedOrigin: 'https://auth.example.com',
      authRequestId: 'ar-1'
    });
    expect(ok.ok).toBe(true);

    // Flagged credential
    const chal2 = await storeChallenge(db, {
      challenge: 'c2',
      purpose: 'login',
      appId: 'demo',
      authRequestId: 'ar-2'
    });
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('cred-flag', 'user-1', 'demo', ?, 5, NULL, NULL, 0, 'x', ?, NULL, ?)`
      )
      .run(bytesToBase64Url(new Uint8Array([9])), Date.now(), Date.now());

    const flagged = await finishLogin(env, {
      challengeId: chal2,
      response: { id: 'cred-flag' },
      expectedOrigin: 'https://auth.example.com',
      authRequestId: 'ar-2'
    });
    expect(flagged.ok).toBe(false);
  });

  it('rejects sign-count regression and flags credential', async () => {
    const { verifyAuthenticationResponse } = await import('@simplewebauthn/server');
    vi.mocked(verifyAuthenticationResponse).mockResolvedValueOnce({
      verified: true,
      authenticationInfo: {
        newCounter: 1,
        credentialID: new Uint8Array(),
        credentialDeviceType: 'singleDevice',
        credentialBackedUp: false,
        origin: 'https://auth.example.com',
        rpID: 'auth.example.com'
      }
    } as never);

    const chal = await storeChallenge(db, {
      challenge: 'c3',
      purpose: 'login',
      appId: 'demo',
      authRequestId: 'ar-3'
    });
    db.sqlite
      .prepare(
        `INSERT INTO webauthn_credentials
          (credential_id, user_id, app_id, public_key, counter, transports, device_type, backed_up, friendly_name, created_at, last_used_at, flagged_at)
         VALUES ('cred-reg', 'user-1', 'demo', ?, 5, NULL, NULL, 0, 'x', ?, NULL, NULL)`
      )
      .run(bytesToBase64Url(new Uint8Array([1])), Date.now());

    const result = await finishLogin(env, {
      challengeId: chal,
      response: { id: 'cred-reg' },
      expectedOrigin: 'https://auth.example.com',
      authRequestId: 'ar-3'
    });
    expect(result.ok).toBe(false);
    const row = db.sqlite
      .prepare(`SELECT flagged_at FROM webauthn_credentials WHERE credential_id = ?`)
      .get('cred-reg') as { flagged_at: number | null };
    expect(row.flagged_at).not.toBeNull();
  });
});
