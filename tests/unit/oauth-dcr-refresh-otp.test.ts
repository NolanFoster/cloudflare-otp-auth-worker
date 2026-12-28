import { describe, it, expect, beforeEach } from 'vitest';
import { createTestAuthDb, type MemoryD1Database } from '../helpers/memory-d1';
import { registerClient, cleanupUnusedClients } from '@/oauth/dcr';
import {
  issueNewRefreshFamily,
  rotateRefreshToken,
  revokeFamily,
  hashRefreshToken
} from '@/oauth/refresh';
import { encryptSuccessor, decryptSuccessor } from '@/oauth/refresh-crypto';
import { storeOAuthOtp, verifyOAuthOtp } from '@/oauth/oauth-otp';

describe('DCR + refresh + oauth OTP', () => {
  let db: MemoryD1Database;
  const retryKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

  beforeEach(() => {
    db = createTestAuthDb();
  });

  it('registers public clients and rejects bad redirect_uris', async () => {
    const ok = await registerClient(
      db,
      {
        redirect_uris: ['https://app.example.com/cb'],
        token_endpoint_auth_method: 'none',
        client_name: 'Example'
      },
      { ip: '203.0.113.1', maxClients: 100, maxClientsPerIp: 10 }
    );
    expect(ok.ok).toBe(true);

    const bad = await registerClient(
      db,
      {
        redirect_uris: ['http://localhost:3000/cb'],
        token_endpoint_auth_method: 'none'
      },
      { ip: '203.0.113.1', maxClients: 100, maxClientsPerIp: 10 }
    );
    expect(bad.ok).toBe(false);
  });

  it('cleans unused clients with race-safe NOT EXISTS guards', async () => {
    const reg = await registerClient(
      db,
      { redirect_uris: ['https://app.example.com/cb'], token_endpoint_auth_method: 'none' },
      { ip: '203.0.113.2', maxClients: 100, maxClientsPerIp: 10 },
      Date.now() - 40 * 24 * 60 * 60 * 1000
    );
    expect(reg.ok).toBe(true);
    if (!reg.ok) {
      return;
    }
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients (client_id, redirect_uris, created_at) VALUES ('operator', '[]', 0)`
      )
      .run();
    // Force old created_at
    db.sqlite
      .prepare(`UPDATE oauth_clients SET created_at = ?, last_used_at = NULL WHERE client_id = ?`)
      .run(Date.now() - 40 * 24 * 60 * 60 * 1000, reg.client_id);

    const deleted = await cleanupUnusedClients(db, Date.now());
    expect(deleted).toBeGreaterThanOrEqual(1);
    const left = db.sqlite.prepare(`SELECT client_id FROM oauth_clients`).all();
    expect(left).toEqual([{ client_id: 'operator' }]);
  });

  it('cleans stale clients with revoked/expired children under foreign_keys=ON', async () => {
    expect(db.sqlite.pragma('foreign_keys', { simple: true })).toBe(1);

    const now = Date.now();
    const old = now - 40 * 24 * 60 * 60 * 1000;
    const clientId = 'stale-fk-client';

    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients
          (client_id, client_name, client_uri, logo_uri, redirect_uris, token_endpoint_auth_method,
           grant_types, response_types, created_at, last_used_at, created_ip_hash)
         VALUES (?, 'Stale', NULL, NULL, ?, 'none', '[]', '[]', ?, NULL, 'ip')`
      )
      .run(clientId, JSON.stringify(['https://app.example.com/cb']), old);

    db.sqlite
      .prepare(
        `INSERT INTO refresh_families
          (family_id, client_id, app_id, user_id, scope, resource, absolute_expires_at, created_at, revoked_at)
         VALUES ('fam-revoked', ?, 'demo', 'u1', 'read', 'https://api.example.com', ?, ?, ?)`
      )
      .run(clientId, now + 86400000, old, now - 1000);

    db.sqlite
      .prepare(
        `INSERT INTO refresh_tokens
          (token_hash, family_id, status, expires_at, created_at, rotated_at, successor_ciphertext, successor_iv)
         VALUES ('tok-revoked', 'fam-revoked', 'revoked', ?, ?, NULL, NULL, NULL)`
      )
      .run(now + 86400000, old);

    db.sqlite
      .prepare(
        `INSERT INTO auth_requests
          (id, client_id, app_id, redirect_uri, state, code_challenge, code_challenge_method,
           scope, resource, user_id, email, step, csrf_hash, created_at, expires_at)
         VALUES ('ar-expired', ?, 'demo', 'https://app.example.com/cb', NULL, 'chalchalchalchalchalchalchalchalchalchal',
           'S256', 'read', 'https://api.example.com', NULL, NULL, 'login', 'hash', ?, ?)`
      )
      .run(clientId, old, now - 1000);

    db.sqlite
      .prepare(
        `INSERT INTO auth_codes
          (code_hash, client_id, app_id, user_id, redirect_uri, scope, resource,
           code_challenge, code_challenge_method, issued_family_id, created_at, expires_at, used_at)
         VALUES ('code-expired', ?, 'demo', 'u1', 'https://app.example.com/cb', 'read',
           'https://api.example.com', 'chal', 'S256', NULL, ?, ?, NULL)`
      )
      .run(clientId, old, now - 1000);

    db.sqlite
      .prepare(
        `INSERT INTO consents (user_id, client_id, app_id, scope, granted_at)
         VALUES ('u1', ?, 'demo', 'read', ?)`
      )
      .run(clientId, old);

    const deleted = await cleanupUnusedClients(db, now);
    expect(deleted).toBeGreaterThanOrEqual(1);

    const gone = db.sqlite
      .prepare(`SELECT client_id FROM oauth_clients WHERE client_id = ?`)
      .get(clientId);
    expect(gone).toBeUndefined();

    // registerClient must succeed afterward (cleanup must not leave the DB wedged).
    const reg = await registerClient(
      db,
      {
        redirect_uris: ['https://app.example.com/cb'],
        token_endpoint_auth_method: 'none',
        client_name: 'After cleanup'
      },
      { ip: '203.0.113.9', maxClients: 100, maxClientsPerIp: 10 },
      now
    );
    expect(reg.ok).toBe(true);
  });

  it('rotates refresh tokens and serves loser-path successor within 30s', async () => {
    db.sqlite
      .prepare(
        `INSERT INTO oauth_clients
          (client_id, client_name, client_uri, logo_uri, redirect_uris, token_endpoint_auth_method,
           grant_types, response_types, created_at, last_used_at, created_ip_hash)
         VALUES ('c1', 't', NULL, NULL, '["https://app.example.com/cb"]', 'none',
           '["authorization_code","refresh_token"]', '["code"]', ?, NULL, NULL)`
      )
      .run(Date.now());

    const family = await issueNewRefreshFamily(db, {
      clientId: 'c1',
      appId: 'demo',
      userId: 'user1',
      scope: 'read',
      resource: 'https://api.example.com'
    });

    const first = await rotateRefreshToken(db, retryKey, family.refreshToken);
    expect(first.ok).toBe(true);
    if (!first.ok) {
      return;
    }

    // Replay old token within 30s → same successor
    const loser = await rotateRefreshToken(db, retryKey, family.refreshToken);
    expect(loser.ok).toBe(true);
    if (!loser.ok) {
      return;
    }
    expect(loser.refreshToken).toBe(first.refreshToken);

    // After family revoke, never return successor
    await revokeFamily(db, first.family.family_id);
    const afterRevoke = await rotateRefreshToken(db, retryKey, family.refreshToken);
    expect(afterRevoke.ok).toBe(false);
  });

  it('binds AES-GCM AAD to (token_hash, family_id)', async () => {
    const tokenHash = await hashRefreshToken('tok');
    const familyId = 'fam1';
    const enc = await encryptSuccessor(retryKey, tokenHash, familyId, 'successor-value');
    const ok = await decryptSuccessor(
      retryKey,
      tokenHash,
      familyId,
      enc.ciphertext,
      enc.iv
    );
    expect(ok).toBe('successor-value');
    const bad = await decryptSuccessor(
      retryKey,
      tokenHash,
      'other-family',
      enc.ciphertext,
      enc.iv
    );
    expect(bad).toBeNull();
  });

  it('enforces atomic OTP attempt cap and uniform failures', async () => {
    const sent = await storeOAuthOtp(db, 'demo', 'user@example.com');
    expect(sent.success).toBe(true);
    expect(sent.otp).toBeTruthy();

    for (let i = 0; i < 3; i++) {
      const fail = await verifyOAuthOtp(db, 'demo', 'user@example.com', '000000');
      expect(fail.success).toBe(false);
      expect(fail.message).toBe('Invalid or expired code');
    }

    // After max attempts, record gone
    const row = db.sqlite
      .prepare(`SELECT * FROM oauth_otp WHERE app_id = ?`)
      .get('demo');
    expect(row).toBeUndefined();
  });

  it('verifies correct OTP with DELETE RETURNING', async () => {
    const sent = await storeOAuthOtp(db, 'demo', 'ok@example.com');
    const ok = await verifyOAuthOtp(db, 'demo', 'ok@example.com', sent.otp!);
    expect(ok.success).toBe(true);
    expect(ok.userId).toBeTruthy();
  });
});
