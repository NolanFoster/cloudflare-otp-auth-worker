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
    // Force old created_at
    db.sqlite
      .prepare(`UPDATE oauth_clients SET created_at = ?, last_used_at = NULL WHERE client_id = ?`)
      .run(Date.now() - 40 * 24 * 60 * 60 * 1000, reg.client_id);

    const deleted = await cleanupUnusedClients(db, Date.now());
    expect(deleted).toBeGreaterThanOrEqual(1);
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
