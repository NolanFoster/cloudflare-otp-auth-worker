import { describe, it, expect, beforeAll } from 'vitest';
import { buildAuthorizationServerMetadata, buildOpenIdConfiguration } from '@/oauth/discovery';
import { collectPublicJwks, loadSigningKey } from '@/oauth/jwks';
import { createAccessToken } from '@/oauth/tokens';
import { decodeProtectedHeader, jwtVerify, importJWK } from 'jose';
import { generateTestSigningMaterial } from '../helpers/oauth-keys';
import type { Env } from '@/types/env';

describe('discovery + JWKS + ES256 access tokens', () => {
  let env: Env;
  let kid: string;

  beforeAll(async () => {
    const material = await generateTestSigningMaterial();
    const next = await generateTestSigningMaterial();
    kid = material.kid;
    env = {
      OTP_KV: {} as KVNamespace,
      ENVIRONMENT: 'development',
      JWT_ISSUER: 'https://auth.example.com/',
      JWT_AUDIENCE: 'legacy',
      OAUTH_SIGNING_KEY: material.pkcs8,
      OAUTH_SIGNING_KID: material.kid,
      OAUTH_NEXT_PUBLIC_JWK: JSON.stringify(next.publicJwk),
      OAUTH_EXTRA_PUBLIC_JWKS: JSON.stringify([
        { ...material.publicJwk, kid: 'extra-prev' }
      ]),
      send_email: { send: async () => {} }
    };
  });

  it('RFC 8414 metadata uses JWT_ISSUER verbatim and required fields', () => {
    const doc = buildAuthorizationServerMetadata(env);
    expect(doc.issuer).toBe('https://auth.example.com/');
    expect(doc.authorization_endpoint).toBe('https://auth.example.com/authorize');
    expect(doc.token_endpoint).toBe('https://auth.example.com/token');
    expect(doc.registration_endpoint).toBe('https://auth.example.com/register');
    expect(doc.revocation_endpoint).toBe('https://auth.example.com/revoke');
    expect(doc.jwks_uri).toBe('https://auth.example.com/.well-known/jwks.json');
    expect(doc.response_types_supported).toEqual(['code']);
    expect(doc.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(doc.code_challenge_methods_supported).toEqual(['S256']);
    expect(doc.token_endpoint_auth_methods_supported).toEqual(['none']);
    expect(doc.authorization_response_iss_parameter_supported).toBe(true);
  });

  it('openid-configuration is identical and has no fake OIDC fields', () => {
    const a = buildAuthorizationServerMetadata(env);
    const b = buildOpenIdConfiguration(env);
    expect(b).toEqual(a);
    expect(b).not.toHaveProperty('id_token_signing_alg_values_supported');
    expect(b).not.toHaveProperty('userinfo_endpoint');
    expect(b).not.toHaveProperty('subject_types_supported');
    expect(JSON.stringify(b)).not.toContain('openid');
  });

  it('publishes current + next + extra public JWKs only', async () => {
    const keys = await collectPublicJwks(env);
    expect(keys.length).toBeGreaterThanOrEqual(2);
    for (const k of keys) {
      expect(k.use).toBe('sig');
      expect(k.alg).toBe('ES256');
      expect(k.kid).toBeTruthy();
      expect(k).not.toHaveProperty('d');
    }
    expect(keys.some((k) => k.kid === kid)).toBe(true);
    expect(keys.some((k) => k.kid === 'extra-prev')).toBe(true);
  });

  it('signs access tokens with typ at+jwt, ES256, kid, and omits email', async () => {
    const { token, claims } = await createAccessToken(env, {
      sub: 'abc123',
      resource: 'https://api.example.com',
      scope: 'read',
      clientId: 'client_1'
    });
    const header = decodeProtectedHeader(token);
    expect(header.alg).toBe('ES256');
    expect(header.typ).toBe('at+jwt');
    expect(header.kid).toBe(kid);
    expect(claims.iss).toBe('https://auth.example.com/');
    expect(claims.aud).toBe('https://api.example.com');
    expect(claims).not.toHaveProperty('email');

    const { publicJwk } = await loadSigningKey(env);
    const key = await importJWK(publicJwk, 'ES256');
    const verified = await jwtVerify(token, key, {
      issuer: 'https://auth.example.com/',
      audience: 'https://api.example.com'
    });
    expect(verified.payload.sub).toBe('abc123');
    expect(verified.payload.client_id).toBe('client_1');
  });
});
