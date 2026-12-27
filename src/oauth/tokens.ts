/**
 * OAuth access tokens — ES256 (P-256), typ: at+jwt.
 */

import { SignJWT } from 'jose';
import { Env } from '../types/env';
import { loadSigningKey } from './jwks';
import { randomBase64Url } from './base64';

export interface AccessTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  scope: string;
  client_id: string;
  iat: number;
  exp: number;
  jti: string;
}

export interface CreateAccessTokenInput {
  sub: string; // SHA-256 hex of lowercased email
  resource: string; // canonical aud
  scope: string;
  clientId: string;
  expiresInSeconds?: number; // default 600 (10 min)
}

const DEFAULT_ACCESS_TTL = 600;

export async function createAccessToken(
  env: Env,
  input: CreateAccessTokenInput
): Promise<{ token: string; claims: AccessTokenClaims; expiresIn: number }> {
  const issuer = env.JWT_ISSUER; // verbatim, including trailing slash form
  if (!issuer) {
    throw new Error('JWT_ISSUER not configured');
  }

  const { privateKey, kid } = await loadSigningKey(env);
  const now = Math.floor(Date.now() / 1000);
  const expiresIn = input.expiresInSeconds ?? DEFAULT_ACCESS_TTL;
  const exp = now + expiresIn;
  const jti = randomBase64Url(16);

  const claims: AccessTokenClaims = {
    iss: issuer,
    aud: input.resource,
    sub: input.sub,
    scope: input.scope,
    client_id: input.clientId,
    iat: now,
    exp,
    jti
  };

  // Omit email claim by default.
  const token = await new SignJWT({
    scope: claims.scope,
    client_id: claims.client_id
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid })
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setSubject(claims.sub)
    .setIssuedAt(claims.iat)
    .setExpirationTime(claims.exp)
    .setJti(claims.jti)
    .sign(privateKey);

  return { token, claims, expiresIn };
}
