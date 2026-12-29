/**
 * RFC 8414 Authorization Server Metadata (+ OIDC compatibility alias).
 */

import { Env } from '../types/env';
import { CLIENT_AUTH_METHODS } from './dcr';
import { DEVICE_GRANT } from './device';

/** Strip a single trailing slash for path joining; issuer claim keeps JWT_ISSUER verbatim. */
export function issuerOrigin(issuer: string): string {
  return issuer.replace(/\/$/, '');
}

export function buildAuthorizationServerMetadata(env: Env): Record<string, unknown> {
  const issuer = env.JWT_ISSUER;
  if (!issuer) {
    throw new Error('JWT_ISSUER not configured');
  }
  const base = issuerOrigin(issuer);

  return {
    issuer,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    device_authorization_endpoint: `${base}/device_authorization`,
    registration_endpoint: `${base}/register`,
    revocation_endpoint: `${base}/revoke`,
    jwks_uri: `${base}/.well-known/jwks.json`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token', DEVICE_GRANT],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    authorization_response_iss_parameter_supported: true
  };
}

/**
 * Same RFC 8414 document — NO fake OIDC-only fields.
 */
export function buildOpenIdConfiguration(env: Env): Record<string, unknown> {
  return buildAuthorizationServerMetadata(env);
}
