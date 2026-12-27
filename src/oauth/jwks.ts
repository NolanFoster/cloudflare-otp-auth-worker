/**
 * JWKS publishing + ES256 signing key helpers.
 */

import { exportJWK, importPKCS8, calculateJwkThumbprint, type JWK, type KeyLike } from 'jose';
import { Env } from '../types/env';

export interface PublicSigJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  kid: string;
  use: 'sig';
  alg: 'ES256';
}

export interface SigningKeyMaterial {
  privateKey: KeyLike;
  publicJwk: PublicSigJwk;
  kid: string;
}

/** Module cache so JWKS + token issuance reuse one extractable CryptoKey. */
let signingKeyCache: { pem: string; material: SigningKeyMaterial } | null = null;

/** Test helper — clear the signing-key cache between cases. */
export function clearSigningKeyCache(): void {
  signingKeyCache = null;
}

function asPublicJwk(jwk: JWK, kid: string): PublicSigJwk {
  return {
    kty: jwk.kty!,
    crv: jwk.crv,
    x: jwk.x,
    y: jwk.y,
    kid,
    use: 'sig',
    alg: 'ES256'
  };
}

/**
 * Load the current signing key from OAUTH_SIGNING_KEY (PKCS#8 PEM).
 *
 * Under Web Crypto (Cloudflare Workers), jose defaults `extractable: false`,
 * which makes the subsequent `exportJWK` throw. Always import extractable so
 * we can derive the public JWK components for JWKS.
 */
export async function loadSigningKey(env: Env): Promise<SigningKeyMaterial> {
  const pem = env.OAUTH_SIGNING_KEY?.trim();
  if (!pem) {
    throw new Error('OAUTH_SIGNING_KEY not configured');
  }

  if (signingKeyCache?.pem === pem) {
    return signingKeyCache.material;
  }

  const privateKey = await importPKCS8(pem, 'ES256', { extractable: true });
  const fullJwk = await exportJWK(privateKey);
  // Derive public components only — never publish `d`.
  const publicOnly: JWK = {
    kty: fullJwk.kty,
    crv: fullJwk.crv,
    x: fullJwk.x,
    y: fullJwk.y
  };

  let kid = env.OAUTH_SIGNING_KID?.trim();
  if (!kid) {
    kid = await calculateJwkThumbprint(publicOnly, 'sha256');
  }

  const material: SigningKeyMaterial = {
    privateKey,
    publicJwk: asPublicJwk(publicOnly, kid),
    kid
  };
  signingKeyCache = { pem, material };
  return material;
}

/**
 * Collect all public JWKs: current signing key + OAUTH_EXTRA_PUBLIC_JWKS + OAUTH_NEXT_PUBLIC_JWK.
 */
export async function collectPublicJwks(env: Env): Promise<PublicSigJwk[]> {
  const keys: PublicSigJwk[] = [];
  const seen = new Set<string>();

  const add = (jwk: PublicSigJwk) => {
    if (!jwk.kid || seen.has(jwk.kid)) {
      return;
    }
    seen.add(jwk.kid);
    keys.push({
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      kid: jwk.kid,
      use: 'sig',
      alg: 'ES256'
    });
  };

  if (env.OAUTH_SIGNING_KEY?.trim()) {
    const current = await loadSigningKey(env);
    add(current.publicJwk);
  }

  if (env.OAUTH_NEXT_PUBLIC_JWK?.trim()) {
    try {
      const next = JSON.parse(env.OAUTH_NEXT_PUBLIC_JWK) as JWK & { kid?: string };
      const kid =
        next.kid ||
        (await calculateJwkThumbprint(
          { kty: next.kty, crv: next.crv, x: next.x, y: next.y },
          'sha256'
        ));
      add(
        asPublicJwk(
          { kty: next.kty, crv: next.crv, x: next.x, y: next.y },
          kid
        )
      );
    } catch (err) {
      console.error('Failed to parse OAUTH_NEXT_PUBLIC_JWK', err);
    }
  }

  if (env.OAUTH_EXTRA_PUBLIC_JWKS?.trim()) {
    try {
      const extras = JSON.parse(env.OAUTH_EXTRA_PUBLIC_JWKS) as Array<JWK & { kid?: string }>;
      if (!Array.isArray(extras)) {
        throw new Error('OAUTH_EXTRA_PUBLIC_JWKS must be a JSON array');
      }
      for (const item of extras) {
        const kid =
          item.kid ||
          (await calculateJwkThumbprint(
            { kty: item.kty, crv: item.crv, x: item.x, y: item.y },
            'sha256'
          ));
        add(
          asPublicJwk(
            { kty: item.kty, crv: item.crv, x: item.x, y: item.y },
            kid
          )
        );
      }
    } catch (err) {
      console.error('Failed to parse OAUTH_EXTRA_PUBLIC_JWKS', err);
    }
  }

  return keys;
}

export function jwksResponse(keys: PublicSigJwk[]): Response {
  return new Response(JSON.stringify({ keys }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=300'
    }
  });
}
