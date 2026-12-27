import { generateKeyPair, exportPKCS8, exportJWK, calculateJwkThumbprint, type JWK } from 'jose';

export async function generateTestSigningMaterial(): Promise<{
  pkcs8: string;
  publicJwk: JWK & { kid: string };
  kid: string;
}> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const pkcs8 = await exportPKCS8(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk, 'sha256');
  return { pkcs8, publicJwk: { ...publicJwk, kid } as JWK & { kid: string }, kid };
}

export const DEMO_APPS_CONFIG = JSON.stringify([
  {
    app_id: 'demo',
    resources: ['https://api.example.com'],
    default_resource: 'https://api.example.com',
    name: 'Demo App',
    accent_color: '#2563eb',
    support_email: 'support@example.com',
    from_email: 'noreply@example.com',
    email_subject_template: '{{otp}} is your {{app_name}} verification code',
    allowed_scopes: ['read', 'write'],
    default_scopes: ['read'],
    sso_mode: 'isolated',
    logo_svg: '<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48"><rect width="48" height="48" fill="#2563eb"/></svg>'
  },
  {
    app_id: 'other',
    resources: ['https://other.example.com/v1', 'https://other.example.com/v2'],
    name: 'Other App',
    accent_color: '#16a34a',
    support_email: 'help@example.com',
    allowed_scopes: ['openid', 'profile'],
    default_scopes: ['openid'],
    sso_mode: 'isolated'
  }
]);
