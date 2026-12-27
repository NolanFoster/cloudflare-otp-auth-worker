/**
 * PKCE (RFC 7636) — S256 only.
 */

const BASE64URL_CHALLENGE = /^[A-Za-z0-9_-]{43,128}$/;
const VERIFIER_CHARS = /^[A-Za-z0-9\-._~]{43,128}$/;

export function isValidCodeChallenge(challenge: string): boolean {
  return typeof challenge === 'string' && BASE64URL_CHALLENGE.test(challenge);
}

export function isValidCodeVerifier(verifier: string): boolean {
  return typeof verifier === 'string' && VERIFIER_CHARS.test(verifier);
}

export function isAllowedCodeChallengeMethod(method: string | undefined | null): boolean {
  return method === 'S256';
}

export async function computeS256Challenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bufferToBase64Url(digest);
}

export async function verifyPkceS256(verifier: string, challenge: string): Promise<boolean> {
  if (!isValidCodeVerifier(verifier) || !isValidCodeChallenge(challenge)) {
    return false;
  }
  const computed = await computeS256Challenge(verifier);
  return timingSafeEqualStr(computed, challenge);
}

function bufferToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);
  let diff = aBytes.length ^ bBytes.length;
  const len = Math.max(aBytes.length, bBytes.length);
  for (let i = 0; i < len; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}
