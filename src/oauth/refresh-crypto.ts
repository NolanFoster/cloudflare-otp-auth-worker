/**
 * AES-GCM encryption for refresh-token successor retry ciphertexts.
 * AAD bound to (token_hash, family_id).
 */

import { base64UrlToBytes, bytesToBase64Url } from './base64';

async function importRetryKey(raw: string): Promise<CryptoKey> {
  // Accept hex (64 chars) or utf-8 secret; derive 256-bit key via SHA-256.
  let keyBytes: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    keyBytes = new Uint8Array(raw.match(/.{2}/g)!.map((h) => parseInt(h, 16)));
  } else {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
    keyBytes = new Uint8Array(digest);
  }
  return crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
}

function aadBytes(tokenHash: string, familyId: string): BufferSource {
  return new TextEncoder().encode(`${tokenHash}:${familyId}`);
}

export async function encryptSuccessor(
  retryKey: string,
  tokenHash: string,
  familyId: string,
  plaintext: string
): Promise<{ ciphertext: string; iv: string }> {
  const key = await importRetryKey(retryKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aadBytes(tokenHash, familyId) },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    ciphertext: bytesToBase64Url(new Uint8Array(ct)),
    iv: bytesToBase64Url(iv)
  };
}

export async function decryptSuccessor(
  retryKey: string,
  tokenHash: string,
  familyId: string,
  ciphertext: string,
  iv: string
): Promise<string | null> {
  try {
    const key = await importRetryKey(retryKey);
    const pt = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64UrlToBytes(iv) as BufferSource,
        additionalData: aadBytes(tokenHash, familyId)
      },
      key,
      base64UrlToBytes(ciphertext) as BufferSource
    );
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}
