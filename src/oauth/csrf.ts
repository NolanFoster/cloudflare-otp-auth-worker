/**
 * Constant-time CSRF bound to __Host- CSRF cookie AND auth_request_id.
 */

import { randomBase64Url, sha256Hex } from './base64';
import { timingSafeEqual } from '../utils/crypto';

export const CSRF_COOKIE = '__Host-oauth_csrf';

export function newCsrfToken(): string {
  return randomBase64Url(32);
}

export async function hashCsrf(token: string, authRequestId: string): Promise<string> {
  return sha256Hex(`${token}:${authRequestId}`);
}

export async function verifyCsrf(
  token: string | undefined | null,
  authRequestId: string,
  expectedHash: string
): Promise<boolean> {
  if (!token || !expectedHash) {
    return false;
  }
  const computed = await hashCsrf(token, authRequestId);
  return timingSafeEqual(computed, expectedHash);
}

export function csrfCookieHeader(token: string, maxAgeSeconds = 600): string {
  return `${CSRF_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

export function clearCsrfCookieHeader(): string {
  return `${CSRF_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

export function readCookie(cookieHeader: string | null | undefined, name: string): string | undefined {
  if (!cookieHeader) {
    return undefined;
  }
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) {
      continue;
    }
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === name) {
      return v;
    }
  }
  return undefined;
}
