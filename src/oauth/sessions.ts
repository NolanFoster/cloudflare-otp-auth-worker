/**
 * Browser sessions for the authorization server UI.
 * Default isolated mode: __Host-as_sess_{app_id}
 */

import { randomBase64Url, sha256Hex } from './base64';
import { readCookie } from './csrf';
import type { SsoMode } from './types';

const SHARED_COOKIE = '__Host-as_sess';

export function sessionCookieName(appId: string, mode: SsoMode = 'isolated'): string {
  if (mode === 'shared') {
    return SHARED_COOKIE;
  }
  // Sanitize app_id for cookie name (RFC-ish token chars)
  const safe = appId.replace(/[^A-Za-z0-9_-]/g, '_');
  return `__Host-as_sess_${safe}`;
}

export interface SessionPayload {
  sessionId: string;
  userId: string;
  email: string;
  appId: string;
  createdAt: number;
}

/** In-memory session store is not used; sessions are signed cookies with hashed id in D1 optionally.
 * For Phase 1 we use a compact HMAC-less opaque token stored as HttpOnly cookie value = sessionId,
 * and bind user to auth_request after login. Session cookie carries base64url(JSON).payload.sig
 * using OAUTH_SESSION_SECRET or OAUTH_RETRY_KEY material.
 */

export async function createSessionToken(
  payload: Omit<SessionPayload, 'sessionId' | 'createdAt'>,
  secret: string
): Promise<{ token: string; sessionId: string }> {
  const sessionId = randomBase64Url(24);
  const body: SessionPayload = {
    ...payload,
    sessionId,
    createdAt: Date.now()
  };
  const encoded = btoa(JSON.stringify(body))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const sig = await sha256Hex(`${encoded}.${secret}`);
  return { token: `${encoded}.${sig.slice(0, 32)}`, sessionId };
}

export async function verifySessionToken(
  token: string | undefined,
  secret: string,
  expectedAppId?: string
): Promise<SessionPayload | null> {
  if (!token) {
    return null;
  }
  const dot = token.lastIndexOf('.');
  if (dot <= 0) {
    return null;
  }
  const encoded = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = (await sha256Hex(`${encoded}.${secret}`)).slice(0, 32);
  if (sig.length !== expected.length) {
    return null;
  }
  let diff = 0;
  for (let i = 0; i < sig.length; i++) {
    diff |= sig.charCodeAt(i)! ^ expected.charCodeAt(i)!;
  }
  if (diff !== 0) {
    return null;
  }
  try {
    const padded = encoded.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((encoded.length + 3) % 4);
    const json = JSON.parse(atob(padded)) as SessionPayload;
    if (!json.sessionId || !json.userId || !json.email || !json.appId) {
      return null;
    }
    if (expectedAppId && json.appId !== expectedAppId) {
      return null;
    }
    // 12h session max
    if (Date.now() - json.createdAt > 12 * 60 * 60 * 1000) {
      return null;
    }
    return json;
  } catch {
    return null;
  }
}

export function sessionCookieHeader(
  appId: string,
  token: string,
  mode: SsoMode = 'isolated',
  maxAgeSeconds = 12 * 60 * 60
): string {
  const name = sessionCookieName(appId, mode);
  return `${name}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

export function readSessionCookie(
  cookieHeader: string | null | undefined,
  appId: string,
  mode: SsoMode = 'isolated'
): string | undefined {
  return readCookie(cookieHeader, sessionCookieName(appId, mode));
}

export function sessionSecret(env: { OAUTH_SESSION_SECRET?: string; OAUTH_RETRY_KEY?: string; JWT_SECRET?: string }): string {
  return (
    env.OAUTH_SESSION_SECRET?.trim() ||
    env.OAUTH_RETRY_KEY?.trim() ||
    env.JWT_SECRET?.trim() ||
    ''
  );
}
