/**
 * Shared OAuth config helpers from Env.
 */

import { Env } from '../types/env';
import {
  parseAppsConfig,
  parseLogoHosts,
  parseVerifiedFromEmails,
  type AppsParseResult
} from './apps';

export function requireAuthDb(env: Env): D1Database {
  if (!env.AUTH_DB) {
    throw new Error('AUTH_DB not configured');
  }
  return env.AUTH_DB;
}

export function clientIp(c: { req: { header: (n: string) => string | undefined } }): string {
  return (
    c.req.header('CF-Connecting-IP') ||
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown'
  );
}

export function loadApps(env: Env): AppsParseResult {
  return parseAppsConfig(env.APPS_CONFIG);
}

export function getLogoHosts(env: Env): string[] {
  return parseLogoHosts(env.LOGO_HOSTS);
}

export function getVerifiedFromEmails(env: Env): Set<string> {
  return parseVerifiedFromEmails(env.VERIFIED_FROM_EMAILS);
}

export function dcrMaxClients(env: Env): number {
  const n = Number(env.DCR_MAX_CLIENTS ?? '10000');
  return Number.isFinite(n) && n > 0 ? n : 10000;
}

export function dcrMaxClientsPerIp(env: Env): number {
  const n = Number(env.DCR_MAX_CLIENTS_PER_IP ?? '50');
  return Number.isFinite(n) && n > 0 ? n : 50;
}

export function passkeysEnabled(env: Env): boolean {
  return env.PASSKEYS_ENABLED?.trim().toLowerCase() === 'true';
}

export function passkeyUserVerification(
  env: Env
): 'required' | 'preferred' | 'discouraged' {
  const v = env.PASSKEY_USER_VERIFICATION?.trim().toLowerCase();
  if (v === 'preferred' || v === 'discouraged') {
    return v;
  }
  return 'required';
}

export function parseRpOrigins(env: Env): string[] {
  if (!env.RP_ORIGINS?.trim()) {
    return [];
  }
  return env.RP_ORIGINS.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}
