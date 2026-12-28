/**
 * Per-app registry from APPS_CONFIG JSON.
 */

import { normalizeResource } from './resource';
import type { AppConfig, SsoMode } from './types';

const ACCENT_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const MAX_NAME = 100;

export type AppsParseResult =
  | { ok: true; apps: AppConfig[]; byId: Map<string, AppConfig>; byResource: Map<string, AppConfig> }
  | { ok: false; error: string };

export function parseAppsConfig(raw: string | undefined | null): AppsParseResult {
  if (!raw || !raw.trim()) {
    return { ok: true, apps: [], byId: new Map(), byResource: new Map() };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, error: 'APPS_CONFIG is not valid JSON' };
  }

  if (!Array.isArray(parsed)) {
    return { ok: false, error: 'APPS_CONFIG must be a JSON array' };
  }

  const apps: AppConfig[] = [];
  const byId = new Map<string, AppConfig>();
  const byResource = new Map<string, AppConfig>();

  for (const item of parsed) {
    const validated = validateAppConfig(item);
    if (!validated.ok) {
      return validated;
    }
    const app = validated.app;
    if (byId.has(app.app_id)) {
      return { ok: false, error: `duplicate app_id: ${app.app_id}` };
    }
    byId.set(app.app_id, app);
    for (const r of app.resources) {
      if (byResource.has(r)) {
        return { ok: false, error: `duplicate resource across apps: ${r}` };
      }
      byResource.set(r, app);
    }
    apps.push(app);
  }

  return { ok: true, apps, byId, byResource };
}

function validateAppConfig(
  item: unknown
): { ok: true; app: AppConfig } | { ok: false; error: string } {
  if (!item || typeof item !== 'object') {
    return { ok: false, error: 'each app must be an object' };
  }
  const o = item as Record<string, unknown>;

  if (typeof o.app_id !== 'string' || !o.app_id.trim()) {
    return { ok: false, error: 'app_id is required' };
  }
  if (typeof o.name !== 'string' || !o.name.trim() || o.name.length > MAX_NAME) {
    return { ok: false, error: `name required (≤ ${MAX_NAME} chars)` };
  }
  if (typeof o.accent_color !== 'string' || !ACCENT_RE.test(o.accent_color)) {
    return { ok: false, error: 'accent_color must be #RGB or #RRGGBB' };
  }
  if (typeof o.support_email !== 'string' || !o.support_email.includes('@')) {
    return { ok: false, error: 'support_email is required' };
  }
  if (!Array.isArray(o.resources) || o.resources.length < 1) {
    return { ok: false, error: 'resources must be a non-empty array' };
  }
  if (!Array.isArray(o.allowed_scopes) || o.allowed_scopes.length < 1) {
    return { ok: false, error: 'allowed_scopes must be a non-empty array' };
  }
  if (!Array.isArray(o.default_scopes) || o.default_scopes.length < 1) {
    return { ok: false, error: 'default_scopes must be a non-empty array' };
  }

  const resources: string[] = [];
  for (const r of o.resources) {
    if (typeof r !== 'string') {
      return { ok: false, error: 'resources must be strings' };
    }
    const n = normalizeResource(r);
    if (!n.ok) {
      return { ok: false, error: `invalid resource in app ${o.app_id}: ${n.description}` };
    }
    resources.push(n.resource);
  }

  let default_resource: string | undefined;
  if (o.default_resource != null) {
    if (resources.length !== 1) {
      return {
        ok: false,
        error: `default_resource is only allowed when resources.length === 1 (app ${o.app_id})`
      };
    }
    if (typeof o.default_resource !== 'string') {
      return { ok: false, error: 'default_resource must be a string' };
    }
    const n = normalizeResource(o.default_resource);
    if (!n.ok || n.resource !== resources[0]) {
      return { ok: false, error: 'default_resource must match the sole resource' };
    }
    default_resource = n.resource;
  } else if (resources.length === 1) {
    default_resource = resources[0];
  }

  const allowed_scopes = o.allowed_scopes.map(String);
  const default_scopes = o.default_scopes.map(String);
  for (const s of default_scopes) {
    if (!allowed_scopes.includes(s)) {
      return { ok: false, error: `default_scopes must be subset of allowed_scopes (${o.app_id})` };
    }
  }

  let sso_mode: SsoMode = 'isolated';
  if (o.sso_mode != null) {
    if (o.sso_mode !== 'isolated' && o.sso_mode !== 'shared') {
      return { ok: false, error: 'sso_mode must be isolated or shared' };
    }
    sso_mode = o.sso_mode;
  }

  const app: AppConfig = {
    app_id: o.app_id.trim(),
    resources,
    default_resource,
    name: o.name.trim(),
    accent_color: o.accent_color,
    support_email: String(o.support_email).trim(),
    allowed_scopes,
    default_scopes,
    sso_mode
  };

  if (o.scope_descriptions != null) {
    const d = o.scope_descriptions;
    if (
      typeof d !== 'object' ||
      Array.isArray(d) ||
      !Object.values(d).every((v) => typeof v === 'string')
    ) {
      return { ok: false, error: `scope_descriptions must map scopes to strings (${o.app_id})` };
    }
    app.scope_descriptions = d as Record<string, string>;
  }
  if (typeof o.logo_url === 'string') {
    app.logo_url = o.logo_url;
  }
  if (typeof o.logo_svg === 'string') {
    app.logo_svg = o.logo_svg;
  }
  if (typeof o.from_email === 'string') {
    app.from_email = o.from_email.trim();
  }
  if (typeof o.email_subject_template === 'string') {
    app.email_subject_template = o.email_subject_template;
  }

  return { ok: true, app };
}

export function resolveAppForResource(
  byResource: Map<string, AppConfig>,
  resource: string
): AppConfig | undefined {
  return byResource.get(resource);
}

/**
 * Granted scopes = requested ∩ app.allowed_scopes ∩ user_approved
 * (fallback default_scopes if none requested).
 */
export function computeGrantedScopes(
  app: AppConfig,
  requested: string[] | undefined,
  userApproved: string[] | undefined
): string[] {
  const base =
    requested && requested.length > 0
      ? requested.filter((s) => app.allowed_scopes.includes(s))
      : [...app.default_scopes];

  if (!userApproved) {
    return base;
  }
  return base.filter((s) => userApproved.includes(s));
}

export function parseScopeParam(scope: string | undefined | null): string[] {
  if (!scope || !scope.trim()) {
    return [];
  }
  return scope
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

export function isValidAccentColor(color: string): boolean {
  return ACCENT_RE.test(color);
}

/**
 * Validate logo_url against https + LOGO_HOSTS allowlist.
 */
export function isAllowedLogoUrl(
  logoUrl: string,
  logoHosts: string[]
): boolean {
  let url: URL;
  try {
    url = new URL(logoUrl);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:') {
    return false;
  }
  if (url.username || url.password) {
    return false;
  }
  const host = url.hostname.toLowerCase();
  return logoHosts.some((h) => h.toLowerCase() === host);
}

export function parseLogoHosts(raw: string | undefined | null): string[] {
  if (!raw?.trim()) {
    return [];
  }
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function parseVerifiedFromEmails(raw: string | undefined | null): Set<string> {
  const set = new Set<string>();
  if (!raw?.trim()) {
    return set;
  }
  for (const part of raw.split(',')) {
    const e = part.trim().toLowerCase();
    if (e) {
      set.add(e);
    }
  }
  return set;
}
