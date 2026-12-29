/**
 * Strict redirect_uri validation for DCR and authorize.
 */

const MAX_REDIRECT_URI_BYTES = 2048;
// Gemini registers six for one connection.
const MAX_REDIRECT_URIS = 10;

export type RedirectValidateResult =
  | { ok: true; uri: string }
  | { ok: false; reason: string };

function hasControlOrBackslash(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return s.includes('\\');
}

function byteLength(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * Validate a single redirect URI.
 * - https:// or http:// loopback only
 * - reject control chars, CR/LF, backslashes, userinfo, fragments,
 *   javascript:, data:, wildcards
 */
export function validateRedirectUri(raw: unknown): RedirectValidateResult {
  if (typeof raw !== 'string' || !raw) {
    return { ok: false, reason: 'redirect_uri must be a non-empty string' };
  }
  if (byteLength(raw) > MAX_REDIRECT_URI_BYTES) {
    return { ok: false, reason: 'redirect_uri exceeds 2 KB' };
  }
  if (hasControlOrBackslash(raw)) {
    return { ok: false, reason: 'redirect_uri contains invalid characters' };
  }
  if (raw.includes('*')) {
    return { ok: false, reason: 'redirect_uri must not contain wildcards' };
  }
  const lower = raw.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:')) {
    return { ok: false, reason: 'redirect_uri scheme not allowed' };
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'redirect_uri is not a valid URL' };
  }

  if (url.hash) {
    return { ok: false, reason: 'redirect_uri must not contain a fragment' };
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'redirect_uri must not contain userinfo' };
  }

  if (url.protocol === 'https:') {
    return { ok: true, uri: raw };
  }

  if (url.protocol === 'http:') {
    // Loopback only: 127.0.0.1 or [::1] — NEVER localhost
    const host = url.hostname.toLowerCase();
    const isV4 = host === '127.0.0.1';
    const isV6 = host === '[::1]' || host === '::1';
    if (!isV4 && !isV6) {
      return {
        ok: false,
        reason: 'http redirect_uri is only allowed for 127.0.0.1 or [::1] (not localhost)'
      };
    }
    return { ok: true, uri: raw };
  }

  return { ok: false, reason: 'redirect_uri scheme must be https or http loopback' };
}

export function validateRedirectUriList(uris: unknown): RedirectValidateResult & { uris?: string[] } {
  if (!Array.isArray(uris)) {
    return { ok: false, reason: 'redirect_uris must be an array' };
  }
  if (uris.length < 1 || uris.length > MAX_REDIRECT_URIS) {
    return { ok: false, reason: `redirect_uris must contain 1..${MAX_REDIRECT_URIS} URIs` };
  }
  const out: string[] = [];
  for (const u of uris) {
    const r = validateRedirectUri(u);
    if (!r.ok) {
      return r;
    }
    out.push(r.uri);
  }
  return { ok: true, uri: out[0]!, uris: out };
}

/**
 * Whether ephemeral loopback port variance is allowed when matching a registered URI.
 * ONLY for http on literal 127.0.0.1 or [::1] (NEVER localhost or https).
 * Path & query must match exactly; scheme and host must match.
 */
export function redirectUriMatchesRegistered(
  presented: string,
  registered: string[]
): boolean {
  // Exact match always wins (including port).
  if (registered.includes(presented)) {
    return true;
  }

  let presentedUrl: URL;
  try {
    presentedUrl = new URL(presented);
  } catch {
    return false;
  }

  if (presentedUrl.protocol !== 'http:') {
    return false;
  }
  const host = presentedUrl.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (!isLoopback) {
    return false;
  }

  for (const reg of registered) {
    let regUrl: URL;
    try {
      regUrl = new URL(reg);
    } catch {
      continue;
    }
    if (regUrl.protocol !== 'http:') {
      continue;
    }
    const regHost = regUrl.hostname.toLowerCase();
    const regLoopback = regHost === '127.0.0.1' || regHost === '[::1]' || regHost === '::1';
    if (!regLoopback) {
      continue;
    }
    // Same host family, path & query exact; port may differ.
    if (
      normalizeLoopbackHost(host) === normalizeLoopbackHost(regHost) &&
      presentedUrl.pathname === regUrl.pathname &&
      presentedUrl.search === regUrl.search
    ) {
      return true;
    }
  }
  return false;
}

function normalizeLoopbackHost(host: string): string {
  const h = host.toLowerCase();
  if (h === '::1' || h === '[::1]') {
    return '::1';
  }
  return h;
}

/**
 * Auth codes bind to the EXACT redirect_uri (including port) presented at /authorize.
 * No port variance at token exchange — must match exactly.
 */
export function exactRedirectMatch(a: string, b: string): boolean {
  return a === b;
}
