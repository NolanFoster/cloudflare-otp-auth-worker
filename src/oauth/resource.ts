/**
 * RFC 8707 resource indicator normalization and validation.
 */

export type ResourceNormalizeResult =
  | { ok: true; resource: string }
  | { ok: false; error: string; description: string };

/**
 * Normalize a resource URI:
 * - absolute URI without fragment
 * - lowercase scheme & host
 * - strip default ports (:443 https, :80 http)
 * - reject userinfo
 * - preserve path case
 * - strip trailing slash consistently (except origin-only path "/")
 */
export function normalizeResource(raw: string): ResourceNormalizeResult {
  if (typeof raw !== 'string' || !raw.trim()) {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'resource must be a non-empty absolute URI'
    };
  }

  const value = raw.trim();
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || value[i] === '\\') {
      return {
        ok: false,
        error: 'invalid_target',
        description: 'resource contains invalid characters'
      };
    }
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'resource is not a valid absolute URI'
    };
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'resource scheme must be http or https'
    };
  }

  if (url.username || url.password) {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'resource must not contain userinfo'
    };
  }

  if (url.hash) {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'resource must not contain a fragment'
    };
  }

  const scheme = url.protocol.slice(0, -1).toLowerCase();
  const host = url.hostname.toLowerCase();
  let port = url.port;
  if (
    (scheme === 'https' && port === '443') ||
    (scheme === 'http' && port === '80')
  ) {
    port = '';
  }

  const authority = port ? `${host}:${port}` : host;
  let path = url.pathname || '/';
  // Strip trailing slash consistently, keeping bare "/" for origin-only resources.
  if (path.length > 1 && path.endsWith('/')) {
    path = path.slice(0, -1);
  }

  const search = url.search; // preserve query as-is
  const normalized = `${scheme}://${authority}${path === '/' && !search ? '' : path}${search}`;

  // Origin-only: "https://api.example.com" (no trailing slash)
  // With path: "https://api.example.com/v1"
  return { ok: true, resource: normalized };
}

/**
 * Extract a single resource from query/body params. Multiple values → invalid_target.
 */
export function pickSingleResource(
  values: string | string[] | undefined | null
): ResourceNormalizeResult | { ok: true; resource: undefined } {
  if (values == null || values === '') {
    return { ok: true, resource: undefined };
  }
  const list = Array.isArray(values) ? values : [values];
  if (list.length > 1) {
    return {
      ok: false,
      error: 'invalid_target',
      description: 'multiple resource parameters are not allowed'
    };
  }
  return normalizeResource(list[0]);
}
