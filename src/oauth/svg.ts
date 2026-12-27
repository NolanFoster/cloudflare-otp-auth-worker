/**
 * Sanitize trusted logo_svg from APPS_CONFIG for serving as image/svg+xml.
 * Never render DCR logo_uri. logo_svg comes only from operator-controlled config.
 */

const FORBIDDEN = [
  /<script\b/i,
  /<\/script>/i,
  /\bon[a-z]+\s*=/i,
  /javascript:/i,
  /data:text\/html/i,
  /<foreignObject\b/i,
  /<iframe\b/i,
  /<embed\b/i,
  /<object\b/i,
  /xlink:href\s*=\s*["']?\s*javascript:/i
];

export function sanitizeLogoSvg(raw: string): string | null {
  if (typeof raw !== 'string' || !raw.trim()) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length > 50_000) {
    return null;
  }
  for (const re of FORBIDDEN) {
    if (re.test(trimmed)) {
      return null;
    }
  }
  // Must look like SVG
  if (!/<svg[\s>]/i.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function svgImageResponse(svg: string): Response {
  return new Response(svg, {
    status: 200,
    headers: {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Content-Security-Policy': 'sandbox',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'public, max-age=300'
    }
  });
}
