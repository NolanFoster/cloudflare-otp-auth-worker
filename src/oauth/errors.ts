import type { Context } from 'hono';
import { escapeHtml } from './base64';
import type { OAuthErrorBody } from './types';

export function oauthJsonError(
  c: Context,
  status: number,
  error: string,
  description?: string
): Response {
  const body: OAuthErrorBody = { error };
  if (description) {
    body.error_description = description;
  }
  return c.json(body, status as 400);
}

/**
 * Sends the browser back to the client. Google's relay forwards to Gemini, and Chrome applies
 * the consent page's form-action to every hop of a redirected form, so a 302 stops there
 * silently. A page that navigates by itself is not a form submission.
 */
function sendBack(url: URL): Response {
  if (!/^oauth-redirect(-[a-z]+)?\.googleusercontent\.com$/.test(url.hostname)) {
    return Response.redirect(url.toString(), 302);
  }
  const href = escapeHtml(url.toString());
  return new Response(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<meta name="color-scheme" content="light dark"/>
<meta http-equiv="refresh" content="0;url=${href}"/>
<title>Returning to Google</title>
</head>
<body><p>Returning to Google. <a href="${href}">Continue</a></p></body>
</html>`,
    {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store'
      }
    }
  );
}

export function redirectWithError(
  redirectUri: string,
  params: {
    error: string;
    error_description?: string;
    state?: string | null;
    iss?: string;
  }
): Response {
  const url = new URL(redirectUri);
  url.searchParams.set('error', params.error);
  if (params.error_description) {
    url.searchParams.set('error_description', params.error_description);
  }
  if (params.state) {
    url.searchParams.set('state', params.state);
  }
  if (params.iss) {
    url.searchParams.set('iss', params.iss);
  }
  return sendBack(url);
}

export function redirectWithCode(
  redirectUri: string,
  params: { code: string; state?: string | null; iss: string }
): Response {
  const url = new URL(redirectUri);
  url.searchParams.set('code', params.code);
  if (params.state) {
    url.searchParams.set('state', params.state);
  }
  url.searchParams.set('iss', params.iss);
  if (url.hostname === 'grok.com') {
    // Grok's iOS app claims its own OAuth callback page and then drops the code. Its
    // apple-app-site-association keeps URLs with this parameter in the browser.
    url.searchParams.set('stay_in_browser', 'true');
  }
  return sendBack(url);
}
