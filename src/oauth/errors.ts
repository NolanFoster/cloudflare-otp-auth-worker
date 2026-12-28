import type { Context } from 'hono';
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
  return Response.redirect(url.toString(), 302);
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
  return Response.redirect(url.toString(), 302);
}
