/**
 * Passkey routes — absent unless PASSKEYS_ENABLED=true.
 * CSRF + Origin checks on ALL management endpoints.
 */

import { Hono } from 'hono';
import { Env } from '../types/env';
import {
  loadApps,
  parseRpOrigins,
  passkeysEnabled,
  requireAuthDb
} from '../oauth/config';
import {
  CSRF_COOKIE,
  hashCsrf,
  newCsrfToken,
  readCookie,
  verifyCsrf,
  csrfCookieHeader
} from '../oauth/csrf';
import {
  createSessionToken,
  readSessionCookie,
  sessionCookieHeader,
  sessionSecret,
  verifySessionToken
} from '../oauth/sessions';
import { loadAuthRequest } from '../oauth/routes/authorize';
import {
  beginLogin,
  beginRegistration,
  deleteCredential,
  finishLogin,
  finishRegistration,
  listCredentials,
  renameCredential
} from './service';
import { renderPasskeyEnrollPage, renderPasskeysListPage } from './ui';

export const passkeyRoutes = new Hono<{ Bindings: Env }>();

async function requirePasskeysEnabled(
  c: { env: Env; json: (b: unknown, s?: number) => Response },
  next: () => Promise<void>
) {
  if (!passkeysEnabled(c.env)) {
    return c.json({ error: 'not_found', error_description: 'Passkeys are disabled' }, 404);
  }
  return next();
}

// Only gate /passkeys* — never intercept legacy /otp or /auth routes.
passkeyRoutes.use('/passkeys', requirePasskeysEnabled);
passkeyRoutes.use('/passkeys/*', requirePasskeysEnabled);

function checkOrigin(c: { req: { header: (n: string) => string | undefined }; env: Env }): string | null {
  const origin = c.req.header('Origin');
  if (!origin) {
    return null;
  }
  const allowed = parseRpOrigins(c.env);
  if (!allowed.includes(origin)) {
    return null;
  }
  return origin;
}

async function requireManagementAuth(c: {
  req: { header: (n: string) => string | undefined; json: () => Promise<unknown> };
  env: Env;
}): Promise<
  | { ok: true; userId: string; appId: string; origin: string; body: Record<string, unknown> }
  | { ok: false; response: Response }
> {
  const origin = checkOrigin(c);
  if (!origin) {
    return {
      ok: false,
      response: new Response(JSON.stringify({ error: 'invalid_origin' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' }
      })
    };
  }

  let body: Record<string, unknown> = {};
  try {
    body = (await c.req.json()) as Record<string, unknown>;
  } catch {
    body = {};
  }

  const appId = typeof body.app_id === 'string' ? body.app_id : '';
  const csrf = typeof body.csrf === 'string' ? body.csrf : '';
  const apps = loadApps(c.env);
  if (!apps.ok || !apps.byId.has(appId)) {
    return {
      ok: false,
      response: new Response(JSON.stringify({ error: 'invalid_request' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      })
    };
  }

  const app = apps.byId.get(appId)!;
  const mode = app.sso_mode ?? 'isolated';
  const secret = sessionSecret(c.env);
  const sess = readSessionCookie(c.req.header('Cookie'), appId, mode);
  const session = secret ? await verifySessionToken(sess, secret, mode === 'isolated' ? appId : undefined) : null;
  if (!session) {
    return {
      ok: false,
      response: new Response(JSON.stringify({ error: 'unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' }
      })
    };
  }

  // CSRF bound to session_id
  const cookieCsrf = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
  const expectedHash = await hashCsrf(cookieCsrf || '', session.sessionId);
  const formOk = csrf && cookieCsrf && (await verifyCsrf(csrf, session.sessionId, expectedHash));
  const cookieOk = cookieCsrf && (await verifyCsrf(cookieCsrf, session.sessionId, expectedHash));
  if (!formOk || !cookieOk || csrf !== cookieCsrf) {
    return {
      ok: false,
      response: new Response(JSON.stringify({ error: 'invalid_csrf' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' }
      })
    };
  }

  return { ok: true, userId: session.userId, appId, origin, body };
}

async function requireManagementSessionPage(c: {
  req: { query: (n: string) => string | undefined; header: (n: string) => string | undefined };
  env: Env;
  text: (b: string, s?: number) => Response;
}): Promise<
  | { ok: true; userId: string; appId: string; csrf: string; setCsrfCookie: boolean }
  | { ok: false; response: Response }
> {
  const appId = c.req.query('app_id') || '';
  const apps = loadApps(c.env);
  if (!apps.ok || !apps.byId.has(appId)) {
    return { ok: false, response: c.text('Unknown app', 400) };
  }
  const app = apps.byId.get(appId)!;
  const mode = app.sso_mode ?? 'isolated';
  const secret = sessionSecret(c.env);
  const sess = readSessionCookie(c.req.header('Cookie'), appId, mode);
  const session = secret ? await verifySessionToken(sess, secret, mode === 'isolated' ? appId : undefined) : null;
  if (!session) {
    return { ok: false, response: c.text('Sign in required', 401) };
  }

  let csrf = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
  let setCsrfCookie = false;
  if (!csrf) {
    csrf = newCsrfToken();
    setCsrfCookie = true;
  }
  return { ok: true, userId: session.userId, appId, csrf, setCsrfCookie };
}

/** Discoverable / email-first login start — uniform allowCredentials. */
passkeyRoutes.get('/passkeys/login/start', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const authRequestId = c.req.query('auth_request_id') || '';
    const email = c.req.query('email') || undefined;
    const authRequest = await loadAuthRequest(db, authRequestId);
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.text('Authorization request expired', 400);
    }

    const cookieCsrf = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
    if (!cookieCsrf || !(await verifyCsrf(cookieCsrf, authRequest.id, authRequest.csrf_hash))) {
      return c.text('Invalid CSRF', 403);
    }

    const { options, challengeId } = await beginLogin(c.env, {
      appId: authRequest.app_id,
      authRequestId,
      email,
      csrfHash: authRequest.csrf_hash
    });

    return c.json({ challenge_id: challengeId, options });
  } catch (err) {
    console.error(err);
    return c.json({ error: 'server_error' }, 500);
  }
});

passkeyRoutes.post('/passkeys/login/finish', async (c) => {
  try {
    const origin = checkOrigin(c);
    if (!origin) {
      return c.json({ error: 'invalid_origin' }, 403);
    }

    const body = (await c.req.json()) as {
      challenge_id?: string;
      auth_request_id?: string;
      csrf?: string;
      response?: unknown;
    };

    const db = requireAuthDb(c.env);
    const authRequest = await loadAuthRequest(db, body.auth_request_id || '');
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.json({ error: 'expired' }, 400);
    }

    const cookieCsrf = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
    if (
      !cookieCsrf ||
      !body.csrf ||
      !(await verifyCsrf(cookieCsrf, authRequest.id, authRequest.csrf_hash)) ||
      !(await verifyCsrf(body.csrf, authRequest.id, authRequest.csrf_hash))
    ) {
      return c.json({ error: 'invalid_csrf' }, 403);
    }

    const result = await finishLogin(c.env, {
      challengeId: body.challenge_id || '',
      response: body.response,
      expectedOrigin: origin,
      authRequestId: authRequest.id
    });

    if (!result.ok) {
      return c.json({ error: 'authentication_failed' }, 401);
    }

    const email = authRequest.email || `${result.userId}@users.local`;
    await db
      .prepare(
        `UPDATE auth_requests SET user_id = ?, email = ?, step = 'consent' WHERE id = ?`
      )
      .bind(result.userId, email, authRequest.id)
      .run();

    const apps = loadApps(c.env);
    const app = apps.ok ? apps.byId.get(authRequest.app_id) : undefined;
    const secret = sessionSecret(c.env);
    const headers = new Headers({ 'Content-Type': 'application/json' });
    if (app && secret) {
      const mode = app.sso_mode ?? 'isolated';
      const { token } = await createSessionToken(
        { userId: result.userId, email, appId: app.app_id },
        secret
      );
      headers.append('Set-Cookie', sessionCookieHeader(app.app_id, token, mode));
    }

    return new Response(
      JSON.stringify({
        success: true,
        next: 'consent',
        continue_url: `/authorize/continue?auth_request_id=${encodeURIComponent(authRequest.id)}`
      }),
      { status: 200, headers }
    );
  } catch (err) {
    console.error(err);
    return c.json({ error: 'server_error' }, 500);
  }
});

passkeyRoutes.get('/passkeys', async (c) => {
  const page = await requireManagementSessionPage(c);
  if (!page.ok) {
    return page.response;
  }

  const db = requireAuthDb(c.env);
  const creds = await listCredentials(db, page.userId, page.appId);
  const response = renderPasskeysListPage({
    appId: page.appId,
    csrfToken: page.csrf,
    credentials: creds
  });
  if (page.setCsrfCookie) {
    const headers = new Headers(response.headers);
    headers.append('Set-Cookie', csrfCookieHeader(page.csrf));
    return new Response(response.body, { status: response.status, headers });
  }
  return response;
});

passkeyRoutes.get('/passkeys/enroll', async (c) => {
  const page = await requireManagementSessionPage(c);
  if (!page.ok) {
    return page.response;
  }

  const response = renderPasskeyEnrollPage({
    appId: page.appId,
    csrfToken: page.csrf
  });
  if (page.setCsrfCookie) {
    const headers = new Headers(response.headers);
    headers.append('Set-Cookie', csrfCookieHeader(page.csrf));
    return new Response(response.body, { status: response.status, headers });
  }
  return response;
});

passkeyRoutes.post('/passkeys/register/start', async (c) => {
  const auth = await requireManagementAuth(c);
  if (!auth.ok) {
    return auth.response;
  }
  const apps = loadApps(c.env);
  const app = apps.ok ? apps.byId.get(auth.appId) : undefined;
  const mode = app?.sso_mode ?? 'isolated';
  const secret = sessionSecret(c.env);
  const sess = readSessionCookie(c.req.header('Cookie'), auth.appId, mode);
  const session = secret ? await verifySessionToken(sess, secret) : null;

  const result = await beginRegistration(c.env, {
    userId: auth.userId,
    userName: session?.email || auth.userId,
    appId: auth.appId,
    sessionId: session?.sessionId,
    csrfHash: await hashCsrf(
      readCookie(c.req.header('Cookie'), CSRF_COOKIE) || '',
      session?.sessionId || ''
    )
  });
  return c.json({ challenge_id: result.challengeId, options: result.options });
});

passkeyRoutes.post('/passkeys/register/finish', async (c) => {
  const auth = await requireManagementAuth(c);
  if (!auth.ok) {
    return auth.response;
  }
  const result = await finishRegistration(c.env, {
    challengeId: String(auth.body.challenge_id || ''),
    response: auth.body.response,
    friendlyName: typeof auth.body.friendly_name === 'string' ? auth.body.friendly_name : undefined,
    expectedOrigin: auth.origin
  });
  if (!result.ok) {
    return c.json({ error: result.error }, 400);
  }
  return c.json({ success: true, credential_id: result.credentialId });
});

passkeyRoutes.post('/passkeys/rename', async (c) => {
  const auth = await requireManagementAuth(c);
  if (!auth.ok) {
    return auth.response;
  }
  const credentialId = String(auth.body.credential_id || '');
  const friendlyName = String(auth.body.friendly_name || '');
  const db = requireAuthDb(c.env);
  const ok = await renameCredential(db, auth.userId, credentialId, friendlyName);
  return c.json({ success: ok }, ok ? 200 : 404);
});

passkeyRoutes.post('/passkeys/delete', async (c) => {
  const auth = await requireManagementAuth(c);
  if (!auth.ok) {
    return auth.response;
  }
  const db = requireAuthDb(c.env);
  const ok = await deleteCredential(db, auth.userId, String(auth.body.credential_id || ''));
  return c.json({ success: ok }, ok ? 200 : 404);
});
