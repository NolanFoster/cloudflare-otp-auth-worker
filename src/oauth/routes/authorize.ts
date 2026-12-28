import { Hono } from 'hono';
import { EmailMessage } from 'cloudflare:email';
import { Env } from '../../types/env';
import { hashEmail } from '../../utils/crypto';
import {
  computeGrantedScopes,
  isAllowedLogoUrl,
  parseScopeParam
} from '../apps';
import { randomBase64Url, sha256Hex } from '../base64';
import {
  getLogoHosts,
  getVerifiedFromEmails,
  loadApps,
  passkeysEnabled,
  requireAuthDb
} from '../config';
import {
  CSRF_COOKIE,
  csrfCookieHeader,
  hashCsrf,
  newCsrfToken,
  readCookie,
  verifyCsrf
} from '../csrf';
import { touchClientLastUsed } from '../dcr';
import { decideDevice, userCodeFor } from '../device';
import { buildBrandedOtpEmail, resolveFromEmail } from '../email-branding';
import { redirectWithCode, redirectWithError } from '../errors';
import { storeOAuthOtp, verifyOAuthOtp } from '../oauth-otp';
import {
  isAllowedCodeChallengeMethod,
  isValidCodeChallenge
} from '../pkce';
import {
  redirectUriMatchesRegistered,
  validateRedirectUri
} from '../redirect';
import { normalizeResource, pickSingleResource } from '../resource';
import {
  createSessionToken,
  readSessionCookie,
  sessionCookieHeader,
  sessionSecret,
  verifySessionToken
} from '../sessions';
import type { AppConfig, AuthRequestRow, OAuthClientRow } from '../types';
import {
  htmlResponse,
  newNonce,
  renderConsentPage,
  renderDeviceResultPage,
  renderLoginPage,
  renderOtpPage
} from '../ui';

export const authorizeRoutes = new Hono<{ Bindings: Env }>();

const AUTH_REQUEST_TTL_MS = 10 * 60 * 1000;
const AUTH_CODE_TTL_MS = 60 * 1000;

async function loadClient(
  db: D1Database,
  clientId: string
): Promise<OAuthClientRow | null> {
  return db
    .prepare(`SELECT * FROM oauth_clients WHERE client_id = ?`)
    .bind(clientId)
    .first<OAuthClientRow>();
}

async function loadAuthRequest(
  db: D1Database,
  id: string
): Promise<AuthRequestRow | null> {
  return db
    .prepare(`SELECT * FROM auth_requests WHERE id = ?`)
    .bind(id)
    .first<AuthRequestRow>();
}

function parseForm(body: Record<string, string | File>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(body)) {
    if (typeof v === 'string') {
      out[k] = v;
    }
  }
  return out;
}

async function sendBrandedOtp(
  env: Env,
  app: AppConfig,
  email: string,
  otp: string
): Promise<void> {
  if (!env.send_email || typeof env.send_email.send !== 'function') {
    console.error('send_email binding missing');
    return;
  }
  const verified = getVerifiedFromEmails(env);
  const from = resolveFromEmail(app, verified, env.FROM_EMAIL || 'noreply@example.com');
  const content = buildBrandedOtpEmail(app, {
    email,
    otp,
    expiryMinutes: 5,
    fromEmail: from
  });

  const boundary = `cf-boundary-${Date.now()}`;
  const fromHeader = content.fromDisplayName
    ? `"${content.fromDisplayName.replace(/"/g, '')}" <${content.fromEmail}>`
    : content.fromEmail;
  const raw = [
    `From: ${fromHeader}`,
    `To: ${email}`,
    `Subject: ${content.subject}`,
    // Cloudflare rejects messages without a Message-ID ("invalid message-id").
    `Message-ID: <${crypto.randomUUID()}@${content.fromEmail.split('@')[1]}>`,
    `Date: ${new Date().toUTCString()}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=UTF-8',
    '',
    content.textBody,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset=UTF-8',
    '',
    content.htmlBody,
    '',
    `--${boundary}--`,
    ''
  ].join('\r\n');

  const msg = new EmailMessage(content.fromEmail, email, raw);
  await env.send_email.send(msg);
}

function validateAppLogo(app: AppConfig, env: Env): AppConfig {
  if (app.logo_url && !isAllowedLogoUrl(app.logo_url, getLogoHosts(env))) {
    return { ...app, logo_url: undefined };
  }
  return app;
}

/** Stores the request and shows the first page: permissions if signed in, else sign-in. */
async function beginSignIn(
  c: { req: { header: (n: string) => string | undefined }; env: Env },
  db: D1Database,
  p: {
    app: AppConfig;
    client: OAuthClientRow;
    /** Empty for a device, as is codeChallenge. */
    redirectUri: string;
    state: string | null;
    codeChallenge: string;
    scopes: string[];
    resource: string;
    device?: { hash: string; userCode: string };
  }
): Promise<Response> {
  const { app, client } = p;
  const now = Date.now();
  const authRequestId = randomBase64Url(18);
  const csrf = newCsrfToken();
  const csrfHash = await hashCsrf(csrf, authRequestId);

  await db
    .prepare(
      `INSERT INTO auth_requests
        (id, client_id, app_id, redirect_uri, state, code_challenge, code_challenge_method,
         scope, resource, user_id, email, step, csrf_hash, created_at, expires_at, device_code_hash)
       VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, NULL, NULL, 'login', ?, ?, ?, ?)`
    )
    .bind(
      authRequestId,
      client.client_id,
      app.app_id,
      p.redirectUri,
      p.state,
      p.codeChallenge,
      p.scopes.join(' '),
      p.resource,
      csrfHash,
      now,
      now + AUTH_REQUEST_TTL_MS,
      p.device?.hash ?? null
    )
    .run();

  await touchClientLastUsed(db, client.client_id, now);

  // Existing isolated session?
  const secret = sessionSecret(c.env);
  const mode = app.sso_mode ?? 'isolated';
  const sessCookie = readSessionCookie(c.req.header('Cookie'), app.app_id, mode);
  const session = secret
    ? await verifySessionToken(sessCookie, secret, mode === 'isolated' ? app.app_id : undefined)
    : null;

  const nonce = newNonce();
  const headers = new Headers();
  headers.append('Set-Cookie', csrfCookieHeader(csrf));

  if (session && session.userId) {
    await db
      .prepare(
        `UPDATE auth_requests SET user_id = ?, email = ?, step = 'consent' WHERE id = ?`
      )
      .bind(session.userId, session.email, authRequestId)
      .run();

    const page = renderConsentPage({
      app,
      authRequestId,
      csrfToken: csrf,
      nonce,
      clientName: client.client_name || 'Application',
      scopes: p.scopes,
      redirectUri: p.redirectUri,
      deviceUserCode: p.device?.userCode
    });
    for (const [k, v] of Object.entries(page.headers)) {
      headers.set(k, v as string);
    }
    return new Response(page.html, { status: 200, headers });
  }

  const page = renderLoginPage({
    app,
    authRequestId,
    csrfToken: csrf,
    nonce,
    passkeysEnabled: passkeysEnabled(c.env)
  });
  for (const [k, v] of Object.entries(page.headers)) {
    headers.set(k, v as string);
  }
  return new Response(page.html, { status: 200, headers });
}

/**
 * GET /authorize — start authorization request.
 */
authorizeRoutes.get('/authorize', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) {
      return c.text('Authorization server misconfigured', 500);
    }

    const url = new URL(c.req.url);
    const clientId = url.searchParams.get('client_id') || '';
    const redirectUri = url.searchParams.get('redirect_uri') || '';
    const responseType = url.searchParams.get('response_type') || '';
    const state = url.searchParams.get('state');
    const codeChallenge = url.searchParams.get('code_challenge') || '';
    const codeChallengeMethod = url.searchParams.get('code_challenge_method') || '';
    const scopeParam = url.searchParams.get('scope') || undefined;
    const resourceParams = url.searchParams.getAll('resource');

    const redirectCheck = validateRedirectUri(redirectUri);
    if (!redirectCheck.ok) {
      return c.text(`Invalid redirect_uri: ${redirectCheck.reason}`, 400);
    }

    const client = await loadClient(db, clientId);
    if (!client) {
      return c.text('Unknown client_id', 400);
    }
    const registered: string[] = JSON.parse(client.redirect_uris);
    if (!redirectUriMatchesRegistered(redirectUri, registered)) {
      return c.text('redirect_uri not registered for client', 400);
    }

    if (responseType !== 'code') {
      return redirectWithError(redirectUri, {
        error: 'unsupported_response_type',
        error_description: 'Only response_type=code is supported',
        state,
        iss: c.env.JWT_ISSUER
      });
    }

    if (!isAllowedCodeChallengeMethod(codeChallengeMethod)) {
      return redirectWithError(redirectUri, {
        error: 'invalid_request',
        error_description: 'code_challenge_method must be S256',
        state,
        iss: c.env.JWT_ISSUER
      });
    }
    if (!isValidCodeChallenge(codeChallenge)) {
      return redirectWithError(redirectUri, {
        error: 'invalid_request',
        error_description: 'Invalid code_challenge',
        state,
        iss: c.env.JWT_ISSUER
      });
    }

    const resourcePick = pickSingleResource(
      resourceParams.length === 0 ? undefined : resourceParams
    );
    if (!resourcePick.ok) {
      return redirectWithError(redirectUri, {
        error: resourcePick.error,
        error_description: resourcePick.description,
        state,
        iss: c.env.JWT_ISSUER
      });
    }

    let resource = resourcePick.resource;
    let app: AppConfig | undefined;
    const appIdParam = url.searchParams.get('app_id') || undefined;

    if (resource) {
      app = apps.byResource.get(resource);
      if (!app) {
        return redirectWithError(redirectUri, {
          error: 'invalid_target',
          error_description: 'Unknown resource',
          state,
          iss: c.env.JWT_ISSUER
        });
      }
    } else if (appIdParam) {
      // Optional default_resource ONLY for apps with resources.length === 1
      app = apps.byId.get(appIdParam);
      if (!app?.default_resource || app.resources.length !== 1) {
        return redirectWithError(redirectUri, {
          error: 'invalid_target',
          error_description: 'resource parameter is required',
          state,
          iss: c.env.JWT_ISSUER
        });
      }
      resource = app.default_resource;
    } else {
      return redirectWithError(redirectUri, {
        error: 'invalid_target',
        error_description: 'resource parameter is required',
        state,
        iss: c.env.JWT_ISSUER
      });
    }

    if (!resource || !app) {
      return redirectWithError(redirectUri, {
        error: 'invalid_target',
        error_description: 'Unable to resolve resource',
        state,
        iss: c.env.JWT_ISSUER
      });
    }

    // If client omitted resource but we somehow have default — handled above.
    // Re-normalize for safety
    const nr = normalizeResource(resource);
    if (!nr.ok) {
      return redirectWithError(redirectUri, {
        error: 'invalid_target',
        error_description: nr.description,
        state,
        iss: c.env.JWT_ISSUER
      });
    }
    resource = nr.resource;
    app = apps.byResource.get(resource)!;
    app = validateAppLogo(app, c.env);

    const requested = parseScopeParam(scopeParam);
    let pendingScopes = computeGrantedScopes(app, requested, undefined);
    if (pendingScopes.length === 0) {
      // Only unknown scopes requested: offer the defaults (RFC 6749 §3.3). The user still
      // approves them, and the token response reports what was granted.
      pendingScopes = [...app.default_scopes];
    }

    return await beginSignIn(c, db, {
      app,
      client,
      redirectUri,
      state,
      codeChallenge,
      scopes: pendingScopes,
      resource
    });
  } catch (err) {
    console.error('authorize GET error', err);
    return c.text('Internal Server Error', 500);
  }
});

async function assertCsrf(
  c: { req: { header: (n: string) => string | undefined }; env: Env },
  authRequest: AuthRequestRow,
  formCsrf: string | undefined
): Promise<boolean> {
  const cookieToken = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
  if (!cookieToken || !formCsrf) {
    return false;
  }
  // Constant-time: both cookie and form token must match the bound hash
  const cookieOk = await verifyCsrf(cookieToken, authRequest.id, authRequest.csrf_hash);
  const formOk = await verifyCsrf(formCsrf, authRequest.id, authRequest.csrf_hash);
  return cookieOk && formOk;
}

authorizeRoutes.post('/authorize/login', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) {
      return c.text('Misconfigured', 500);
    }

    const form = parseForm(await c.req.parseBody());
    const authRequestId = form.auth_request_id;
    const csrf = form.csrf;
    const email = (form.email || '').trim().toLowerCase();
    const action = form.action || 'otp';

    const authRequest = await loadAuthRequest(db, authRequestId);
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.text('Authorization request expired', 400);
    }
    if (!(await assertCsrf(c, authRequest, csrf))) {
      return c.text('Invalid CSRF token', 403);
    }

    const app = validateAppLogo(apps.byId.get(authRequest.app_id)!, c.env);
    const nonce = newNonce();

    if (!email || !email.includes('@')) {
      const page = renderLoginPage({
        app,
        authRequestId,
        csrfToken: csrf!,
        nonce,
        error: 'Enter a valid email address',
        passkeysEnabled: passkeysEnabled(c.env)
      });
      return htmlResponse(page.html, page.headers, 400);
    }

    if (action === 'passkey' && passkeysEnabled(c.env)) {
      // Passkey ceremony runs client-side via the nonce-scoped login script.
      // Re-render login if a legacy form post still targets this action.
      const page = renderLoginPage({
        app,
        authRequestId,
        csrfToken: csrf!,
        nonce,
        email,
        passkeysEnabled: true,
        error: 'Use the Sign in with passkey button'
      });
      return htmlResponse(page.html, page.headers);
    }

    const sendResult = await storeOAuthOtp(db, app.app_id, email);
    if (sendResult.otp) {
      try {
        await sendBrandedOtp(c.env, app, email, sendResult.otp);
      } catch (e) {
        console.error('Failed to send OTP email', e);
      }
    }

    await db
      .prepare(`UPDATE auth_requests SET email = ?, step = 'otp' WHERE id = ?`)
      .bind(email, authRequestId)
      .run();

    const page = renderOtpPage({
      app,
      authRequestId,
      csrfToken: csrf!,
      nonce,
      email
    });
    return htmlResponse(page.html, page.headers);
  } catch (err) {
    console.error('authorize login error', err);
    return c.text('Internal Server Error', 500);
  }
});

authorizeRoutes.post('/authorize/otp', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) {
      return c.text('Misconfigured', 500);
    }

    const form = parseForm(await c.req.parseBody());
    const authRequestId = form.auth_request_id;
    const csrf = form.csrf;
    const otp = (form.otp || '').trim();
    const action = form.action;

    const authRequest = await loadAuthRequest(db, authRequestId);
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.text('Authorization request expired', 400);
    }
    if (!(await assertCsrf(c, authRequest, csrf))) {
      return c.text('Invalid CSRF token', 403);
    }

    const app = validateAppLogo(apps.byId.get(authRequest.app_id)!, c.env);
    const email = authRequest.email || '';
    const nonce = newNonce();

    if (action === 'resend') {
      const sendResult = await storeOAuthOtp(db, app.app_id, email);
      if (sendResult.otp) {
        try {
          await sendBrandedOtp(c.env, app, email, sendResult.otp);
        } catch (e) {
          console.error('Failed to resend OTP', e);
        }
      }
      const page = renderOtpPage({
        app,
        authRequestId,
        csrfToken: csrf!,
        nonce,
        email
      });
      return htmlResponse(page.html, page.headers);
    }

    const verified = await verifyOAuthOtp(db, app.app_id, email, otp);
    if (!verified.success || !verified.userId) {
      const page = renderOtpPage({
        app,
        authRequestId,
        csrfToken: csrf!,
        nonce,
        email,
        error: 'Invalid or expired code'
      });
      return htmlResponse(page.html, page.headers, 400);
    }

    const userId = verified.userId;
    await db
      .prepare(
        `UPDATE auth_requests SET user_id = ?, step = 'consent' WHERE id = ?`
      )
      .bind(userId, authRequestId)
      .run();

    const secret = sessionSecret(c.env);
    const mode = app.sso_mode ?? 'isolated';
    const headers = new Headers();
    if (secret) {
      const { token } = await createSessionToken(
        { userId, email, appId: app.app_id },
        secret
      );
      headers.append('Set-Cookie', sessionCookieHeader(app.app_id, token, mode));
    }

    const client = await loadClient(db, authRequest.client_id);
    const page = renderConsentPage({
      app,
      authRequestId,
      csrfToken: csrf!,
      nonce,
      clientName: client?.client_name || 'Application',
      scopes: authRequest.scope.split(/\s+/).filter(Boolean),
      redirectUri: authRequest.redirect_uri,
      deviceUserCode: await userCodeFor(db, authRequest)
    });
    for (const [k, v] of Object.entries(page.headers)) {
      headers.set(k, v as string);
    }

    // Optional passkey enrollment prompt is handled when PASSKEYS_ENABLED via consent page extension /
    // separate /passkeys/enroll — enrollment available after login via /passkeys.

    return new Response(page.html, { status: 200, headers });
  } catch (err) {
    console.error('authorize otp error', err);
    return c.text('Internal Server Error', 500);
  }
});

/** Last page of a device sign-in. The browser has nowhere to go back to. */
async function deviceResult(
  c: { env: Env },
  db: D1Database,
  authRequest: AuthRequestRow,
  result: 'approved' | 'denied' | 'expired'
): Promise<Response> {
  const apps = loadApps(c.env);
  const app = apps.ok ? apps.byId.get(authRequest.app_id) : undefined;
  if (!app) return new Response('Misconfigured', { status: 500 });
  const client = await loadClient(db, authRequest.client_id);
  const page = renderDeviceResultPage({
    app: validateAppLogo(app, c.env),
    nonce: newNonce(),
    clientName: client?.client_name || 'Application',
    result
  });
  return htmlResponse(page.html, page.headers, result === 'expired' ? 400 : 200);
}

authorizeRoutes.post('/authorize/consent', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const form = parseForm(await c.req.parseBody());
    const authRequestId = form.auth_request_id;
    const csrf = form.csrf;
    const decision = form.decision;

    const authRequest = await loadAuthRequest(db, authRequestId);
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.text('Authorization request expired', 400);
    }
    if (!(await assertCsrf(c, authRequest, csrf))) {
      return c.text('Invalid CSRF token', 403);
    }
    if (!authRequest.user_id) {
      return c.text('Not authenticated', 401);
    }

    if (decision !== 'approve') {
      if (authRequest.device_code_hash) {
        const recorded = await decideDevice(db, authRequest.device_code_hash, 'denied');
        return deviceResult(c, db, authRequest, recorded ? 'denied' : 'expired');
      }
      return redirectWithError(authRequest.redirect_uri, {
        error: 'access_denied',
        error_description: 'The user denied the request',
        state: authRequest.state,
        iss: c.env.JWT_ISSUER
      });
    }

    const apps = loadApps(c.env);
    if (!apps.ok) {
      return c.text('Misconfigured', 500);
    }
    const app = apps.byId.get(authRequest.app_id)!;
    const requested = parseScopeParam(authRequest.scope);
    const approved = computeGrantedScopes(
      app,
      requested,
      requested.filter((s) => form[`grant:${s}`] === '1')
    );
    if (approved.length === 0) {
      const client = await loadClient(db, authRequest.client_id);
      const page = renderConsentPage({
        app: validateAppLogo(app, c.env),
        authRequestId,
        csrfToken: csrf!,
        nonce: newNonce(),
        clientName: client?.client_name || 'Application',
        scopes: requested,
        redirectUri: authRequest.redirect_uri,
        deviceUserCode: await userCodeFor(db, authRequest),
        error: 'Select at least one permission, or choose Deny.'
      });
      return htmlResponse(page.html, page.headers, 400);
    }

    if (authRequest.device_code_hash) {
      const recorded = await decideDevice(db, authRequest.device_code_hash, {
        userId: authRequest.user_id,
        scope: approved.join(' ')
      });
      if (!recorded) return deviceResult(c, db, authRequest, 'expired');
    }

    await db
      .prepare(
        `INSERT INTO consents (user_id, client_id, app_id, scope, granted_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(user_id, client_id, app_id) DO UPDATE SET scope = excluded.scope, granted_at = excluded.granted_at`
      )
      .bind(
        authRequest.user_id,
        authRequest.client_id,
        authRequest.app_id,
        approved.join(' '),
        Date.now()
      )
      .run();

    if (authRequest.device_code_hash) return deviceResult(c, db, authRequest, 'approved');

    const code = randomBase64Url(32);
    const codeHash = await sha256Hex(code);
    const now = Date.now();

    await db
      .prepare(
        `INSERT INTO auth_codes
          (code_hash, client_id, app_id, user_id, redirect_uri, scope, resource,
           code_challenge, code_challenge_method, issued_family_id, created_at, expires_at, used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'S256', NULL, ?, ?, NULL)`
      )
      .bind(
        codeHash,
        authRequest.client_id,
        authRequest.app_id,
        authRequest.user_id,
        authRequest.redirect_uri,
        approved.join(' '),
        authRequest.resource,
        authRequest.code_challenge,
        now,
        now + AUTH_CODE_TTL_MS
      )
      .run();

    await db
      .prepare(`UPDATE auth_requests SET step = 'complete' WHERE id = ?`)
      .bind(authRequestId)
      .run();

    return redirectWithCode(authRequest.redirect_uri, {
      code,
      state: authRequest.state,
      iss: c.env.JWT_ISSUER
    });
  } catch (err) {
    console.error('authorize consent error', err);
    return c.text('Internal Server Error', 500);
  }
});

/**
 * GET /authorize/continue — resume after passkey login finish (session cookie set).
 * Renders consent when auth_request.step is already 'consent'.
 */
authorizeRoutes.get('/authorize/continue', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) {
      return c.text('Misconfigured', 500);
    }

    const authRequestId = c.req.query('auth_request_id') || '';
    const authRequest = await loadAuthRequest(db, authRequestId);
    if (!authRequest || authRequest.expires_at < Date.now()) {
      return c.text('Authorization request expired', 400);
    }

    const cookieCsrf = readCookie(c.req.header('Cookie'), CSRF_COOKIE);
    if (!cookieCsrf || !(await verifyCsrf(cookieCsrf, authRequest.id, authRequest.csrf_hash))) {
      return c.text('Invalid CSRF token', 403);
    }

    const app = validateAppLogo(apps.byId.get(authRequest.app_id)!, c.env);
    const nonce = newNonce();

    if (authRequest.step === 'consent' && authRequest.user_id) {
      const client = await loadClient(db, authRequest.client_id);
      const page = renderConsentPage({
        app,
        authRequestId,
        csrfToken: cookieCsrf,
        nonce,
        clientName: client?.client_name || 'Application',
        scopes: authRequest.scope.split(/\s+/).filter(Boolean),
        redirectUri: authRequest.redirect_uri,
        deviceUserCode: await userCodeFor(db, authRequest)
      });
      return htmlResponse(page.html, page.headers);
    }

    const page = renderLoginPage({
      app,
      authRequestId,
      csrfToken: cookieCsrf,
      nonce,
      email: authRequest.email || undefined,
      passkeysEnabled: passkeysEnabled(c.env),
      error: authRequest.step !== 'login' ? undefined : 'Sign in to continue'
    });
    return htmlResponse(page.html, page.headers);
  } catch (err) {
    console.error('authorize continue error', err);
    return c.text('Internal Server Error', 500);
  }
});

// Re-export helpers for passkeys module
export { assertCsrf, beginSignIn, loadAuthRequest, loadClient, sendBrandedOtp, validateAppLogo, hashEmail };
