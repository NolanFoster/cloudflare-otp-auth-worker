import { Hono } from 'hono';
import { Env } from '../../types/env';
import { computeGrantedScopes, parseScopeParam } from '../apps';
import { authenticateClient, clientAuthFailed } from '../client-auth';
import { clientIp, loadApps, requireAuthDb } from '../config';
import {
  createDeviceCode,
  DEVICE_CODE_TTL_MS,
  DEVICE_GRANT,
  findByUserCode,
  formatUserCode,
  normalizeUserCode,
  POLL_INTERVAL_SECONDS
} from '../device';
import { issuerOrigin } from '../discovery';
import { oauthJsonError } from '../errors';
import { pickSingleResource } from '../resource';
import { htmlResponse, newNonce, renderDevicePage } from '../ui';
import { beginSignIn, loadClient, validateAppLogo } from './authorize';

export const deviceRoutes = new Hono<{ Bindings: Env }>();

/** RFC 8628 §3.1: a client asks for a code to show the user. */
deviceRoutes.post('/device_authorization', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) return oauthJsonError(c, 500, 'server_error', 'Misconfigured');

    let get: (k: string) => string | undefined;
    let resources: string[];
    if ((c.req.header('Content-Type') || '').includes('application/json')) {
      const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
      get = (k) => (typeof body?.[k] === 'string' ? (body[k] as string) : undefined);
      resources = [body?.resource].flat().filter((r): r is string => typeof r === 'string');
    } else {
      const form = new URLSearchParams(await c.req.text());
      get = (k) => form.get(k) ?? undefined;
      resources = form.getAll('resource');
    }

    const auth = await authenticateClient(
      db,
      { client_id: get('client_id'), client_secret: get('client_secret') },
      c.req.header('Authorization')
    );
    if (!auth.ok) return clientAuthFailed(c);
    const client = await loadClient(db, auth.clientId ?? '');
    if (!client) return oauthJsonError(c, 401, 'invalid_client', 'Unknown client_id');
    if (!(JSON.parse(client.grant_types) as string[]).includes(DEVICE_GRANT)) {
      return oauthJsonError(
        c,
        400,
        'unauthorized_client',
        `Register a client with grant_types ["${DEVICE_GRANT}", "refresh_token"] first`
      );
    }

    const picked = pickSingleResource(resources);
    if (!picked.ok) return oauthJsonError(c, 400, picked.error, picked.description);
    const app = picked.resource ? apps.byResource.get(picked.resource) : undefined;
    if (!picked.resource || !app) {
      return oauthJsonError(
        c,
        400,
        'invalid_target',
        picked.resource ? 'Unknown resource' : 'resource parameter is required'
      );
    }

    let scopes = computeGrantedScopes(app, parseScopeParam(get('scope')), undefined);
    if (scopes.length === 0) scopes = [...app.default_scopes];

    const created = await createDeviceCode(db, {
      clientId: client.client_id,
      appId: app.app_id,
      scope: scopes.join(' '),
      resource: picked.resource,
      ip: clientIp(c)
    });
    if (!created) return oauthJsonError(c, 429, 'slow_down', 'Too many requests. Try again in a minute.');

    const page = `${issuerOrigin(c.env.JWT_ISSUER!)}/device`;
    const userCode = formatUserCode(created.userCode);
    c.header('Cache-Control', 'no-store');
    return c.json({
      device_code: created.deviceCode,
      user_code: userCode,
      verification_uri: page,
      verification_uri_complete: `${page}?user_code=${userCode}`,
      expires_in: DEVICE_CODE_TTL_MS / 1000,
      interval: POLL_INTERVAL_SECONDS
    });
  } catch (err) {
    console.error('device authorization error', err);
    return oauthJsonError(c, 500, 'server_error', 'Device authorization failed');
  }
});

/** Where the user enters the code. A code in the link is only filled in, never submitted. */
deviceRoutes.get('/device', (c) => {
  const code = normalizeUserCode(c.req.query('user_code') ?? '').slice(0, 8);
  const page = renderDevicePage({
    nonce: newNonce(),
    userCode: code.length === 8 ? formatUserCode(code) : ''
  });
  return htmlResponse(page.html, page.headers);
});

deviceRoutes.post('/device', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    const apps = loadApps(c.env);
    if (!apps.ok) return c.text('Misconfigured', 500);

    const typed = (await c.req.parseBody()).user_code;
    const input = typeof typed === 'string' ? typed : '';
    const found = await findByUserCode(db, input, clientIp(c));
    if ('error' in found) {
      const tooMany = found.error === 'too_many';
      const page = renderDevicePage({
        nonce: newNonce(),
        userCode: input.slice(0, 20),
        error: tooMany
          ? 'Too many wrong codes. Try again in 10 minutes.'
          : "That code isn't valid. It may have expired. Check it, or ask your app for a new one."
      });
      return htmlResponse(page.html, page.headers, tooMany ? 429 : 400);
    }

    const { row } = found;
    const app = apps.byId.get(row.app_id);
    const client = await loadClient(db, row.client_id);
    if (!app || !client) return c.text('Unknown application', 400);
    return await beginSignIn(c, db, {
      app: validateAppLogo(app, c.env),
      client,
      redirectUri: '',
      state: null,
      codeChallenge: '',
      scopes: row.scope.split(' '),
      resource: row.resource,
      device: { hash: row.device_code_hash, userCode: formatUserCode(row.user_code) }
    });
  } catch (err) {
    console.error('device page error', err);
    return c.text('Internal Server Error', 500);
  }
});
