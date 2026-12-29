import { Hono } from 'hono';
import { Env } from '../../types/env';
import { registerClient } from '../dcr';
import { clientIp, dcrMaxClients, dcrMaxClientsPerIp, requireAuthDb } from '../config';

export const registerRoutes = new Hono<{ Bindings: Env }>();

registerRoutes.post('/register', async (c) => {
  try {
    const db = requireAuthDb(c.env);
    let body: Record<string, unknown>;
    try {
      body = await c.req.json();
    } catch {
      return c.json(
        { error: 'invalid_client_metadata', error_description: 'Invalid JSON body' },
        400
      );
    }

    const result = await registerClient(db, body, {
      ip: clientIp(c),
      maxClients: dcrMaxClients(c.env),
      maxClientsPerIp: dcrMaxClientsPerIp(c.env)
    });

    if (!result.ok) {
      console.warn('DCR rejected', result.error, result.error_description);
      return c.json(
        { error: result.error, error_description: result.error_description },
        result.status as 400
      );
    }

    return c.json(
      {
        client_id: result.client_id,
        ...(result.client_secret && {
          client_secret: result.client_secret,
          client_secret_expires_at: 0
        }),
        client_name: result.client_name,
        client_uri: result.client_uri,
        logo_uri: result.logo_uri,
        redirect_uris: result.redirect_uris,
        token_endpoint_auth_method: result.token_endpoint_auth_method,
        grant_types: result.grant_types,
        response_types: result.response_types,
        client_id_issued_at: result.client_id_issued_at
      },
      201,
      { 'Cache-Control': 'no-store' }
    );
  } catch (err) {
    console.error('DCR error', err);
    return c.json(
      { error: 'server_error', error_description: 'Registration failed' },
      500
    );
  }
});
