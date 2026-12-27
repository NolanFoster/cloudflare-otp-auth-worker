import { Hono } from 'hono';
import { Env } from '../../types/env';
import {
  buildAuthorizationServerMetadata,
  buildOpenIdConfiguration
} from '../discovery';
import { collectPublicJwks, jwksResponse } from '../jwks';

export const wellKnownRoutes = new Hono<{ Bindings: Env }>();

wellKnownRoutes.get('/.well-known/oauth-authorization-server', (c) => {
  try {
    const doc = buildAuthorizationServerMetadata(c.env);
    return c.json(doc, 200, { 'Cache-Control': 'public, max-age=60' });
  } catch (err) {
    console.error(err);
    return c.json({ error: 'server_error' }, 500);
  }
});

wellKnownRoutes.get('/.well-known/openid-configuration', (c) => {
  try {
    const doc = buildOpenIdConfiguration(c.env);
    return c.json(doc, 200, { 'Cache-Control': 'public, max-age=60' });
  } catch (err) {
    console.error(err);
    return c.json({ error: 'server_error' }, 500);
  }
});

wellKnownRoutes.get('/.well-known/jwks.json', async (c) => {
  try {
    const keys = await collectPublicJwks(c.env);
    return jwksResponse(keys);
  } catch (err) {
    console.error(err);
    return c.json({ error: 'server_error' }, 500);
  }
});
