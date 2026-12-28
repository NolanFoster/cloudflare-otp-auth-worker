import { Hono } from 'hono';
import { Env } from '../../types/env';
import { loadApps, getLogoHosts } from '../config';
import { isAllowedLogoUrl } from '../apps';
import { fontResponse } from '../font';
import { sanitizeLogoSvg, svgImageResponse } from '../svg';

export const brandingRoutes = new Hono<{ Bindings: Env }>();

brandingRoutes.get('/assets/geist-1.woff2', () => fontResponse());

brandingRoutes.get('/branding/:appId/logo.svg', (c) => {
  const apps = loadApps(c.env);
  if (!apps.ok) {
    return c.text('Misconfigured', 500);
  }
  const app = apps.byId.get(c.req.param('appId'));
  if (!app?.logo_svg) {
    return c.text('Not Found', 404);
  }
  const svg = sanitizeLogoSvg(app.logo_svg);
  if (!svg) {
    return c.text('Invalid SVG', 400);
  }
  return svgImageResponse(svg);
});

/** Optional redirect helper for allowlisted logo_url (not required for <img src>). */
brandingRoutes.get('/branding/:appId/logo', (c) => {
  const apps = loadApps(c.env);
  if (!apps.ok) {
    return c.text('Misconfigured', 500);
  }
  const app = apps.byId.get(c.req.param('appId'));
  if (!app?.logo_url) {
    return c.text('Not Found', 404);
  }
  const hosts = getLogoHosts(c.env);
  if (!isAllowedLogoUrl(app.logo_url, hosts)) {
    return c.text('Forbidden', 403);
  }
  return c.redirect(app.logo_url, 302);
});
