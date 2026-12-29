import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseAppsConfig, parseVerifiedFromEmails } from '../../src/oauth/apps';

// Pushing to main deploys this file, so a mistake in it would break sign-in for every app.
const toml = readFileSync(resolve(__dirname, '../../wrangler.production.toml'), 'utf8');

describe('wrangler.production.toml', () => {
  const parsed = parseAppsConfig(toml.match(/^APPS_CONFIG = \'\'\'(.*)\'\'\'$/m)?.[1]);

  it('has a valid APPS_CONFIG with both hosted apps', () => {
    expect(parsed).toMatchObject({ ok: true });
    expect(parsed.ok && parsed.apps.map((a) => a.app_id)).toEqual(['memory', 'knowledge']);
  });

  it('sends only from verified addresses', () => {
    const verified = parseVerifiedFromEmails(toml.match(/^VERIFIED_FROM_EMAILS = "(.*)"$/m)?.[1]);
    for (const app of parsed.ok ? parsed.apps : []) {
      expect(verified.has(app.from_email!.toLowerCase())).toBe(true);
    }
  });

  it('holds no secrets', () => {
    expect(toml).not.toMatch(/^\s*\w*(SECRET|SIGNING_KEY|RETRY_KEY|PASSWORD|API_KEY)\w*\s*=/m);
    expect(toml).not.toMatch(/PRIVATE KEY/);
  });
});
