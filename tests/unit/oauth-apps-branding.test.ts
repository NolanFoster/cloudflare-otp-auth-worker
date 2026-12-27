import { describe, it, expect } from 'vitest';
import {
  parseAppsConfig,
  computeGrantedScopes,
  isAllowedLogoUrl,
  isValidAccentColor
} from '@/oauth/apps';
import { sanitizeLogoSvg } from '@/oauth/svg';
import { buildBrandedOtpEmail, renderSubjectTemplate } from '@/oauth/email-branding';
import { DEMO_APPS_CONFIG } from '../helpers/oauth-keys';

describe('APPS_CONFIG + branding', () => {
  it('parses apps and indexes by resource', () => {
    const parsed = parseAppsConfig(DEMO_APPS_CONFIG);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) {
      return;
    }
    expect(parsed.byId.get('demo')?.name).toBe('Demo App');
    expect(parsed.byResource.get('https://api.example.com')?.app_id).toBe('demo');
  });

  it('rejects default_resource when resources.length !== 1', () => {
    const bad = parseAppsConfig(
      JSON.stringify([
        {
          app_id: 'x',
          resources: ['https://a.example.com', 'https://b.example.com'],
          default_resource: 'https://a.example.com',
          name: 'X',
          accent_color: '#fff',
          support_email: 'a@example.com',
          allowed_scopes: ['read'],
          default_scopes: ['read']
        }
      ])
    );
    expect(bad.ok).toBe(false);
  });

  it('computes granted scopes as intersection', () => {
    const parsed = parseAppsConfig(DEMO_APPS_CONFIG);
    if (!parsed.ok) {
      throw new Error('parse failed');
    }
    const app = parsed.byId.get('demo')!;
    expect(computeGrantedScopes(app, ['read', 'admin'], ['read', 'write'])).toEqual(['read']);
    expect(computeGrantedScopes(app, undefined, undefined)).toEqual(['read']);
  });

  it('validates accent and logo_url allowlist', () => {
    expect(isValidAccentColor('#abc')).toBe(true);
    expect(isValidAccentColor('#gggggg')).toBe(false);
    expect(isAllowedLogoUrl('https://cdn.example.com/a.png', ['cdn.example.com'])).toBe(true);
    expect(isAllowedLogoUrl('http://cdn.example.com/a.png', ['cdn.example.com'])).toBe(false);
  });

  it('sanitizes SVG and strips script/handlers', () => {
    expect(sanitizeLogoSvg('<svg xmlns="http://www.w3.org/2000/svg"><script>x</script></svg>')).toBe(
      null
    );
    expect(sanitizeLogoSvg('<svg xmlns="http://www.w3.org/2000/svg" onclick="x"></svg>')).toBe(
      null
    );
    expect(
      sanitizeLogoSvg('<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>')
    ).toContain('<svg');
  });

  it('strips CR/LF from subjects and HTML-escapes bodies', () => {
    const subject = renderSubjectTemplate('code\r\n{{otp}}', {
      otp: '123456',
      app_name: 'Demo',
      email: 'u@example.com',
      expiry_minutes: 5,
      support_email: 's@example.com'
    });
    expect(subject).not.toMatch(/[\r\n]/);
    expect(subject).toContain('123456');

    const email = buildBrandedOtpEmail(
      {
        app_id: 'demo',
        resources: ['https://api.example.com'],
        name: 'Demo <script>',
        accent_color: '#2563eb',
        support_email: 'support@example.com',
        allowed_scopes: ['read'],
        default_scopes: ['read']
      },
      { email: 'a<b>@example.com', otp: '999111', expiryMinutes: 5, fromEmail: 'noreply@example.com' }
    );
    expect(email.htmlBody).toContain('Demo &lt;script&gt;');
    expect(email.htmlBody).toContain('a&lt;b&gt;@example.com');
    expect(email.subject).not.toMatch(/[\r\n]/);
  });
});
