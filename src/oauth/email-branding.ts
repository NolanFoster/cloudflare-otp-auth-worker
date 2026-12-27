/**
 * Per-app OTP email subject/body branding from trusted APPS_CONFIG only.
 */

import { escapeHtml, stripCrLf } from './base64';
import type { AppConfig } from './types';

export interface BrandedEmailContent {
  subject: string;
  fromEmail: string;
  fromDisplayName: string;
  htmlBody: string;
  textBody: string;
}

export function resolveFromEmail(
  app: AppConfig,
  verified: Set<string>,
  fallback: string
): string {
  if (app.from_email) {
    const lower = app.from_email.toLowerCase();
    if (verified.size === 0 || verified.has(lower)) {
      return app.from_email;
    }
  }
  return fallback;
}

export function renderSubjectTemplate(
  template: string | undefined,
  vars: {
    otp: string;
    app_name: string;
    email: string;
    expiry_minutes: number;
    support_email: string;
  }
): string {
  const tpl =
    template ||
    '{{otp}} is your {{app_name}} verification code';
  const rendered = tpl
    .replace(/\{\{otp\}\}/g, vars.otp)
    .replace(/\{\{app_name\}\}/g, vars.app_name)
    .replace(/\{\{email\}\}/g, vars.email)
    .replace(/\{\{expiry_minutes\}\}/g, String(vars.expiry_minutes))
    .replace(/\{\{support_email\}\}/g, vars.support_email);
  return stripCrLf(rendered);
}

export function buildBrandedOtpEmail(
  app: AppConfig,
  params: {
    email: string;
    otp: string;
    expiryMinutes: number;
    fromEmail: string;
  }
): BrandedEmailContent {
  const subject = renderSubjectTemplate(app.email_subject_template, {
    otp: params.otp,
    app_name: app.name,
    email: params.email,
    expiry_minutes: params.expiryMinutes,
    support_email: app.support_email
  });

  const safeApp = escapeHtml(app.name);
  const safeEmail = escapeHtml(params.email);
  const safeSupport = escapeHtml(app.support_email);
  const safeOtp = escapeHtml(params.otp);
  const accent = escapeHtml(app.accent_color);

  const htmlBody = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${safeApp} — verification</title></head>
<body style="margin:0;font-family:system-ui,-apple-system,sans-serif;line-height:1.5;background:#f4f4f5;color:#18181b;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;">Your ${safeApp} verification code is ${safeOtp}</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:24px 12px;">
    <tr><td align="center">
      <table role="presentation" width="100%" style="max-width:480px;background:#fff;border-radius:8px;padding:28px 24px;">
        <tr><td>
          <h1 style="margin:0 0 8px;font-size:20px;color:${accent};">${safeApp}</h1>
          <p style="margin:0 0 12px;font-size:15px;">Your verification code is:</p>
          <p style="margin:16px 0;font-size:28px;letter-spacing:0.2em;font-weight:700;text-align:center;">${safeOtp}</p>
          <p style="margin:0 0 12px;font-size:15px;">Enter it to sign in as <strong>${safeEmail}</strong>.</p>
          <p style="margin:0 0 20px;font-size:14px;color:#71717a;">This code expires in ${params.expiryMinutes} minutes.</p>
          <p style="margin:0;font-size:13px;color:#a1a1aa;">Questions? <a href="mailto:${safeSupport}">${safeSupport}</a></p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;

  const textBody = `Your ${app.name} verification code is ${params.otp}

Enter it to sign in as ${params.email}.

This code expires in ${params.expiryMinutes} minutes.

Support: ${app.support_email}`;

  return {
    subject,
    fromEmail: params.fromEmail,
    fromDisplayName: stripCrLf(app.name),
    htmlBody,
    textBody
  };
}
