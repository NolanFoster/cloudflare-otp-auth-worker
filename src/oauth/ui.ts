/**
 * Branded login & consent UI with strict security headers.
 */

import { escapeHtml } from './base64';
import type { AppConfig } from './types';

export function securityHeaders(opts: {
  nonce: string;
  formActionOrigins: string[];
}): HeadersInit {
  const formAction = ["'self'", ...opts.formActionOrigins].join(' ');
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${opts.nonce}'`,
    `style-src 'nonce-${opts.nonce}'`,
    "img-src 'self' data: https:",
    "font-src 'none'",
    "connect-src 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    `form-action ${formAction}`
  ].join('; ');

  return {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': csp,
    'Cache-Control': 'no-store'
  };
}

function logoImg(app: AppConfig, basePath: string): string {
  if (app.logo_svg) {
    return `<img class="logo" src="${escapeHtml(basePath)}/branding/${escapeHtml(app.app_id)}/logo.svg" alt="" width="48" height="48" />`;
  }
  if (app.logo_url) {
    return `<img class="logo" src="${escapeHtml(app.logo_url)}" alt="" width="48" height="48" />`;
  }
  return '';
}

function layout(opts: {
  app: AppConfig;
  nonce: string;
  title: string;
  body: string;
  basePath?: string;
}): string {
  const accent = escapeHtml(opts.app.accent_color);
  const name = escapeHtml(opts.app.name);
  const base = opts.basePath ?? '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>${escapeHtml(opts.title)} — ${name}</title>
<style nonce="${opts.nonce}">
:root { --accent: ${accent}; --bg: #0f1419; --card: #1a2332; --text: #e7ecf3; --muted: #8b9bb4; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; font-family: "Segoe UI", ui-sans-serif, system-ui, sans-serif;
  background: radial-gradient(1200px 600px at 10% -10%, color-mix(in srgb, var(--accent) 35%, transparent), transparent),
              linear-gradient(160deg, #0b1020, var(--bg) 40%, #121a24);
  color: var(--text); display: flex; align-items: center; justify-content: center; padding: 24px; }
.panel { width: 100%; max-width: 400px; }
.brand { display: flex; align-items: center; gap: 12px; margin-bottom: 20px; }
.brand h1 { margin: 0; font-size: 1.35rem; font-weight: 650; letter-spacing: -0.02em; }
.logo { border-radius: 10px; object-fit: contain; background: #fff; }
.card-inner { background: color-mix(in srgb, var(--card) 92%, black); border: 1px solid color-mix(in srgb, var(--accent) 25%, #2a3548);
  border-radius: 16px; padding: 28px 24px; box-shadow: 0 20px 50px rgba(0,0,0,.35); }
label { display: block; font-size: .85rem; color: var(--muted); margin-bottom: 6px; }
input[type=email], input[type=text] { width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #2f3b50;
  background: #0d1320; color: var(--text); font-size: 1rem; margin-bottom: 16px; }
input:focus { outline: 2px solid color-mix(in srgb, var(--accent) 70%, white); border-color: transparent; }
button, .btn { display: inline-flex; align-items: center; justify-content: center; width: 100%; padding: 12px 16px;
  border: 0; border-radius: 10px; background: var(--accent); color: #0b1020; font-weight: 650; font-size: 1rem; cursor: pointer; }
button.secondary { background: transparent; color: var(--text); border: 1px solid #3a465c; margin-top: 10px; }
.err { color: #ff8e8e; font-size: .9rem; margin-bottom: 12px; }
.muted { color: var(--muted); font-size: .9rem; margin: 0 0 16px; }
.scopes { list-style: none; padding: 0; margin: 0 0 16px; }
.scopes li { padding: 8px 0; border-bottom: 1px solid #2a3548; font-size: .95rem; }
.scopes label { display: flex; gap: 10px; align-items: flex-start; margin: 0; color: var(--text); font-size: .95rem; cursor: pointer; }
.scopes input { width: 18px; height: 18px; margin: 2px 0 0; flex: none; accent-color: var(--accent); }
.support { margin-top: 18px; font-size: .8rem; color: var(--muted); text-align: center; }
</style>
</head>
<body>
<main class="panel">
  <div class="brand">${logoImg(opts.app, base)}<h1>${name}</h1></div>
  <div class="card-inner">${opts.body}</div>
  <p class="support">Need help? <a href="mailto:${escapeHtml(opts.app.support_email)}" style="color:var(--accent)">${escapeHtml(opts.app.support_email)}</a></p>
</main>
</body>
</html>`;
}

/** CSP-nonce-scoped WebAuthn assertion ceremony for branded login. */
function passkeyLoginScript(opts: {
  nonce: string;
  authRequestId: string;
  csrfToken: string;
}): string {
  const authRequestId = JSON.stringify(opts.authRequestId);
  const csrf = JSON.stringify(opts.csrfToken);
  return `<script nonce="${opts.nonce}">
(function () {
  function b64urlToBuf(s) {
    var pad = '='.repeat((4 - (s.length % 4)) % 4);
    var b64 = (s + pad).replace(/-/g, '+').replace(/_/g, '/');
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  }
  function setErr(msg) {
    var el = document.getElementById('passkey-error');
    if (el) { el.textContent = msg; el.hidden = false; }
  }
  async function runPasskeyLogin() {
    if (!window.PublicKeyCredential) {
      setErr('Passkeys are not supported in this browser.');
      return;
    }
    var emailEl = document.getElementById('email');
    var email = emailEl && emailEl.value ? emailEl.value.trim() : '';
    var qs = 'auth_request_id=' + encodeURIComponent(${authRequestId});
    if (email) qs += '&email=' + encodeURIComponent(email);
    var startRes = await fetch('/passkeys/login/start?' + qs, { credentials: 'same-origin' });
    if (!startRes.ok) {
      setErr('Unable to start passkey sign-in.');
      return;
    }
    var started = await startRes.json();
    var pub = started.options && started.options.publicKey ? started.options.publicKey : started.options;
    if (!pub || !pub.challenge) {
      setErr('Invalid passkey challenge.');
      return;
    }
    var publicKey = Object.assign({}, pub, {
      challenge: b64urlToBuf(pub.challenge),
      allowCredentials: (pub.allowCredentials || []).map(function (c) {
        return Object.assign({}, c, { id: typeof c.id === 'string' ? b64urlToBuf(c.id) : c.id });
      })
    });
    var cred = await navigator.credentials.get({ publicKey: publicKey });
    if (!cred) {
      setErr('Passkey sign-in was cancelled.');
      return;
    }
    var assertion = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        authenticatorData: bufToB64url(cred.response.authenticatorData),
        signature: bufToB64url(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
    var finishRes = await fetch('/passkeys/login/finish', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge_id: started.challenge_id,
        auth_request_id: ${authRequestId},
        csrf: ${csrf},
        response: assertion
      })
    });
    if (!finishRes.ok) {
      setErr('Passkey authentication failed.');
      return;
    }
    window.location.href = '/authorize/continue?auth_request_id=' + encodeURIComponent(${authRequestId});
  }
  var btn = document.getElementById('passkey-login');
  if (btn) {
    btn.addEventListener('click', function () {
      runPasskeyLogin().catch(function () { setErr('Passkey sign-in failed.'); });
    });
  }
})();
</script>`;
}

export function renderLoginPage(opts: {
  app: AppConfig;
  authRequestId: string;
  csrfToken: string;
  nonce: string;
  error?: string;
  email?: string;
  passkeysEnabled?: boolean;
  basePath?: string;
}): { html: string; headers: HeadersInit } {
  const err = opts.error ? `<p class="err" role="alert">${escapeHtml(opts.error)}</p>` : '';
  const passkeyBtn = opts.passkeysEnabled
    ? `<p id="passkey-error" class="err" role="alert" hidden></p>
<button type="button" class="secondary" id="passkey-login">Sign in with passkey</button>`
    : '';
  const passkeyScript = opts.passkeysEnabled
    ? passkeyLoginScript({
        nonce: opts.nonce,
        authRequestId: opts.authRequestId,
        csrfToken: opts.csrfToken
      })
    : '';
  const body = `
${err}
<p class="muted">Sign in to continue to the application.</p>
<form method="POST" action="/authorize/login" id="login-form">
  <input type="hidden" name="auth_request_id" value="${escapeHtml(opts.authRequestId)}" />
  <input type="hidden" name="csrf" value="${escapeHtml(opts.csrfToken)}" />
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username webauthn" required value="${escapeHtml(opts.email ?? '')}" />
  <button type="submit" name="action" value="otp">Continue with email</button>
</form>
${passkeyBtn}
${passkeyScript}`;
  const html = layout({
    app: opts.app,
    nonce: opts.nonce,
    title: 'Sign in',
    body,
    basePath: opts.basePath
  });
  return {
    html,
    headers: securityHeaders({ nonce: opts.nonce, formActionOrigins: [] })
  };
}

export function renderOtpPage(opts: {
  app: AppConfig;
  authRequestId: string;
  csrfToken: string;
  nonce: string;
  email: string;
  error?: string;
}): { html: string; headers: HeadersInit } {
  const err = opts.error ? `<p class="err" role="alert">${escapeHtml(opts.error)}</p>` : '';
  const body = `
${err}
<p class="muted">Enter the code sent to <strong>${escapeHtml(opts.email)}</strong>.</p>
<form method="POST" action="/authorize/otp">
  <input type="hidden" name="auth_request_id" value="${escapeHtml(opts.authRequestId)}" />
  <input type="hidden" name="csrf" value="${escapeHtml(opts.csrfToken)}" />
  <label for="otp">Verification code</label>
  <input id="otp" name="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required maxlength="6" />
  <button type="submit">Verify</button>
  <button type="submit" class="secondary" name="action" value="resend" formnovalidate>Resend code</button>
</form>`;
  return {
    html: layout({ app: opts.app, nonce: opts.nonce, title: 'Enter code', body }),
    headers: securityHeaders({ nonce: opts.nonce, formActionOrigins: [] })
  };
}

export function renderConsentPage(opts: {
  app: AppConfig;
  authRequestId: string;
  csrfToken: string;
  nonce: string;
  clientName: string;
  scopes: string[];
  redirectUri: string;
  error?: string;
}): { html: string; headers: HeadersInit } {
  const err = opts.error ? `<p class="err" role="alert">${escapeHtml(opts.error)}</p>` : '';
  // Each scope posts its own field, so the user can grant only some of them.
  const single = opts.scopes.length === 1;
  const scopes = opts.scopes
    .map((s) => {
      const name = escapeHtml(`grant:${s}`);
      const text = escapeHtml(opts.app.scope_descriptions?.[s] ?? s);
      return single
        ? `<li><input type="hidden" name="${name}" value="1" />${text}</li>`
        : `<li><label><input type="checkbox" name="${name}" value="1" checked /><span>${text}</span></label></li>`;
    })
    .join('');
  let redirectOrigin = '';
  try {
    redirectOrigin = new URL(opts.redirectUri).origin;
  } catch {
    redirectOrigin = '';
  }
  const body = `
${err}
<p class="muted"><strong>${escapeHtml(opts.clientName)}</strong> requests access:</p>
<form method="POST" action="/authorize/consent">
  <ul class="scopes">${scopes}</ul>
  <input type="hidden" name="auth_request_id" value="${escapeHtml(opts.authRequestId)}" />
  <input type="hidden" name="csrf" value="${escapeHtml(opts.csrfToken)}" />
  <button type="submit" name="decision" value="approve">Allow</button>
  <button type="submit" class="secondary" name="decision" value="deny">Deny</button>
</form>`;
  return {
    html: layout({ app: opts.app, nonce: opts.nonce, title: 'Consent', body }),
    headers: securityHeaders({
      nonce: opts.nonce,
      formActionOrigins: redirectOrigin ? [redirectOrigin] : []
    })
  };
}

export function htmlResponse(html: string, headers: HeadersInit, status = 200): Response {
  return new Response(html, { status, headers });
}

export function newNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
