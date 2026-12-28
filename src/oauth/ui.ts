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
    "font-src 'self'",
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

type Brand = Pick<AppConfig, 'name' | 'accent_color' | 'support_email'> & Partial<AppConfig>;

function logoImg(app: Brand, basePath: string): string {
  if (app.logo_svg) {
    return `<img class="logo" src="${escapeHtml(basePath)}/branding/${escapeHtml(app.app_id ?? '')}/logo.svg" alt="" width="64" height="64" />`;
  }
  if (app.logo_url) {
    return `<img class="logo" src="${escapeHtml(app.logo_url)}" alt="" width="64" height="64" />`;
  }
  return '';
}

type Rgb = [number, number, number];

const WHITE: Rgb = [255, 255, 255];
const BLACK: Rgb = [0, 0, 0];

function parseHex(hex: string): Rgb {
  const h = hex.length === 4 ? hex.replace(/[0-9a-f]/gi, '$&$&') : hex;
  return [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)) as Rgb;
}

function mix(a: Rgb, b: Rgb, share: number): Rgb {
  return a.map((v, i) => Math.round(v * share + b[i] * (1 - share))) as Rgb;
}

/** WCAG contrast ratio. */
export function contrast(a: Rgb, b: Rgb): number {
  const [x, y] = [a, b].map((c) => {
    const [r, g, bl] = c.map((v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  });
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

const SHEET: Rgb = [255, 255, 255];
const SHEET_DARK: Rgb = [28, 28, 30];

/**
 * Colours for one app, from an accent that can be any hex value. The accent is
 * darkened or lightened only as far as its text needs to stay readable.
 */
export function accentTints(hex: string) {
  const accent = parseHex(hex);
  const until = (toward: Rgb, ok: (c: Rgb) => boolean): string => {
    for (let share = 1; share > 0; share -= 0.04) {
      const c = mix(accent, toward, share);
      if (ok(c)) return `rgb(${c.join(' ')})`;
    }
    return `rgb(${toward.join(' ')})`;
  };
  return {
    /** Behind white text. */
    fill: until(BLACK, (c) => contrast(WHITE, c) >= 4.6),
    onLight: until(BLACK, (c) => contrast(c, mix(SHEET, BLACK, 0.96)) >= 4.6),
    onDark: until(WHITE, (c) => contrast(c, SHEET_DARK) >= 5)
  };
}

function layout(opts: {
  app: Brand;
  nonce: string;
  title: string;
  body: string;
  basePath?: string;
}): string {
  const tint = accentTints(opts.app.accent_color);
  const name = escapeHtml(opts.app.name);
  const base = opts.basePath ?? '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>${escapeHtml(opts.title)} — ${name}</title>
<link rel="preload" href="/assets/geist-1.woff2" as="font" type="font/woff2" crossorigin/>
<style nonce="${opts.nonce}">
@font-face { font-family: Geist; src: url(/assets/geist-1.woff2) format("woff2"); font-weight: 100 900; font-display: swap; }
:root { color-scheme: light dark; --tint: ${tint.fill}; --accent: ${tint.onLight};
  --bg: #f5f5f7; --card: #fff; --ink: #1d1d1f; --muted: #66666b; --rule: rgb(0 0 0 / .09); --edge: #86868b; --fill: #e8e8ed; --fill-on: #dedee3; --danger: #c80014; }
@media (prefers-color-scheme: dark) { :root { --accent: ${tint.onDark};
  --bg: #000; --card: #1c1c1e; --ink: #f5f5f7; --muted: #a1a1a6; --rule: rgb(255 255 255 / .12); --edge: #7c7c82; --fill: #2c2c2e; --fill-on: #3a3a3c; --danger: #ff8178; } }
@media (prefers-contrast: more) { :root { --edge: var(--ink); --rule: var(--ink); --muted: var(--ink); } }
* { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html { background: var(--bg); -webkit-text-size-adjust: 100%; }
body { margin: 0; min-height: 100vh; min-height: 100dvh; display: flex; align-items: center; justify-content: center; padding: 32px 16px;
  color: var(--ink); font: 16px/1.5 Geist, system-ui, -apple-system, "Segoe UI", sans-serif; letter-spacing: -.006em; -webkit-font-smoothing: antialiased; -webkit-tap-highlight-color: transparent; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
a { color: var(--accent); text-underline-offset: 3px; }
.panel { width: 100%; max-width: 420px; }
.card { background: var(--card); border-radius: 28px; padding: 40px clamp(22px, 7vw, 36px) 36px; }
.brand { display: flex; flex-direction: column; align-items: center; gap: 18px; margin-bottom: 10px; text-align: center; }
.brand h1 { margin: 0; font-size: 1.75rem; line-height: 1.15; font-weight: 650; letter-spacing: -.035em; overflow-wrap: anywhere; text-wrap: balance; }
.logo { width: 64px; height: 64px; border-radius: 17px; object-fit: contain; }
label { display: block; font-size: .9375rem; font-weight: 500; margin-bottom: 8px; }
input[type=email], input[type=text] { width: 100%; min-height: 50px; padding: 12px 16px; margin-bottom: 18px; font: inherit; letter-spacing: inherit; color: inherit;
  background: var(--card); border: 1px solid var(--edge); border-radius: 12px; }
input[type=email]:focus, input[type=text]:focus { outline: 2px solid var(--accent); outline-offset: -1px; border-color: var(--accent); }
#otp, #user_code { min-height: 58px; padding-inline: 16px 6px; font-size: 1.625rem; font-weight: 500; letter-spacing: .3em; text-align: center; font-variant-numeric: tabular-nums; }
button { display: flex; align-items: center; justify-content: center; width: 100%; min-height: 50px; padding: 10px 20px; border: 0; border-radius: 25px; font: inherit; letter-spacing: inherit; font-weight: 500; cursor: pointer;
  color: #fff; background: var(--tint); transition: transform .2s ease, background-color .2s ease; }
button.secondary { margin-top: 10px; color: var(--ink); background: var(--fill); }
@media (hover: hover) { button.secondary:hover { background: var(--fill-on); } }
button:active { transform: scale(.98); }
.err { color: var(--danger); font-size: .9375rem; font-weight: 500; margin: 0 0 16px; text-align: center; }
.muted { margin: 0 0 28px; color: var(--muted); text-align: center; overflow-wrap: anywhere; text-wrap: balance; }
.muted.last { margin-bottom: 0; }
.muted strong { color: var(--ink); font-weight: 600; }
#user_code { letter-spacing: .12em; text-transform: uppercase; }
.code { margin: 0 0 14px; font-size: 1.625rem; font-weight: 600; letter-spacing: .1em; text-align: center; }
.scopes { list-style: none; padding: 0; margin: 0 0 28px; border-block: 1px solid var(--rule); }
.scopes li { padding: 14px 0; }
.scopes li + li { border-top: 1px solid var(--rule); }
.scopes label { display: flex; flex-direction: row-reverse; justify-content: space-between; gap: 18px; align-items: center; min-height: 32px; margin: 0; font-size: 1rem; font-weight: 400; cursor: pointer; }
.scopes input[type=checkbox] { appearance: none; -webkit-appearance: none; flex: none; position: relative; width: 51px; height: 31px; margin: 0; border: 1px solid var(--edge); border-radius: 16px; background: var(--fill); cursor: pointer; transition: background-color .2s ease; }
.scopes input[type=checkbox]::before { content: ""; position: absolute; top: 2px; left: 2px; width: 25px; height: 25px; border-radius: 50%; background: #fff; box-shadow: 0 1px 1px rgb(0 0 0 / .1), 0 3px 8px rgb(0 0 0 / .18); transition: transform .2s ease; }
.scopes input[type=checkbox]:checked { background: var(--tint); border-color: var(--tint); }
.scopes input[type=checkbox]:checked::before { transform: translateX(20px); }
.support { margin: 22px 0 0; font-size: .875rem; color: var(--muted); text-align: center; overflow-wrap: anywhere; }
@media (forced-colors: active) { .scopes input[type=checkbox] { appearance: auto; -webkit-appearance: auto; } .scopes input[type=checkbox]::before { display: none; } }
@media (prefers-reduced-motion: reduce) { *, ::before { transition: none !important; } }
</style>
</head>
<body>
<main class="panel">
  <div class="card">
  <div class="brand">${logoImg(opts.app, base)}<h1>${name}</h1></div>
  ${opts.body}</div>
  ${
    opts.app.support_email
      ? `<p class="support">Need help? <a href="mailto:${escapeHtml(opts.app.support_email)}">${escapeHtml(opts.app.support_email)}</a></p>`
      : ''
  }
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
  /** Set when approving a device: the code that device shows. */
  deviceUserCode?: string;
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
        : `<li><label><input type="checkbox" name="${name}" value="1" checked role="switch" /><span>${text}</span></label></li>`;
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
${
  opts.deviceUserCode
    ? `<p class="muted"><strong>${escapeHtml(opts.clientName)}</strong> wants access from another device or app. Allow it only if you started this and it shows this code:</p>
<p class="code">${escapeHtml(opts.deviceUserCode)}</p>`
    : `<p class="muted"><strong>${escapeHtml(opts.clientName)}</strong> requests access:</p>`
}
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

/** Where a person types the code their device or app shows. */
export function renderDevicePage(opts: {
  nonce: string;
  userCode: string;
  error?: string;
}): { html: string; headers: HeadersInit } {
  const err = opts.error ? `<p class="err" role="alert">${escapeHtml(opts.error)}</p>` : '';
  const body = `
${err}
<p class="muted">Enter the code shown by the app you want to connect. If someone else sent you this link or code, close this page.</p>
<form method="POST" action="/device">
  <label for="user_code">Code</label>
  <input id="user_code" name="user_code" type="text" autocomplete="off" autocapitalize="characters" spellcheck="false" required maxlength="20" value="${escapeHtml(opts.userCode)}" />
  <button type="submit">Continue</button>
</form>`;
  return {
    html: layout({
      app: { name: 'Connect an app', accent_color: '#0071e3', support_email: '' },
      nonce: opts.nonce,
      title: 'Enter code',
      body
    }),
    headers: securityHeaders({ nonce: opts.nonce, formActionOrigins: [] })
  };
}

export function renderDeviceResultPage(opts: {
  app: AppConfig;
  nonce: string;
  clientName: string;
  result: 'approved' | 'denied' | 'expired';
}): { html: string; headers: HeadersInit } {
  const client = `<strong>${escapeHtml(opts.clientName)}</strong>`;
  const [title, text] = {
    approved: ['Connected', `${client} is connected. You can close this page and go back to it.`],
    denied: ['Not connected', `${client} was not given access. You can close this page.`],
    expired: ['Code expired', `This code expired or was already used. Ask ${client} for a new one.`]
  }[opts.result];
  return {
    html: layout({
      app: opts.app,
      nonce: opts.nonce,
      title,
      body: `<p class="muted last" role="status">${text}</p>`
    }),
    headers: securityHeaders({ nonce: opts.nonce, formActionOrigins: [] })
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
