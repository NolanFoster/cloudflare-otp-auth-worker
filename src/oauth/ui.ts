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

function logoImg(app: AppConfig, basePath: string): string {
  if (app.logo_svg) {
    return `<img class="logo" src="${escapeHtml(basePath)}/branding/${escapeHtml(app.app_id)}/logo.svg" alt="" width="48" height="48" />`;
  }
  if (app.logo_url) {
    return `<img class="logo" src="${escapeHtml(app.logo_url)}" alt="" width="48" height="48" />`;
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

const GLASS_OPACITY = 0.88;

/**
 * Colours for one app, from an accent that can be any hex value. The accent is
 * darkened or lightened only as far as its text needs to stay readable.
 */
export function accentTints(hex: string) {
  const accent = parseHex(hex);
  const until = (toward: Rgb, ok: (c: Rgb) => boolean): Rgb => {
    for (let share = 1; share > 0; share -= 0.04) {
      const c = mix(accent, toward, share);
      if (ok(c)) return c;
    }
    return toward;
  };
  const css = (c: Rgb) => `rgb(${c.join(' ')})`;
  const washLight = mix(accent, WHITE, 0.24);
  const washDark = mix(accent, [9, 13, 19], 0.2);
  // White text sits on the glass, which at worst has white behind it.
  const glass = until(BLACK, (c) => contrast(WHITE, mix(c, WHITE, GLASS_OPACITY)) >= 4.6);
  return {
    glass: `rgb(${glass.join(' ')} / ${GLASS_OPACITY})`,
    onLight: css(until(BLACK, (c) => contrast(c, washLight) >= 4.6)),
    onDark: css(until(WHITE, (c) => contrast(c, washDark) >= 5.4)),
    washLight: css(washLight),
    washDark: css(washDark)
  };
}

function layout(opts: {
  app: AppConfig;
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
:root { color-scheme: light dark; --tint: ${tint.glass}; --accent: ${tint.onLight}; --wash: ${tint.washLight};
  --bg: #eaf0f4; --cool: #cbdaf6; --warm: #f4e6d2; --ink: #11161a; --muted: #434e58; --line: rgb(255 255 255 / .75); --rule: rgb(25 45 70 / .16); --edge: #66717c;
  --paper: rgb(255 255 255 / .7); --clear: rgb(255 255 255 / .42); --hover: rgb(255 255 255 / .72); --well: rgb(255 255 255 / .6); --track: rgb(25 45 70 / .14); --drop: rgb(20 40 70 / .15); --danger: #a51f14;
  --rim: inset 0 1px 1px rgb(255 255 255 / .95), inset 1px 0 1px rgb(255 255 255 / .55), inset -1px -1px 1px rgb(255 255 255 / .45), inset 0 -8px 14px -10px rgb(255 255 255 / .8);
  --tint-rim: inset 0 1px 1px rgb(255 255 255 / .65), inset 1px 0 1px rgb(255 255 255 / .22), inset -1px -1px 1px rgb(255 255 255 / .28), inset 0 -10px 16px -12px rgb(255 255 255 / .7); }
@media (prefers-color-scheme: dark) { :root { --accent: ${tint.onDark}; --wash: ${tint.washDark};
  --bg: #090d13; --cool: #15274a; --warm: #2e2213; --ink: #ebeff3; --muted: #b5bfc9; --line: rgb(255 255 255 / .14); --rule: rgb(255 255 255 / .12); --edge: #8a949f;
  --paper: rgb(22 28 38 / .7); --clear: rgb(255 255 255 / .09); --hover: rgb(255 255 255 / .15); --well: rgb(0 0 0 / .3); --track: rgb(0 0 0 / .4); --drop: rgb(0 0 0 / .4); --danger: #ffa198;
  --rim: inset 0 1px 1px rgb(255 255 255 / .28), inset 1px 0 1px rgb(255 255 255 / .1), inset -1px -1px 1px rgb(255 255 255 / .1), inset 0 -8px 14px -10px rgb(255 255 255 / .16); } }
@media (prefers-reduced-transparency: reduce) { :root { --paper: #fdfeff; --clear: #fff; --hover: #eef2f6; --well: #fff; } }
@media (prefers-reduced-transparency: reduce) and (prefers-color-scheme: dark) { :root { --paper: #1a212c; --clear: #2a323e; --hover: #353e4b; --well: #0c1016; } }
@media (prefers-contrast: more) { :root { --edge: var(--ink); --line: var(--ink); --muted: var(--ink); } }
* { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html { background: var(--bg); }
body { margin: 0; min-height: 100vh; min-height: 100dvh; display: flex; align-items: center; justify-content: center; padding: 24px 16px;
  color: var(--ink); font: 16px/1.5 Geist, system-ui, -apple-system, "Segoe UI", sans-serif; -webkit-tap-highlight-color: transparent; }
/* The colour the glass looks through. A fixed layer, because iOS ignores background-attachment. */
body::before { content: ""; position: fixed; inset: 0; z-index: -1;
  background: radial-gradient(70vmax 60vmax at 10% 0%, var(--wash), transparent), radial-gradient(60vmax 55vmax at 100% 30%, var(--cool), transparent), radial-gradient(55vmax 50vmax at 30% 100%, var(--warm), transparent); }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
a { color: var(--accent); }
.panel { width: 100%; max-width: 420px; }
.brand { display: flex; align-items: center; gap: 12px; min-height: 60px; padding: 8px 22px; margin-bottom: 14px; color: #fff; background: var(--tint);
  border: 1px solid rgb(255 255 255 / .35); border-radius: 30px; box-shadow: var(--tint-rim), 0 8px 24px var(--drop); }
.brand:has(.logo) { padding-inline-start: 10px; }
.brand h1 { margin: 0; font-size: 1.1875rem; line-height: 1.25; font-weight: 700; overflow-wrap: anywhere; }
.logo { flex: none; width: 42px; height: 42px; border-radius: 21px; object-fit: contain; background: #fff; }
.card-inner { background: var(--paper); border: 1px solid var(--line); border-radius: 28px; padding: 26px 24px 24px; box-shadow: var(--rim), 0 10px 32px var(--drop); }
label { display: block; font-weight: 600; margin-bottom: 6px; }
input[type=email], input[type=text] { width: 100%; min-height: 50px; padding: 10px 18px; margin-bottom: 16px; font: inherit; color: inherit;
  background: var(--well); border: 1px solid var(--edge); border-radius: 25px; box-shadow: inset 0 1px 4px var(--drop); }
#otp { font-size: 1.375rem; letter-spacing: .28em; font-variant-numeric: tabular-nums; }
button { display: flex; align-items: center; justify-content: center; width: 100%; min-height: 48px; padding: 10px 18px; font: inherit; font-weight: 600; cursor: pointer;
  color: #fff; background: var(--tint); border: 1px solid rgb(255 255 255 / .35); border-radius: 24px; box-shadow: var(--tint-rim), 0 4px 14px var(--drop); transition: transform .18s ease, box-shadow .18s ease, background-color .18s ease; }
button.secondary { margin-top: 10px; color: var(--ink); background: var(--clear); border-color: var(--line); box-shadow: var(--rim), 0 3px 10px var(--drop); }
@media (hover: hover) { button.secondary:hover { background: var(--hover); } }
button:active { transform: scale(.98); }
.err { color: var(--danger); font-weight: 600; margin: 0 0 14px; }
.muted { margin: 0 0 18px; overflow-wrap: anywhere; }
.scopes { list-style: none; padding: 0; margin: 0 0 20px; }
.scopes li { padding: 12px 0; }
.scopes li + li { border-top: 1px solid var(--rule); }
.scopes label { display: flex; gap: 14px; align-items: center; min-height: 32px; margin: 0; font-weight: 400; cursor: pointer; }
.scopes input[type=checkbox] { appearance: none; -webkit-appearance: none; flex: none; position: relative; width: 52px; height: 30px; margin: 0; border: 1px solid var(--edge); border-radius: 15px; background: var(--track); cursor: pointer; }
.scopes input[type=checkbox]::before { content: ""; position: absolute; top: 2px; left: 2px; width: 24px; height: 24px; border-radius: 50%; background: #fff; box-shadow: 0 0 0 1px rgb(0 0 0 / .3), 0 2px 5px rgb(0 0 0 / .3); transition: transform .15s ease; }
.scopes input[type=checkbox]:checked { background: var(--tint); }
.scopes input[type=checkbox]:checked::before { transform: translateX(22px); }
.support { margin: 18px 0 0; font-size: .875rem; color: var(--muted); text-align: center; overflow-wrap: anywhere; }
@media (forced-colors: active) { .scopes input[type=checkbox] { appearance: auto; -webkit-appearance: auto; } .scopes input[type=checkbox]::before { display: none; } }
@media (prefers-reduced-motion: reduce) { *, ::before { transition: none !important; } }
</style>
</head>
<body>
<main class="panel">
  <div class="brand">${logoImg(opts.app, base)}<h1>${name}</h1></div>
  <div class="card-inner">${opts.body}</div>
  <p class="support">Need help? <a href="mailto:${escapeHtml(opts.app.support_email)}">${escapeHtml(opts.app.support_email)}</a></p>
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
