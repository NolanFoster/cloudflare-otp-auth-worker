/**
 * Passkey management & enrollment HTML (CSP-nonce scripts, no inline handlers).
 */

import { escapeHtml } from '../oauth/base64';
import { htmlResponse, newNonce } from '../oauth/ui';

function b64HelpersJs(): string {
  return `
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
`;
}

function managementCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "img-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'"
  ].join('; ');
}

export function renderPasskeysListPage(opts: {
  appId: string;
  csrfToken: string;
  credentials: Array<{ credential_id: string; friendly_name: string | null }>;
}): Response {
  const nonce = newNonce();
  const appIdJson = JSON.stringify(opts.appId);
  const csrfJson = JSON.stringify(opts.csrfToken);

  const items = opts.credentials
    .map((cr) => {
      const id = escapeHtml(cr.credential_id);
      const name = escapeHtml(cr.friendly_name || 'Passkey');
      const idAttr = escapeHtml(cr.credential_id);
      return `<li data-credential-id="${idAttr}">
  <code>${id.slice(0, 12)}…</code>
  <span class="fname">${name}</span>
  <button type="button" class="pk-rename">Rename</button>
  <button type="button" class="pk-delete">Delete</button>
</li>`;
    })
    .join('');

  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/>
<title>Passkeys</title>
<style nonce="${nonce}">
body{font-family:system-ui,sans-serif;padding:24px;max-width:560px;margin:auto;color:#122}
li{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 0;border-bottom:1px solid #dde}
code{font-size:.85rem;background:#f4f6f8;padding:2px 6px;border-radius:4px}
button{cursor:pointer;padding:6px 10px;border-radius:6px;border:1px solid #ccd;background:#fff}
.err{color:#b00020;margin:12px 0}
a.btn{display:inline-block;margin-top:16px;padding:10px 14px;background:#2563eb;color:#fff;text-decoration:none;border-radius:8px}
</style></head>
<body>
<h1>Passkeys</h1>
<p id="pk-error" class="err" role="alert" hidden></p>
<ul id="pk-list">${items || '<li>No passkeys yet</li>'}</ul>
<p><a class="btn" href="/passkeys/enroll?app_id=${encodeURIComponent(opts.appId)}">Add passkey</a></p>
<script nonce="${nonce}">
(function () {
  var appId = ${appIdJson};
  var csrf = ${csrfJson};
  function setErr(msg) {
    var el = document.getElementById('pk-error');
    if (el) { el.textContent = msg; el.hidden = !msg; }
  }
  async function postJson(path, body) {
    var res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(Object.assign({ app_id: appId, csrf: csrf }, body))
    });
    return res;
  }
  document.getElementById('pk-list').addEventListener('click', function (ev) {
    var t = ev.target;
    if (!t || !t.classList) return;
    var li = t.closest('li[data-credential-id]');
    if (!li) return;
    var credentialId = li.getAttribute('data-credential-id');
    if (t.classList.contains('pk-delete')) {
      postJson('/passkeys/delete', { credential_id: credentialId })
        .then(function (res) {
          if (!res.ok) { setErr('Delete failed'); return; }
          window.location.reload();
        })
        .catch(function () { setErr('Delete failed'); });
    }
    if (t.classList.contains('pk-rename')) {
      var next = window.prompt('Friendly name', li.querySelector('.fname')?.textContent || '');
      if (next == null) return;
      postJson('/passkeys/rename', { credential_id: credentialId, friendly_name: next })
        .then(function (res) {
          if (!res.ok) { setErr('Rename failed'); return; }
          window.location.reload();
        })
        .catch(function () { setErr('Rename failed'); });
    }
  });
})();
</script>
</body></html>`;

  return htmlResponse(html, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': managementCsp(nonce),
    'Cache-Control': 'no-store'
  });
}

export function renderPasskeyEnrollPage(opts: {
  appId: string;
  csrfToken: string;
}): Response {
  const nonce = newNonce();
  const appIdJson = JSON.stringify(opts.appId);
  const csrfJson = JSON.stringify(opts.csrfToken);

  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/>
<title>Add passkey</title>
<style nonce="${nonce}">
body{font-family:system-ui,sans-serif;padding:24px;max-width:480px;margin:auto;color:#122}
label{display:block;margin:12px 0 6px;font-size:.9rem;color:#456}
input{width:100%;padding:10px;border:1px solid #ccd;border-radius:8px;box-sizing:border-box}
button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
.err{color:#b00020;margin:12px 0}
a{color:#2563eb}
</style></head>
<body>
<h1>Add passkey</h1>
<p id="enroll-error" class="err" role="alert" hidden></p>
<label for="friendly_name">Name (optional)</label>
<input id="friendly_name" type="text" maxlength="64" placeholder="Phone, laptop…" />
<button type="button" id="enroll-start">Create passkey</button>
<p><a href="/passkeys?app_id=${encodeURIComponent(opts.appId)}">Back to passkeys</a></p>
<script nonce="${nonce}">
(function () {
  var appId = ${appIdJson};
  var csrf = ${csrfJson};
  ${b64HelpersJs()}
  function setErr(msg) {
    var el = document.getElementById('enroll-error');
    if (el) { el.textContent = msg; el.hidden = !msg; }
  }
  async function enroll() {
    if (!window.PublicKeyCredential) {
      setErr('Passkeys are not supported in this browser.');
      return;
    }
    var startRes = await fetch('/passkeys/register/start', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ app_id: appId, csrf: csrf })
    });
    if (!startRes.ok) {
      setErr('Unable to start enrollment.');
      return;
    }
    var started = await startRes.json();
    var pub = started.options && started.options.publicKey ? started.options.publicKey : started.options;
    if (!pub || !pub.challenge) {
      setErr('Invalid enrollment challenge.');
      return;
    }
    var userId = pub.user && pub.user.id;
    var publicKey = Object.assign({}, pub, {
      challenge: b64urlToBuf(pub.challenge),
      user: pub.user ? Object.assign({}, pub.user, {
        id: typeof userId === 'string' ? b64urlToBuf(userId) : userId
      }) : pub.user,
      excludeCredentials: (pub.excludeCredentials || []).map(function (c) {
        return Object.assign({}, c, { id: typeof c.id === 'string' ? b64urlToBuf(c.id) : c.id });
      })
    });
    var cred = await navigator.credentials.create({ publicKey: publicKey });
    if (!cred) {
      setErr('Enrollment was cancelled.');
      return;
    }
    var attestation = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject)
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
    var friendly = (document.getElementById('friendly_name').value || '').trim();
    var finishRes = await fetch('/passkeys/register/finish', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        app_id: appId,
        csrf: csrf,
        challenge_id: started.challenge_id,
        friendly_name: friendly || undefined,
        response: attestation
      })
    });
    if (!finishRes.ok) {
      setErr('Enrollment failed.');
      return;
    }
    window.location.href = '/passkeys?app_id=' + encodeURIComponent(appId);
  }
  var btn = document.getElementById('enroll-start');
  if (btn) {
    btn.addEventListener('click', function () {
      enroll().catch(function () { setErr('Enrollment failed.'); });
    });
  }
})();
</script>
</body></html>`;

  return htmlResponse(html, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': managementCsp(nonce),
    'Cache-Control': 'no-store'
  });
}
