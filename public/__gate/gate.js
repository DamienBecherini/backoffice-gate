// Gate pages: passkeys through the WebAuthn API, fallback sign-in, enrollment. Talks to /__gate/api.php in JSON.
'use strict';

const toBuffer = (text) => {
  const base64 = text.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(text.length / 4) * 4, '=');
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)).buffer;
};
const toText = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Translations of the texts below, handed over by the page (English text → translation).
const i18n = JSON.parse(document.body.dataset.i18n || '{}');
const t = (text, n = '') => (i18n[text] || text).replace(':n', n);

const message = (text, isError = true) => {
  const box = document.querySelector('.message');
  box.textContent = text;
  box.classList.toggle('error', isError);
};

async function api(action, body = {}) {
  const response = await fetch('/__gate/api.php?action=' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({ error: t('Unexpected answer from the server.') }));
  if (!response.ok) throw new Error(data.error || t('Error :n', response.status));
  return data;
}

const webAuthnError = (error) => error.name === 'NotAllowedError'
  ? t('Cancelled, or no passkey for this site on this device.')
  : error.message;

// user: a name to ask the passkey with, for a device that finds its passkey only when the site names the person.
async function passkeyLogin(next, token = '', fallback = false, user = '') {
  const { ceremony, options } = await api('login-options', { token, user });
  const publicKey = options.publicKey;
  publicKey.challenge = toBuffer(publicKey.challenge);
  (publicKey.allowCredentials || []).forEach((c) => { c.id = toBuffer(c.id); });
  const credential = await navigator.credentials.get({ publicKey });
  const r = credential.response;
  return api('login-finish', {
    ceremony, next, token, fallback,
    id: toText(credential.rawId),
    clientDataJSON: toText(r.clientDataJSON),
    authenticatorData: toText(r.authenticatorData),
    signature: toText(r.signature),
    userHandle: r.userHandle ? toText(r.userHandle) : '',
  });
}

async function passkeyCreate(token, label) {
  const { ceremony, options } = await api('enroll-options', { token });
  const publicKey = options.publicKey;
  publicKey.challenge = toBuffer(publicKey.challenge);
  publicKey.user.id = toBuffer(publicKey.user.id);
  (publicKey.excludeCredentials || []).forEach((c) => { c.id = toBuffer(c.id); });
  const credential = await navigator.credentials.create({ publicKey });
  return api('enroll-finish', {
    token, ceremony, label,
    clientDataJSON: toText(credential.response.clientDataJSON),
    attestationObject: toText(credential.response.attestationObject),
  });
}

// Password managers file what they save under the address and the user name. The back office behind the gate signs
// people in on the same address, often under the same name: the browser would then replace one password with the
// other. So managers get the name with a suffix, « alice (gate) »: when the backup method is set up, from a field of
// their own, out of sight; at sign-in, in the name field itself, which takes the suffix when the person leaves it.
const managerPattern = (document.body.dataset.manager || ':name').split(':name');
const managerName = (user) => (user ? managerPattern[0] + user + managerPattern[1] : '');
const plainName = (value) => {
  const name = value.trim();
  const [before, after] = managerPattern;
  return name.length > before.length + after.length && name.startsWith(before) && name.endsWith(after)
    ? name.slice(before.length, name.length - after.length) : name;
};

function onLoginPage() {
  const next = document.body.dataset.next || '/';
  const go = (data) => { window.location.assign(data.next || next); };
  const logout = document.getElementById('logout');
  if (logout) {
    logout.addEventListener('click', () => api('logout').then(() => window.location.reload(), (e) => message(e.message)));
    return;
  }
  // A name that worked on this device is kept on it (this browser only), so that the main button works next time.
  const named = document.getElementById('passkey-named');
  const nameField = named.querySelector('input[name=user]');
  const kept = (name) => {
    try {
      if (name !== undefined) window.localStorage.setItem('gate-passkey-user', name);
      return window.localStorage.getItem('gate-passkey-user') || '';
    } catch (e) { return ''; }   // storage refused (private window, settings): the name is typed each time
  };
  const withPasskey = (name) => {
    message(t('Waiting for your passkey…'), false);
    passkeyLogin(next, '', false, name).then((data) => {
      if (name) kept(name);
      // No backup method yet: this page again, which now says so and offers it above « Continue ». Nobody finds the
      // offer otherwise: a sign-in leads straight to the application.
      if (data.backup === false) window.location.reload(); else go(data);
    }, (e) => { message(webAuthnError(e)); named.open = true; });
  };
  nameField.value = kept();
  document.getElementById('passkey-login').addEventListener('click', () => withPasskey(kept()));
  named.querySelector('form').addEventListener('submit', (event) => {
    event.preventDefault();
    withPasskey(plainName(nameField.value));
  });
  const fallback = document.getElementById('fallback-login');
  const user = fallback.elements.user;
  // « alice » becomes « alice (gate) » as the person leaves the field, before the browser's password manager reads it
  // (capture phase): it then fills the gate's password, where the bare name would bring the back office's. Seen in
  // Firefox: with the name kept in a second field out of sight, it offered nothing here.
  const suffixed = () => { const name = plainName(user.value); if (name) user.value = managerName(name); };
  user.addEventListener('change', suffixed, true);
  user.addEventListener('blur', suffixed, true);
  // Opening or closing the other method: the message left by a passkey attempt must not read as an answer to this form.
  fallback.closest('details').addEventListener('toggle', () => { message('', false); });
  fallback.addEventListener('submit', (event) => {
    event.preventDefault();
    suffixed();   // what the password manager saves is under the name with its suffix
    const form = new FormData(event.target);
    api('fallback-login', {
      user: plainName(form.get('user')), password: form.get('password'), code: form.get('code'), next,
    }).then(go, (e) => message(e.message));
  });
}

function onEnrollPage() {
  // The token travels in the fragment (#token=…): browsers never send it to the server, so it stays out of logs.
  const token = new URLSearchParams(window.location.hash.slice(1)).get('token') || '';
  if (token) history.replaceState(null, '', window.location.pathname);
  const show = (id) => document.querySelectorAll('section').forEach((s) => { s.hidden = s.id !== id; });
  let ceremony = '';
  // The server hands over the backup step only right after a passkey was created or checked, and only to someone who
  // has no backup method yet.
  const afterPasskey = (answer) => {
    message('', false);
    if (!answer.fallback) { show('step-done'); return; }
    ceremony = answer.fallback.ceremony;
    document.getElementById('qr').src = answer.fallback.qr;
    document.getElementById('secret').textContent = answer.fallback.secret;
    document.getElementById('min-password').textContent = answer.fallback.minPassword;
    document.querySelector('#fallback-setup .for-password-manager').value = managerName(answer.fallback.user || '');
    show('step-fallback');
  };
  if (window.location.hash === '#backup') {
    document.getElementById('passkey-done').hidden = true;
    show('step-confirm');
  }
  document.getElementById('passkey-confirm').addEventListener('click', () => {
    message(t('Waiting for your passkey…'), false);
    passkeyLogin('/', '', true).then(afterPasskey, (e) => message(webAuthnError(e)));
  });

  document.getElementById('passkey-create').addEventListener('click', async () => {
    if (!token) { message(t('This link is incomplete. Open the full link you received.')); return; }
    message(t('Follow the instructions of your device…'), false);
    try {
      let answer;
      try {
        answer = await passkeyCreate(token, document.getElementById('label').value);
      } catch (e) {
        // InvalidStateError: this device already holds a passkey for this person (excludeCredentials). Sign in with it.
        if (e.name !== 'InvalidStateError') throw e;
        message(t('This device already has a passkey for this account: confirm with it to continue.'), false);
        answer = await passkeyLogin('/', token, true);
      }
      afterPasskey(answer);
    } catch (e) {
      message(webAuthnError(e));
    }
  });

  document.getElementById('fallback-setup').addEventListener('submit', (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    api('fallback-finish', { ceremony, password: form.get('password'), code: form.get('code') })
      .then(() => { message('', false); show('step-done'); }, (e) => message(e.message));
  });
}

if (document.body.dataset.page === 'login') onLoginPage();
if (document.body.dataset.page === 'enroll') onEnrollPage();
