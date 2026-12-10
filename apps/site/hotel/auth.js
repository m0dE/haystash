// Signing in, and every way a browser gets the account's keys: apps/journal/app.js's screens,
// worded for a hotel. A first sign-up makes the keys in this browser and offers a passkey or the
// recovery code; a browser new to the account opens the keys with a passkey, an approval from a
// signed-in device, or the recovery code. The keys never reach the server.

import { h, mount, icon, brand, toast, copyText, sheet, sheetHead, busy, ago } from './ui.js';

const root = document.getElementById('app');
let db, onOpen;
let stopPolling = () => {};
let signingOut = false;

/** `open()` shows the hotel; it is called once the account's keys are on this browser. */
export function setupAuth(ctx) {
  ({ db, onOpen } = ctx);
  // A session that ends on the server (signed out by the operator, this browser removed from the
  // account, expired) signs the client out by itself; the app only follows.
  db.auth.onChange(user => {
    if (!user && !signingOut && root.querySelector('.shell')) sessionEnded();
  });
}

export async function signOut(notice) {
  stopPolling();
  signingOut = true;
  try { await db.auth.signOut(); } finally { signingOut = false; }
  authScreen({ mode: 'signin', notice });
}

function sessionEnded() {
  stopPolling();
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  authScreen({ mode: 'signin', notice: { kind: 'warn', text: 'Your session ended: you were signed out, or this browser was removed from your account. Sign in again.' } });
}

export function loading(what) {
  mount(root, h('main', { class: 'center-screen', 'aria-busy': 'true' },
    brand(), h('p', { class: 'loading' }, what, h('span', { class: 'dots', 'aria-hidden': 'true' }))));
}

/** A screen of its own for a problem the person cannot fix by trying again here. */
export function problemScreen({ title, body, code, actions }) {
  stopPolling();
  mount(root, h('main', { class: 'problem' },
    brand(), h('h1', null, title),
    h('div', { class: 'prose' }, body),
    code && h('p', { class: 'error-code' }, 'Error code ', h('code', null, code)),
    h('div', { class: 'actions' }, actions ?? h('button', { class: 'btn primary', type: 'button', onclick: () => location.reload() }, 'Reload'))));
}

/** createClient failed, or a call met an error that stops the app. */
export function startError(e, retry) {
  const code = e?.code ?? 'unexpected';
  if (code === 'network' || code.startsWith('http_')) {
    return problemScreen({ title: 'The server did not answer', code,
      body: [h('p', null, 'Stash Hotel could not reach its database, so nothing was read or sent.'),
        h('p', null, 'Check your connection, then try again.')],
      actions: retry && h('button', { class: 'btn primary', type: 'button', onclick: retry }, 'Try again') });
  }
  if (code === 'storage_unreadable') {
    return problemScreen({ title: 'This browser’s saved keys cannot be read', code,
      body: [h('p', null, 'This browser’s keys for your hotel are stored here, encrypted. They are there but can no longer be opened, so the app stops rather than guess.'),
        h('p', null, 'Clear this site’s data in the browser’s settings and reload. Then sign in: this browser counts as a new device, so approve it from another device or use your recovery code.')] });
  }
  if (code === 'manifest_pin_missing') {
    return problemScreen({ title: 'The database is not set up for Stash Hotel', code,
      body: h('p', null, 'The database does not list every column Stash Hotel encrypts as locked, so the app sends nothing to it. Whoever runs it sets the tables up with ', h('code', null, 'scripts/hotel-setup.mjs'), '.') });
  }
  if (code.startsWith('manifest_')) {
    return problemScreen({ title: 'This browser refused the database’s list of locked columns', code,
      body: [h('p', null, 'The list breaks one of the rules this browser checks. Until that is resolved the app reads and sends nothing, so that no guest detail is ever sent unencrypted.'),
        h('p', null, 'Treat the server as untrusted and tell whoever runs it.')] });
  }
  return problemScreen({ title: 'Stash Hotel could not start', code, body: h('p', null, 'Something went wrong in this browser. Reload to try again.') });
}

// ---- Sign in and create an account ---------------------------------------------------------
const SPECIMEN_CELL = 'hs1.k.1.Xq3VhZk9mT2xQeW1Yc0JnTnRSd2FLdUhpRWpDeVpMbW9WcFFzY0dGdE5oWWJ4UmtJYU1lU3pkVHVXb2Z5QmNuR2xQaUtvRWJYZFh0';

export function authScreen({ mode, email = '', notice = null }) {
  stopPolling();
  const signup = mode === 'signup';
  const err = h('p', { class: 'form-error', role: 'alert' });
  const emailIn = h('input', { class: 'field', id: 'email', name: 'email', type: 'email', autocomplete: 'email', required: true, value: email, autofocus: !email });
  const pwIn = h('input', { class: 'field', id: 'password', name: 'password', type: 'password', autocomplete: signup ? 'new-password' : 'current-password', required: true, minlength: signup ? '10' : null, autofocus: !!email });
  const submit = h('button', { class: 'btn primary wide', type: 'submit' }, signup ? 'Create account' : 'Sign in');

  const form = h('form', { class: 'auth-form', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    const creds = { email: emailIn.value.trim(), password: pwIn.value };
    if (!creds.email || !creds.password) { err.textContent = 'Enter your email and password.'; return; }
    if (signup && creds.password.length < 10) { err.textContent = 'Use at least 10 characters for the password.'; return; }
    const r = await busy(submit, signup ? 'Making your keys' : 'Signing in', () => (signup ? db.auth.signUp(creds) : db.auth.signIn(creds)));
    if (r.data?.recoveryCode) {
      const kind = r.error ? r.error.code : signup ? 'signup' : 'imported';
      if (!r.error && db.auth.user) return protectScreen({ kind, code: r.data.recoveryCode, email: creds.email });
      return codeScreen({ kind, code: r.data.recoveryCode, email: creds.email });
    }
    if (r.error) { err.textContent = authMessage(r.error); return; }
    if (r.data.status === 'new_device') return newDeviceScreen(r.data, creds.email, r.data.hasPasskey && await db.auth.passkeys.supported());
    openApp();
  } },
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'email' }, 'Email'), emailIn),
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'password' }, 'Password'), pwIn,
      signup && h('p', { class: 'help' }, 'At least 10 characters.')),
    err, submit);

  mount(root, h('main', { class: 'auth' },
    h('section', { class: 'auth-side' },
      brand(),
      h('h1', null, signup ? 'Run your hotel, privately' : 'Sign in to your hotel'),
      h('p', { class: 'auth-lede' }, signup
        ? 'Calendar, rooms, reservations and guests. Your keys are made in this browser; every guest and booking detail is encrypted here before it leaves.'
        : 'Guest and booking details are opened in this browser with keys that never reach the server.'),
      notice && h('p', { class: ['notice', notice.kind] }, icon(notice.kind === 'ok' ? 'check' : 'alert'), h('span', null, notice.text)),
      form,
      h('p', { class: 'switch' }, signup ? 'Already have an account? ' : 'New here? ',
        h('button', { class: 'link', type: 'button', onclick: () => authScreen({ mode: signup ? 'signin' : 'signup', email: emailIn.value.trim() }) },
          signup ? 'Sign in' : 'Create an account')),
      h('p', { class: 'fineprint' }, 'Free while in preview. A prototype on ', h('a', { href: '/' }, 'Haystash DB'), ', not yet audited: keep real guest data out for now.')),
    h('aside', { class: 'specimen', 'aria-label': 'What the server stores for a booking' },
      h('figure', null,
        h('div', { class: 'spec-row' }, h('p', { class: 'spec-who' }, 'What the front desk sees'),
          h('p', { class: 'spec-plain' }, 'Ada Lovelace · Room 204 · 12–15 March · late arrival, quiet room please')),
        h('div', { class: 'spec-row' }, h('p', { class: 'spec-who' }, 'What the server stores'),
          h('p', { class: 'spec-cipher mono' }, h('span', { class: 'cell-prefix' }, 'hs1.k.1.'), SPECIMEN_CELL.slice(8))),
        h('figcaption', null, 'An example. The key that opens it stays on your devices, so the server, its database and its backups hold only text like this.')))));
}

/** What to tell the person for an error during sign-in, sign-up or a new device's set-up. */
export function authMessage(e) {
  switch (e.code) {
    case 'invalid_credentials': return 'That email and password do not match an account.';
    case 'email_taken': return 'An account with this email already exists. Sign in instead.';
    case 'too_many_attempts': return 'Too many attempts for this email. Wait a few minutes, then try again.';
    case 'network': return 'Could not reach the server. Check your connection and try again.';
    case 'device_incomplete': return 'Creating this account was never finished in this browser. Create the account again with the same email and password.';
    case 'unauthorized': return 'Your session ended. Sign in again.';
    case 'forbidden': return 'This account cannot be used at the moment.';
    case 'bad_request': return 'The server did not accept that. Check what you entered and try again.';
    case 'storage_failed': return 'This browser could not save what it needs (its storage is full or blocked).';
    case 'approval_failed': return 'The server did not set up this approval properly. Try again; if it keeps happening, use your recovery code.';
    case 'approval_abandoned': return 'The approval did not match the code shown here (perhaps the last part was mistyped), so it was stopped. Show a new code and type it again on your other device.';
    default: return `Something went wrong (${e.code}). Try again.`;
  }
}

// ---- A way back in before the hotel: a passkey, or a recovery code saved ---------------------
// The flag says only that the person confirmed saving a code; it never holds the code.
const savedKey = id => `stash-hotel.code-saved.${id}`;
const codeSaved = id => localStorage.getItem(savedKey(id)) === '1';
const markCodeSaved = () => { if (db.auth.user) localStorage.setItem(savedKey(db.auth.user.id), '1'); };

/** The hotel, for a person with a way back in; otherwise "Protect your hotel's data". */
export async function openApp() {
  const user = db.auth.user;
  if (!user) return authScreen({ mode: 'signin' });
  if (!codeSaved(user.id)) {
    loading('Opening your hotel');
    const r = await db.auth.listPasskeys();
    if (!r.error && !r.data.length) return protectScreen({ code: null, email: user.email });
  }
  onOpen();
}

async function protectScreen({ kind, code, email }) {
  stopPolling();
  const supported = await db.auth.passkeys.supported();
  if (!supported && code) return codeScreen({ kind, code, email, why: 'This browser cannot use a passkey, so save a recovery code instead.' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const actions = h('div', { class: 'protect-actions' });
  const renew = () => {
    const pw = h('input', { class: 'field', id: 'renew-password', type: 'password', autocomplete: 'current-password', autofocus: true });
    const get = h('button', { class: 'btn primary', type: 'submit' }, 'Get a new recovery code');
    mount(actions, h('form', { class: 'renew-form', novalidate: true, onsubmit: async e => {
      e.preventDefault();
      err.textContent = '';
      if (!pw.value) { err.textContent = 'Enter your password.'; return; }
      const r = await busy(get, 'Making a new code', () => db.auth.newRecoveryCode(pw.value));
      if (r.error) { err.textContent = r.error.code === 'invalid_credentials' ? 'That password is not right.' : authMessage(r.error); return; }
      codeScreen({ kind: 'new', code: r.data.recoveryCode, email, why: 'This new code replaces any recovery code you had before.' });
    } }, h('label', { class: 'label', for: 'renew-password' }, 'Your password'), h('div', { class: 'pending-row' }, pw, get)));
    pw.focus();
  };
  const use = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    err.textContent = '';
    const r = await busy(use, 'Waiting for your passkey', () => db.auth.addPasskey({ name: email }));
    if (!r.error) { toast('Passkey added. It opens your hotel on a new device.'); return onOpen(); }
    if (r.error.code === 'passkey_unsupported' && code) return codeScreen({ kind, code, email, why: 'This browser or passkey could not be used, so save a recovery code instead.' });
    if (r.error.code === 'passkey_unsupported') { err.textContent = 'This browser or passkey could not be used. Use a recovery code instead.'; return; }
    err.textContent = r.error.code === 'passkey_cancelled' ? 'Nothing was set up. Try again, or use a recovery code instead.' : `The passkey was not added (${r.error.code}). Try again, or use a recovery code instead.`;
  } }, 'Use fingerprint, face or screen lock');
  mount(root, h('main', { class: 'code-screen' },
    brand(),
    h('h1', null, 'Protect your hotel’s data'),
    !code && h('p', { class: 'lede' }, 'Your account has no passkey yet, and this browser has no record of a saved recovery code.'),
    h('p', { class: 'lede' }, 'If you ever lose every device you run the hotel on, you need a way back to your guests and bookings.',
      supported ? ' A passkey does that: your phone or computer keeps the key, synced by Apple, Google or your password manager. There is nothing to write down.' : ''),
    !supported && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, 'This browser cannot use a passkey, so use a recovery code.')),
    mount(actions, supported && use,
      h('button', { class: 'link', type: 'button', onclick: () => (code ? codeScreen({ kind, code, email }) : renew()) }, 'Use a recovery code instead')),
    err));
}

function codeScreen({ kind, code, email, why }) {
  stopPolling();
  const signedIn = kind === 'signup' || kind === 'imported' || kind === 'new';
  const notes = {
    unconfirmed: 'The server did not confirm the last step of creating your account, even after retrying. Save the code, then sign in with the same email and password to finish. If that sign-in is refused, create the account again with the same password.',
    storage_failed: 'Your account exists, but this browser could not save its keys (its storage is full or blocked). Save the code, then sign in again.',
    cancelled: 'You signed out while the account was being set up. The account exists. Save the code, then sign in.',
  };
  const title = signedIn ? 'Save your recovery code' : 'Save your recovery code, then sign in';
  const saved = h('input', { type: 'checkbox', id: 'saved' });
  const next = h('button', { class: 'btn primary', type: 'button', disabled: true, onclick: () => {
    markCodeSaved();
    if (signedIn && db.auth.user) onOpen();
    else authScreen({ mode: 'signin', email, notice: { kind: 'ok', text: 'Sign in to finish. This browser keeps what it needs.' } });
  } }, signedIn ? 'Open my hotel' : 'Continue to sign in');
  saved.addEventListener('change', () => { next.disabled = !saved.checked; });

  mount(root, h('main', { class: 'code-screen' },
    brand(),
    h('h1', null, title),
    why && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, why)),
    notes[kind] && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, notes[kind])),
    h('p', { class: 'lede' }, 'If you ever lose every device you run the hotel on, this code is the only way back to your guests and bookings. Nobody else has a copy: not the server and not the people who run it. It is shown only now.'),
    h('figure', { class: 'recovery', 'data-code': code },
      h('figcaption', { class: 'sr-only' }, 'Recovery code'),
      h('div', { class: 'groups mono' }, code.split('-').map(g => h('span', null, g))),
      h('button', { class: 'btn secondary small', type: 'button', onclick: () => copyText(code, 'Recovery code') }, icon('copy'), 'Copy')),
    h('p', { class: 'help' }, 'Keep it in a password manager or write it down. Anyone with this code and your password can read your hotel’s data.'),
    h('div', { class: 'code-confirm' },
      h('label', { class: 'check', for: 'saved' }, saved, 'I have saved my recovery code'),
      next)));
}

// ---- A browser the account has not used before ---------------------------------------------
function newDeviceScreen(nd, email, passkey) {
  stopPolling();
  let waiting = false;
  const done = () => { waiting = false; markCodeSaved(); toast('This browser can now open your hotel'); onOpen(); };
  const pkErr = h('p', { class: 'form-error passkey-error', role: 'alert' });
  const pk = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    pkErr.textContent = '';
    const r = await busy(pk, 'Waiting for your passkey', () => nd.usePasskey());
    if (r.error) { pkErr.textContent = passkeyMessage(r.error); return; }
    done();
  } }, 'Use your passkey');

  const approveSlot = h('div', { class: 'option-body' });
  const approveErr = h('p', { class: 'form-error', role: 'alert' });
  const ask = h('button', { class: 'btn secondary', type: 'button', onclick: async () => {
    approveErr.textContent = '';
    const r = await busy(ask, 'Asking', () => nd.requestApproval());
    if (r.error) { approveErr.textContent = authMessage(r.error); return; }
    waiting = true;
    mount(approveSlot,
      h('p', { class: 'approval-code mono', 'data-approval-code': r.data.code, 'aria-label': `Approval code ${r.data.code}` }, r.data.code),
      h('p', { class: 'waiting' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), 'Waiting for approval. Keep this page open.'));
    const result = await r.data.done;
    if (!waiting) return;
    if (result.error) {
      if (result.error.code === 'cancelled') return;
      mount(approveSlot, ask);
      approveErr.textContent = authMessage(result.error);
      return;
    }
    done();
  } }, 'Show the approval code');
  approveSlot.append(ask);

  const codeIn = h('input', { class: 'field mono', id: 'recovery-code', autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-…' });
  const recErr = h('p', { class: 'form-error', role: 'alert' });
  const use = h('button', { class: 'btn secondary', type: 'submit' }, 'Use recovery code');
  const recover = h('form', { class: 'option-body', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    recErr.textContent = '';
    const typed = codeIn.value.replace(/\s+/g, '');
    if (!typed) { recErr.textContent = 'Enter the recovery code you saved when you created the account.'; return; }
    const r = await busy(use, 'Checking', () => nd.recover(typed));
    if (r.error) {
      recErr.textContent = r.error.code === 'cancelled' ? '' : r.error.code === 'network' ? authMessage(r.error) : 'That recovery code was not accepted. Check it and try again.';
      return;
    }
    done();
  } }, h('label', { class: 'label', for: 'recovery-code' }, 'Recovery code'), codeIn, recErr, use);

  mount(root, h('main', { class: 'new-device' },
    brand(),
    h('h1', null, 'This browser is new to your account'),
    h('p', { class: 'lede' }, 'Your password is right. Guest and booking details are encrypted with keys that live on your devices, so this browser needs them before it can open anything. Choose one way to give it them.'),
    h('div', { class: 'options' },
      passkey && h('section', { class: 'option wide', 'aria-labelledby': 'opt-passkey' },
        h('h2', { id: 'opt-passkey' }, icon('touch'), 'Use your passkey'),
        h('p', null, 'Your fingerprint, face or screen lock, with the passkey you added before.'),
        h('div', { class: 'option-body' }, pk), pkErr),
      h('section', { class: 'option', 'aria-labelledby': 'opt-approve' },
        h('h2', { id: 'opt-approve' }, icon('device'), 'Approve from another device'),
        h('p', null, 'On a device where you are signed in, open Stash Hotel, choose Devices, and type the code shown here.'),
        approveSlot, approveErr),
      h('section', { class: 'option', 'aria-labelledby': 'opt-recover' },
        h('h2', { id: 'opt-recover' }, icon('key'), 'Use your recovery code'),
        h('p', null, 'The code you saved when you created the account.'),
        recover)),
    h('p', { class: 'switch' }, `Signing in as ${email}. `,
      h('button', { class: 'link', type: 'button', onclick: async () => { waiting = false; await signOut(); } }, 'Use another account'))));
}

function passkeyMessage(e) {
  switch (e.code) {
    case 'passkey_cancelled': return 'The passkey prompt was closed, so nothing changed. Try again, or choose another way below.';
    case 'passkey_failed': return 'That passkey answered, but it does not open this account. Choose another way below.';
    case 'no_passkey': return 'That passkey is not one this account has. Choose another way below.';
    case 'passkey_unsupported': return 'This browser cannot use the passkey here. Choose another way below.';
    case 'network': return authMessage(e);
    default: return `The passkey did not work (${e.code}). Choose another way below.`;
  }
}

// ---- Approving another device --------------------------------------------------------------
let pending = [];
let refreshDevices = null;

/** Polls for devices waiting for approval while the hotel is open; `badge` shows the count. */
export function startPolling(btn) {
  stopPolling();
  let timer = null, stopped = false;
  const tick = async () => {
    if (stopped || !db.auth.user) return;
    if (document.visibilityState === 'visible') {
      const r = await db.auth.pendingDevices();
      if (stopped) return;
      if (r.error?.code === 'unauthorized') return; // signed out: onChange showed sign-in
      if (!r.error) {
        pending = r.data;
        const badge = btn.querySelector('.badge');
        badge.hidden = !r.data.length;
        badge.textContent = String(r.data.length);
        btn.setAttribute('aria-label', r.data.length ? `Devices, ${r.data.length} waiting for approval` : 'Devices');
        refreshDevices?.();
      }
    }
    timer = setTimeout(tick, refreshDevices ? 2500 : 5000);
  };
  tick();
  stopPolling = () => { stopped = true; clearTimeout(timer); };
}

export function devicesSheet() {
  sheet('Devices', close => {
    const list = h('div', { class: 'pending' });
    const drafts = new Map();
    refreshDevices = () => {
      if (!pending.length) {
        mount(list, h('div', { class: 'empty small' },
          h('p', { class: 'empty-title' }, 'No device is waiting'),
          h('p', null, 'To add one, sign in to Stash Hotel on it. It shows a code; type that code here to approve it.')));
        return;
      }
      if (list.dataset.ids === pending.map(d => d.id).join()) return; // keep what is being typed
      list.dataset.ids = pending.map(d => d.id).join();
      mount(list, h('ul', { class: 'pending-list' }, pending.map(d => {
        const input = h('input', { class: 'field mono', id: `code-${d.id}`, autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX', value: drafts.get(d.id) ?? '' });
        input.addEventListener('input', () => drafts.set(d.id, input.value));
        const err = h('p', { class: 'form-error', role: 'alert' });
        const approve = h('button', { class: 'btn primary', type: 'submit' }, 'Approve');
        return h('li', null, h('form', { novalidate: true, onsubmit: async e => {
          e.preventDefault();
          err.textContent = '';
          if (!input.value.trim()) { err.textContent = 'Type the code the new device shows.'; return; }
          const r = await busy(approve, 'Approving', () => db.auth.approveDevice(d.id, input.value.trim()));
          if (r.error) {
            if (r.error.code === 'unauthorized') return;
            err.textContent = r.error.code === 'approval_failed'
              ? 'That code does not match the one on the new device. Check all six groups again; if you are not holding that device, do not approve it.'
              : r.error.code === 'network' ? 'The server could not be reached. Try again.' : `That device could not be approved (${r.error.code}).`;
            return;
          }
          toast(`Approved. ${d.name} can now open your hotel.`);
          pending = pending.filter(x => x.id !== d.id);
          list.dataset.ids = '';
          refreshDevices();
        } },
          h('div', { class: 'pending-head' }, icon('device'), h('span', { class: 'pending-name' }, d.name), h('span', { class: 'muted' }, `asked ${ago(d.created)}`)),
          h('label', { class: 'label', for: `code-${d.id}` }, 'Code shown on that device'),
          h('div', { class: 'pending-row' }, input, approve), err));
      })));
    };
    refreshDevices();
    return h('div', null, sheetHead('Devices', close),
      h('div', { class: 'sheet-body' },
        h('p', { class: 'help' }, 'A device you approve gets your keys, so it can read every guest and booking. Approve only devices you are holding.'),
        list, waysBackIn(db.auth.user?.email ?? '')));
  }, () => { refreshDevices = null; });
}

function waysBackIn(name) {
  const list = h('ul', { class: 'ways-list' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const add = h('button', { class: 'btn secondary small', type: 'button', onclick: async () => {
    err.textContent = '';
    const r = await busy(add, 'Waiting for your passkey', () => db.auth.addPasskey({ name }));
    if (r.error) {
      err.textContent = { passkey_cancelled: 'Nothing was added.', passkey_exists: 'That passkey is already on the list.', passkey_unsupported: 'This browser or passkey cannot be used for this.' }[r.error.code] ?? `The passkey was not added (${r.error.code}).`;
      return;
    }
    toast('Passkey added');
    refresh();
  } }, 'Add a passkey');
  async function refresh() {
    const r = await db.auth.listPasskeys();
    if (r.error) { if (r.error.code !== 'unauthorized') err.textContent = `The passkeys could not be listed (${r.error.code}).`; return; }
    mount(list, r.data.map(k => {
      const remove = h('button', { class: 'btn quiet small', type: 'button', onclick: async () => {
        err.textContent = '';
        const x = await busy(remove, 'Removing', () => db.auth.removePasskey(k.id));
        if (x.error && x.error.code !== 'no_passkey') { err.textContent = `Not removed (${x.error.code}).`; return; }
        refresh();
      } }, 'Remove');
      return h('li', null, icon('touch'), h('span', { class: 'ways-name' }, k.name), h('span', { class: 'muted' }, `Added ${new Date(k.created).toLocaleDateString()}`), remove);
    }));
  }
  refresh();
  db.auth.passkeys.supported().then(ok => { if (ok) list.after(add); });
  return h('section', { class: 'ways', 'aria-labelledby': 'ways-title' },
    h('h3', { id: 'ways-title' }, 'Ways back in'),
    h('p', { class: 'help' }, 'On a new device, your hotel opens with a passkey listed here, an approval from a signed-in device, or your recovery code.'),
    list, err);
}
