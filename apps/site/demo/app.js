// A private journal on Haystash DB: the example app (docs/db/SPEC.md §1).
//
// Entries live in the table `entries`: `title` is an ordinary column, `body` is locked, so it is
// encrypted in this browser before it is sent and decrypted here when read. The right-hand side,
// "What the server stores", shows the rows of the very response the client decrypted, as the
// server sent them (`select().includeStored()`). Nothing else is fetched, and no key or token
// is read.
//
// No framework and no build step. Every request goes to this page's own origin: the project's
// address comes from config.js, the client from that project's /sdk/.
//
// The same files are the live demo at /demo/ on the Haystash website (DEMO): there one button
// makes a throwaway account (a random address on demo.invalid and a random password, kept only
// in this browser), so a visitor types nothing personal. The demo skips "Protect your journal":
// nobody needs a way back into an account that lives in one browser and is deleted with the
// demo's data, and a passkey made for it would sit in the visitor's password manager for good.

import config from './config.js';

const DEMO = location.pathname.startsWith('/demo/');
const ADDRESS = DEMO ? config.demoAddress : config.address;
const PROJECT = ADDRESS ? new URL(ADDRESS, location.href).href.replace(/\/+$/, '') : location.origin;
const TABLE = 'entries';
const THEME_KEY = 'haystash.journal.theme';
const root = document.getElementById('app');

// ---- DOM helpers ---------------------------------------------------------------------------
function h(tag, attrs, ...children) {
  const svg = tag === 'svg' || tag === 'path';
  const el = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false || c === true) continue;
    el.append(c instanceof Node ? c : String(c));
  }
}
function mount(el, ...children) { el.replaceChildren(); append(el, children); return el; }

const PATHS = {
  lock: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.5 0v1.75M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  open: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.32-1.06M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  copy: 'M5.5 5.5V3.25c0-.41.34-.75.75-.75h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75H10.5M3.25 5.5h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75h-6.5a.75.75 0 0 1-.75-.75v-6.5c0-.41.34-.75.75-.75Z',
  check: 'M3.5 8.5l3 3 6-7',
  close: 'M4 4l8 8M12 4l-8 8',
  alert: 'M8 5.5v3.25M8 11v.01M7.13 2.5 1.8 11.75A1 1 0 0 0 2.67 13.25h10.66a1 1 0 0 0 .87-1.5L8.87 2.5a1 1 0 0 0-1.74 0Z',
  device: 'M5 2.5h6c.41 0 .75.34.75.75v9.5c0 .41-.34.75-.75.75H5a.75.75 0 0 1-.75-.75v-9.5c0-.41.34-.75.75-.75ZM7.25 11h1.5',
  key: 'M10.25 2.75a3 3 0 1 1-2.6 4.5L3 11.9v1.6h1.6v-1.1h1.1v-1.1h1.1l1.4-1.4a3 3 0 0 1 2.05-7.15ZM10.75 5.25v.01',
  theme: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Zm0 0v12',
  pen: 'M10.5 3 13 5.5 6 12.5H3.5V10L10.5 3Z',
  trash: 'M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8.4c.03.4.37.6.75.6h4.3c.38 0 .72-.2.75-.6l.6-8.4',
  touch: 'M3.2 5.5a5.75 5.75 0 0 1 9.6 0M3.4 11.5c.4-.8.6-1.6.6-2.5a4 4 0 0 1 8 0c0 1.5-.2 2.9-.6 4.2M5.6 13.6c.8-1.2 1.15-2.8 1.15-4.6a1.25 1.25 0 0 1 2.5 0c0 2-.4 3.8-1.2 5.2',
};
function icon(name, cls) {
  return h('svg', { class: ['icon', cls], viewBox: '0 0 16 16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    h('path', { d: PATHS[name] }));
}
function mark() { return h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span')); }

let toastRegion;
function toast(message, kind = 'ok') {
  if (!toastRegion) { toastRegion = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastRegion); }
  const t = h('div', { class: ['toast', kind] }, icon(kind === 'error' ? 'alert' : 'check'), h('span', null, message));
  toastRegion.append(t);
  setTimeout(() => { t.classList.add('leaving'); setTimeout(() => t.remove(), 300); }, kind === 'error' ? 6000 : 3200);
}

async function copyText(text, what) {
  try { await navigator.clipboard.writeText(text); toast(`${what} copied`); }
  catch { toast('The clipboard is not available here. Select the text and copy it.', 'error'); }
}

/** A modal sheet on <dialog>. `render(close)` returns its content. */
function sheet(label, render, onClose) {
  const d = h('dialog', { class: 'sheet', 'aria-label': label });
  const close = () => d.close();
  d.addEventListener('close', () => { onClose?.(); d.remove(); });
  d.addEventListener('mousedown', e => { if (e.target === d) close(); });
  d.append(render(close));
  document.body.append(d);
  d.showModal();
  d.querySelector('[autofocus]')?.focus();
  return close;
}
function sheetHead(title, close) {
  return h('header', { class: 'sheet-head' }, h('h2', null, title),
    h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: close }, icon('close')));
}

/** Mark a button busy with `label` while `fn` runs. */
async function busy(btn, label, fn) {
  const was = btn.textContent;
  btn.disabled = true; btn.classList.add('busy'); btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove('busy'); btn.textContent = was; }
}

// ---- Formatting ----------------------------------------------------------------------------
const DAY = new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
const TIME = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
const STAMP = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const ADDED = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
function ago(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  return `${Math.floor(s / 3600)} h ago`;
}

// ---- Theme: follows the system unless the reader picks one ---------------------------------
function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
applyTheme(localStorage.getItem(THEME_KEY));
function themeButton() {
  const names = { system: 'System theme', light: 'Light theme', dark: 'Dark theme' };
  const order = ['system', 'light', 'dark'];
  const current = () => localStorage.getItem(THEME_KEY) || 'system';
  const label = h('span', { class: 'theme-label' }, names[current()]);
  return h('button', { class: 'btn quiet small theme-btn', type: 'button', title: 'Switch between system, light and dark',
    onclick: () => {
      const next = order[(order.indexOf(current()) + 1) % 3];
      if (next === 'system') localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, next);
      applyTheme(next);
      label.textContent = names[next];
    } }, icon('theme'), label);
}

// ---- What the server sent ------------------------------------------------------------------
// The rows of the last list as the server sent them (ciphertext and all), from the same
// response the entries were opened from.
const raw = { rows: null, at: 0 };

// ---- Start ---------------------------------------------------------------------------------
let db = null;
let stopPolling = () => {};
let signingOut = false; // this page is signing the user out itself

async function start() {
  if (DEMO && !ADDRESS) return demoNotReady();
  loading(DEMO ? 'Opening the demo' : 'Opening your journal');
  let createClient;
  try {
    ({ createClient } = await import(`${PROJECT}/sdk/db.js`));
  } catch {
    return startError({ code: 'network' });
  }
  try {
    // The client names this device ("Chrome on Linux") for the approval list.
    db = await createClient(PROJECT, { pinned: [`${TABLE}.body`] });
  } catch (e) {
    if (e?.code === 'manifest_pin_missing') return DEMO ? demoNotReady() : setupScreen();
    return startError(e);
  }
  // A session that ends on the server (signed out by the administrator, this browser removed
  // from the account, expired) signs the client out by itself; the journal only follows.
  db.auth.onChange(user => {
    if (!user && !signingOut && root.querySelector('.spread')) sessionEnded();
  });
  if (db.auth.user) openJournal();
  else signedOutScreen();
}

/** Sign-in, or in the demo its one button. */
function signedOutScreen(notice = null) {
  return DEMO ? demoScreen({ notice }) : authScreen({ mode: 'signin', notice });
}

async function signOut(notice) {
  signingOut = true;
  try { await db.auth.signOut(); } finally { signingOut = false; }
  signedOutScreen(notice);
}

function loading(what) {
  mount(root, h('main', { class: 'center-screen', 'aria-busy': 'true' },
    h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
    h('p', { class: 'loading' }, what, h('span', { class: 'dots', 'aria-hidden': 'true' }))));
}

/** A screen of its own for a problem the person cannot fix by trying again here. */
function problemScreen({ title, body, code, actions }) {
  stopPolling();
  mount(root, h('main', { class: 'problem' },
    h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
    h('h1', null, title),
    h('div', { class: 'prose' }, body),
    code && h('p', { class: 'error-code' }, 'Error code ', h('code', null, code)),
    h('div', { class: 'actions' }, actions ?? h('button', { class: 'btn primary', type: 'button', onclick: () => location.reload() }, 'Reload'))));
}

function startError(e) {
  const code = e?.code ?? 'unexpected';
  if (code === 'network' || code.startsWith('http_')) {
    return problemScreen({ title: 'The server did not answer', code,
      body: [h('p', null, 'The journal could not reach its server, so nothing was read or sent.'),
        h('p', null, 'Check that the server is running and your connection works, then try again.')],
      actions: h('button', { class: 'btn primary', type: 'button', onclick: start }, 'Try again') });
  }
  if (code === 'storage_unreadable') {
    return problemScreen({ title: 'This browser’s saved keys cannot be read', code,
      body: [h('p', null, 'The journal keeps this device’s keys in the browser, encrypted. They are there but can no longer be opened, so the journal stops rather than guess.'),
        h('p', null, 'Clear this site’s data in the browser’s settings and reload. Then sign in: this browser counts as a new device, so approve it from another device or use your recovery code.')] });
  }
  if (code.startsWith('manifest_')) {
    const why = {
      manifest_bad_signature: 'The list is not signed by the key this browser trusts for this server.',
      manifest_gate_key_changed: 'The server now signs with a different key than the one this browser first saw.',
      manifest_wrong_project: 'The list belongs to a different project than the one this browser saw here before.',
      manifest_rollback: 'The list is older than one this browser has already seen.',
      manifest_downgrade: 'A column this browser has seen locked is missing from the list.',
      manifest_malformed: 'The list could not be read.',
    }[code] ?? 'The list breaks one of the rules this browser checks.';
    return problemScreen({ title: 'This browser refused the server’s list of locked columns', code,
      body: [h('p', null, why, ' Until that is resolved the journal reads and sends nothing, so that no entry is ever sent unencrypted.'),
        h('p', null, 'If you reset or replaced the development server at this address, this browser still remembers the old one: clear this site’s data and reload. If you did not, treat the server as untrusted and tell whoever runs it.')] });
  }
  return problemScreen({ title: 'The journal could not start', code, body: h('p', null, 'Something went wrong in this browser. Reload to try again.') });
}

function setupScreen() {
  problemScreen({
    title: 'Set up the journal’s table',
    body: [
      h('p', null, 'The journal keeps entries in a table named ', h('code', null, 'entries'), ' whose ', h('code', null, 'body'), ' column is locked. This server does not list ', h('code', null, 'entries.body'), ' as locked, so the journal will not send anything to it.'),
      h('ol', { class: 'steps' },
        h('li', null, 'Open the ', h('a', { href: '/console/' }, 'console'), ' on this server and sign in with the admin token that ', h('code', null, 'scripts/db-dev.sh'), ' printed.'),
        h('li', null, 'In Tables, create a table named ', h('code', null, 'entries'), ' with access Owner, a column ', h('code', null, 'title'), ' of type text, and a column ', h('code', null, 'body'), ' of type text with Locked checked.'),
        h('li', null, 'Reload this page.')),
      h('p', { class: 'caution' }, icon('alert'), h('span', null, 'If ', h('code', null, 'entries.body'), ' was locked on this server before, do not set it up again: a server that stops listing a locked column is misconfigured or not to be trusted.')),
    ],
  });
}

// ---- Sign in and create an account ---------------------------------------------------------
const SPECIMEN_CELL = 'hs1.k.1.Xq3VhZk9mT2xQeW1Yc0JnTnRSd2FLdUhpRWpDeVpMbW9WcFFzY0dGdE5oWWJ4UmtJYU1lU3pkVHVXb2Z5QmNuR2xQaUtvRWJYZFh0';

function authScreen({ mode, email = '', notice = null }) {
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
    openJournal();
  } },
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'email' }, 'Email'), emailIn),
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'password' }, 'Password'), pwIn,
      signup && h('p', { class: 'help' }, 'At least 10 characters.')),
    err, submit);

  mount(root, h('main', { class: 'auth' },
    h('section', { class: 'auth-side' },
      h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
      h('h1', null, signup ? 'Start a private journal' : 'Sign in to your journal'),
      h('p', { class: 'auth-lede' }, signup
        ? 'Your keys are made in this browser when you create the account. Entries are encrypted here before they leave.'
        : 'Your entries are opened in this browser with keys that never reach the server.'),
      notice && h('p', { class: ['notice', notice.kind] }, icon(notice.kind === 'ok' ? 'check' : 'alert'), h('span', null, notice.text)),
      form,
      h('p', { class: 'switch' }, signup ? 'Already have an account? ' : 'New here? ',
        h('button', { class: 'link', type: 'button', onclick: () => authScreen({ mode: signup ? 'signin' : 'signup', email: emailIn.value.trim() }) },
          signup ? 'Sign in' : 'Create an account'))),
    specimen()));
}

function specimen() {
  return h('aside', { class: 'specimen', 'aria-label': 'What the server stores for an entry' },
    h('figure', null,
      h('div', { class: 'spec-row' }, h('p', { class: 'spec-who' }, 'What you write'),
        h('p', { class: 'spec-plain' }, 'Second interview on Friday. Not telling the team yet.')),
      h('div', { class: 'spec-row' }, h('p', { class: 'spec-who' }, 'What the server stores'),
        h('p', { class: 'spec-cipher mono' }, h('span', { class: 'cell-prefix' }, 'hs1.k.1.'), SPECIMEN_CELL.slice(8))),
      h('figcaption', null, 'An example. The key that opens it stays on your devices, so the server, its database and its backups hold only text like this.')));
}

// ---- The live demo: throwaway accounts -------------------------------------------------------
// The account's address and password are kept here, in this browser only, per project.
const DEMO_KEY = `haystash.demo.account.${PROJECT}`;
function demoAccount() {
  try {
    const a = JSON.parse(localStorage.getItem(DEMO_KEY));
    return typeof a?.email === 'string' && typeof a?.password === 'string' ? a : null;
  } catch { return null; }
}
const forgetDemoAccount = () => localStorage.removeItem(DEMO_KEY);
function randomText(bytes) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}

function demoWarning() {
  return h('p', { class: 'notice warn demo-warning' }, icon('alert'),
    h('span', null, h('strong', null, 'This is a demo. '), 'Its data is deleted regularly. Don’t type anything real.'));
}

function demoNotReady() {
  problemScreen({ title: 'The demo is not set up yet',
    body: [h('p', null, 'This page is ready, but the Haystash project it writes to has not been set up yet.'),
      h('p', null, 'Try again later, or read how Haystash DB works in the ', h('a', { href: '/docs.html' }, 'docs'), '.')],
    actions: h('a', { class: 'btn primary', href: '/' }, 'Back to Haystash') });
}

function demoScreen({ notice = null } = {}) {
  stopPolling();
  const saved = demoAccount();
  const err = h('p', { class: 'form-error', role: 'alert' });
  const go = h('button', { class: 'btn primary wide', type: 'button', id: 'try-it', autofocus: true, onclick: async () => {
    err.textContent = '';
    const problem = await busy(go, saved ? 'Opening your demo journal' : 'Making a throwaway account and its keys',
      () => (saved ? demoContinue(saved) : demoStart()));
    if (problem) err.textContent = problem;
  } }, saved ? 'Continue the demo' : 'Try it');
  const fresh = saved && h('button', { class: 'link', type: 'button', onclick: async () => {
    forgetDemoAccount();
    err.textContent = '';
    const problem = await busy(go, 'Making a throwaway account and its keys', demoStart);
    if (problem) err.textContent = problem;
  } }, 'Start over with a new account');

  mount(root, h('main', { class: 'auth' },
    h('section', { class: 'auth-side' },
      h('div', { class: 'brand' }, mark(), h('span', null, 'Journal'), h('span', { class: 'demo-tag' }, 'Live demo')),
      h('h1', null, 'Try a private journal'),
      h('p', { class: 'auth-lede' }, 'A small app on a real Haystash project. What you write in an entry is encrypted in this browser before it is sent; beside your entries you see exactly what the server stores.'),
      demoWarning(),
      notice && h('p', { class: ['notice', notice.kind] }, icon(notice.kind === 'ok' ? 'check' : 'alert'), h('span', null, notice.text)),
      go, err,
      h('p', { class: 'help demo-how' }, saved
        ? 'Your demo account is kept in this browser.'
        : 'No email needed: this makes a throwaway account with a random address on demo.invalid and a random password that stays in this browser.'),
      fresh && h('p', { class: 'switch' }, fresh),
      h('p', { class: 'switch' }, h('a', { href: '/' }, 'What is Haystash?'))),
    specimen()));
}

/** Make a throwaway account and open the journal; a message for the person if it fails. */
async function demoStart() {
  const creds = { email: `demo-${randomText(6)}@demo.invalid`, password: randomText(24) };
  localStorage.setItem(DEMO_KEY, JSON.stringify(creds));
  const r = await db.auth.signUp(creds);
  if (r.error || !db.auth.user) {
    forgetDemoAccount();
    return r.error ? authMessage(r.error) : 'The demo account was not finished. Try again.';
  }
  journal();
  return null;
}

/** Sign in to this browser's demo account; if it is gone (demo data is deleted regularly), make
 * a new one. */
async function demoContinue(saved) {
  const r = await db.auth.signIn(saved);
  if (!r.error && r.data.status !== 'new_device') { journal(); return null; }
  if (r.error && ['network', 'too_many_attempts'].includes(r.error.code)) return authMessage(r.error);
  // Gone from the server, or this browser lost its keys: nobody can get back in, so start over.
  if (r.data?.status === 'new_device') {
    signingOut = true;
    try { await db.auth.signOut(); } catch { /* nothing to end */ } finally { signingOut = false; }
  }
  forgetDemoAccount();
  toast('Your earlier demo account is gone (demo data is deleted regularly), so here is a new one.');
  return demoStart();
}

/** What to tell the person for an error during sign-in, sign-up or a new device's set-up. The
 * client's messages are for developers; the person gets these. */
function authMessage(e) {
  switch (e.code) {
    case 'invalid_credentials': return 'That email and password do not match an account.';
    case 'email_taken': return 'An account with this email already exists. Sign in instead.';
    case 'too_many_attempts': return 'Too many attempts for this email. Wait a few minutes, then try again.';
    case 'network': return 'Could not reach the server. Check your connection and try again.';
    case 'device_incomplete': return 'Creating this account was never finished in this browser. Create the account again with the same email and password.';
    case 'unauthorized': return 'Your session ended. Sign in again.';
    case 'forbidden': return 'This account cannot be used at the moment. Contact whoever runs this journal.';
    case 'bad_request': return 'The server did not accept that. Check what you entered and try again.';
    case 'storage_failed': return 'This browser could not save what it needs (its storage is full or blocked).';
    case 'approval_failed': return 'The server did not set up this approval properly. Try again; if it keeps happening, use your recovery code.';
    case 'approval_abandoned': return 'The approval did not match the code shown here (perhaps the last part was mistyped), so it was stopped. Show a new code and type it again on your other device.';
    default: return `Something went wrong (${e.code}). Try again.`;
  }
}

// ---- A way back in before the journal: a passkey, or a recovery code saved on this browser ---
// The flag says only that the person confirmed saving a code here; it never holds the code.
const savedKey = id => `haystash.journal.code-saved.${id}`;
const codeSaved = id => localStorage.getItem(savedKey(id)) === '1';
const markCodeSaved = () => { if (db.auth.user) localStorage.setItem(savedKey(db.auth.user.id), '1'); };

/** The journal, for a person with a way back in; otherwise "Protect your journal". An error
 * listing the passkeys opens the journal: nobody is locked out by a failed request. */
async function openJournal() {
  const user = db.auth.user;
  if (user && !DEMO && !codeSaved(user.id)) {
    loading('Opening your journal');
    const r = await db.auth.listPasskeys();
    if (!r.error && !r.data.length) return protectScreen({ code: null, email: user.email });
  }
  journal();
}

// ---- First time: a passkey, or the recovery code once ---------------------------------------
// The code stays in memory here until there is a passkey or the person says they saved it.
async function protectScreen({ kind, code, email }) {
  stopPolling();
  const supported = await db.auth.passkeys.supported();
  if (!supported && code) return codeScreen({ kind, code, email, why: 'This browser cannot use a passkey, so save a recovery code instead.' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const actions = h('div', { class: 'protect-actions' });
  // No code in memory (a reload lost it): the link asks for the password and makes a new one.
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
    if (!r.error) { toast('Passkey added. It opens your journal on a new device.'); return journal(); }
    if (r.error.code === 'passkey_unsupported' && code) return codeScreen({ kind, code, email, why: 'This browser or passkey could not be used to protect your journal, so save a recovery code instead.' });
    if (r.error.code === 'passkey_unsupported') { err.textContent = 'This browser or passkey could not be used to protect your journal. Use a recovery code instead.'; return; }
    err.textContent = r.error.code === 'passkey_cancelled' ? 'Nothing was set up. Try again, or use a recovery code instead.' : `The passkey was not added (${r.error.code}). Try again, or use a recovery code instead.`;
  } }, 'Use fingerprint, face or screen lock');
  mount(root, h('main', { class: 'code-screen' },
    h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
    h('h1', null, 'Protect your journal'),
    kind === 'imported' && h('p', { class: 'lede' }, 'This is your first sign-in since your account moved here, so your keys were just made in this browser.'),
    !code && h('p', { class: 'lede' }, 'Your account has no passkey yet, and this browser has no record of a saved recovery code.'),
    h('p', { class: 'lede' }, 'If you ever lose every device you use the journal on, you need a way back to your entries.',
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
  const title = kind === 'imported' ? 'Your account is ready on this device' : signedIn ? 'Save your recovery code' : 'Save your recovery code, then sign in';
  const groups = code.split('-');
  const saved = h('input', { type: 'checkbox', id: 'saved' });
  const next = h('button', { class: 'btn primary', type: 'button', disabled: true, onclick: () => {
    markCodeSaved();
    if (signedIn && db.auth.user) journal();
    else authScreen({ mode: 'signin', email, notice: { kind: 'ok', text: 'Sign in to finish. This browser keeps what it needs.' } });
  } }, signedIn ? 'Open my journal' : 'Continue to sign in');
  saved.addEventListener('change', () => { next.disabled = !saved.checked; });

  mount(root, h('main', { class: 'code-screen' },
    h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
    h('h1', null, title),
    why && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, why)),
    kind === 'imported' && h('p', { class: 'lede' }, 'This is your first sign-in since your account moved here, so your keys were just made in this browser.'),
    notes[kind] && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, notes[kind])),
    h('p', { class: 'lede' }, 'If you ever lose every device you use the journal on, this code is the only way back to your entries. Nobody else has a copy: not the server and not the people who run it. It is shown only now.'),
    h('figure', { class: 'recovery', 'data-code': code },
      h('figcaption', { class: 'sr-only' }, 'Recovery code'),
      h('div', { class: 'groups mono' }, groups.map(g => h('span', null, g))),
      h('button', { class: 'btn secondary small', type: 'button', onclick: () => copyText(code, 'Recovery code') }, icon('copy'), 'Copy')),
    h('p', { class: 'help' }, 'Keep it in a password manager or write it down. Anyone with this code and your password can read your journal.'),
    h('div', { class: 'code-confirm' },
      h('label', { class: 'check', for: 'saved' }, saved, 'I have saved my recovery code'),
      next)));
}

// ---- A browser the account has not used before ---------------------------------------------
function newDeviceScreen(nd, email, passkey) {
  stopPolling();
  let waiting = false;
  const pkErr = h('p', { class: 'form-error passkey-error', role: 'alert' });
  const pk = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    pkErr.textContent = '';
    const r = await busy(pk, 'Waiting for your passkey', () => nd.usePasskey());
    if (r.error) { pkErr.textContent = passkeyMessage(r.error); return; }
    waiting = false;
    markCodeSaved(); // a device that got in this way has a way back
    toast('This browser can now open your journal');
    journal();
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
    const done = await r.data.done;
    if (!waiting) return;
    if (done.error) {
      if (done.error.code === 'cancelled') return;
      mount(approveSlot, ask);
      approveErr.textContent = authMessage(done.error);
      return;
    }
    markCodeSaved(); // approved from another device: the person has a way back
    toast('This browser is approved');
    journal();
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
    waiting = false;
    markCodeSaved(); // a device that got in this way has a way back
    toast('This browser can now open your journal');
    journal();
  } }, h('label', { class: 'label', for: 'recovery-code' }, 'Recovery code'), codeIn, recErr, use);

  mount(root, h('main', { class: 'new-device' },
    h('div', { class: 'brand' }, mark(), h('span', null, 'Journal')),
    h('h1', null, 'This browser is new to your account'),
    h('p', { class: 'lede' }, `Your password is right. Your entries are encrypted with keys that live on your devices, so this browser needs them before it can open anything. Choose one way to give it them.`),
    h('div', { class: 'options' },
      passkey && h('section', { class: 'option wide', 'aria-labelledby': 'opt-passkey' },
        h('h2', { id: 'opt-passkey' }, icon('touch'), 'Use your passkey'),
        h('p', null, 'Your fingerprint, face or screen lock, with the passkey you added before.'),
        h('div', { class: 'option-body' }, pk), pkErr),
      h('section', { class: 'option', 'aria-labelledby': 'opt-approve' },
        h('h2', { id: 'opt-approve' }, icon('device'), 'Approve from another device'),
        h('p', null, 'On a device where you are signed in, open the journal, choose Devices, and type the code shown here.'),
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
    case 'passkey_failed': return 'That passkey answered, but it does not open this journal. Choose another way below.';
    case 'no_passkey': return 'That passkey is not one this account has. Choose another way below.';
    case 'passkey_unsupported': return 'This browser cannot use the passkey here. Choose another way below.';
    case 'network': return authMessage(e);
    default: return `The passkey did not work (${e.code}). Choose another way below.`;
  }
}

// ---- The journal ---------------------------------------------------------------------------
const view = { entries: [], status: 'loading', error: null, editing: null, fresh: null, tab: 'journal', pending: [] };

/** The client signed itself out because the server ended the session. */
function sessionEnded() {
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  if (DEMO) return demoScreen({ notice: { kind: 'warn', text: 'Your demo session ended.' } });
  authScreen({ mode: 'signin', notice: { kind: 'warn', text: 'Your session ended: the administrator signed you out, or this browser was removed from your account. Sign in again.' } });
}

/** Handles the errors every journal call can meet. Returns true if it took over the screen. */
async function fatal(error) {
  if (error.code === 'unauthorized') return true; // signed out: onChange showed sign-in

  if (error.code.startsWith('manifest_') && error.code !== 'manifest_refresh_failed') { startError(error); return true; }
  return false;
}

function journal() {
  const user = db.auth.user;
  if (!user) return signedOutScreen();
  view.status = 'loading';
  view.entries = [];
  view.editing = null;
  view.fresh = null;
  raw.rows = null;

  const devicesBtn = h('button', { class: 'btn quiet small', type: 'button', id: 'devices', onclick: devicesSheet }, icon('device'), 'Devices', h('span', { class: 'badge', hidden: true }));
  const page = h('div', { class: 'spread', 'data-tab': view.tab },
    h('section', { class: 'side journal-side', 'aria-label': 'Your journal' },
      h('header', { class: 'topbar' },
        h('div', { class: 'brand' }, mark(), h('span', null, 'Journal'), DEMO && h('a', { class: 'demo-tag', href: '/', title: 'Haystash' }, 'Live demo')),
        h('div', { class: 'account' },
          h('span', { class: 'who', title: user.email }, DEMO ? 'Throwaway account' : user.email),
          !DEMO && devicesBtn, themeButton(),
          h('button', { class: 'btn quiet small', type: 'button', id: 'sign-out', onclick: () => signOut(DEMO
            ? { kind: 'ok', text: 'Signed out. Your demo account stays in this browser: continue it any time.' }
            : { kind: 'ok', text: 'Signed out. This browser stays approved for your account.' }) }, 'Sign out'))),
      h('nav', { class: 'tabs', 'aria-label': 'View' },
        tabButton('journal', 'Your journal'), tabButton('stored', 'What the server stores')),
      h('div', { class: 'journal-body' }, DEMO && demoWarning(), composer(), h('div', { id: 'entries', 'aria-live': 'polite' }))),
    h('aside', { class: 'side stored-side', id: 'stored', 'aria-label': 'What the server stores' }));
  mount(root, page);
  renderEntries();
  renderStored();
  load();
  // A demo account lives in one browser: no other device can ask to be approved.
  if (!DEMO) startPolling(devicesBtn);
}

function tabButton(tab, label) {
  return h('button', { type: 'button', class: 'tab', 'aria-pressed': String(view.tab === tab), 'data-for': tab, onclick: () => {
    view.tab = tab;
    root.querySelector('.spread').dataset.tab = tab;
    for (const b of root.querySelectorAll('.tab')) b.setAttribute('aria-pressed', String(b.dataset.for === tab));
  } }, label);
}

async function load() {
  const r = await db.from(TABLE).select('*').order('created_at', { ascending: false }).limit(100).includeStored();
  if (r.error) {
    if (await fatal(r.error)) return;
    view.status = 'error';
    view.error = r.error;
  } else {
    view.status = 'ready';
    view.entries = r.data;
    raw.rows = r.stored;
    raw.at = Date.now();
  }
  renderEntries();
  renderStored();
}

function composer() {
  const title = h('input', { class: 'compose-title', id: 'new-title', placeholder: 'Title', 'aria-label': 'Title', maxlength: '200', autocomplete: 'off' });
  const body = h('textarea', { class: 'compose-body', id: 'new-body', placeholder: 'Write something only you should read.', 'aria-label': 'Entry', rows: '4' });
  const save = h('button', { class: 'btn primary', type: 'submit', id: 'save' }, 'Save entry');
  const err = h('p', { class: 'form-error', role: 'alert' });
  autosize(body);
  return h('form', { class: 'composer', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    if (!body.value.trim() && !title.value.trim()) { err.textContent = 'Write a title or some text first.'; return; }
    // The row's id is chosen here, so a save that has to be sent again cannot make a copy.
    const id = crypto.randomUUID();
    const r = await busy(save, 'Encrypting and saving', () => db.from(TABLE).insert({ id, title: title.value.trim() || null, body: body.value || null }));
    if (r.error && !r.error.stored) {
      if (await fatal(r.error)) return;
      err.textContent = writeMessage(r.error);
      return;
    }
    title.value = ''; body.value = ''; body.style.height = '';
    view.fresh = id;
    toast('Entry saved');
    await load();
  } },
    title, body,
    h('div', { class: 'compose-foot' },
      h('p', { class: 'compose-note' }, icon('lock'), h('span', null, 'What you write here is encrypted in this browser before it is sent. The title is not.')),
      save),
    err);
}

function autosize(t) {
  const fit = () => { t.style.height = 'auto'; t.style.height = `${t.scrollHeight + 2}px`; };
  t.addEventListener('input', fit);
}

function writeMessage(e, what = 'saved') {
  if (e.code === 'network') return `Not ${what}: the server could not be reached. Try again; it will not happen twice.`;
  if (e.code === 'manifest_refresh_failed') return `Not ${what}: the server changed which columns are locked, and this browser could not catch up. Try again.`;
  return `Not ${what}: something went wrong (${e.code}). Try again.`;
}

function renderEntries() {
  const slot = root.querySelector('#entries');
  if (!slot) return;
  if (view.status === 'loading') return mount(slot, h('p', { class: 'loading' }, 'Opening your entries', h('span', { class: 'dots', 'aria-hidden': 'true' })));
  if (view.status === 'error') {
    const e = view.error;
    const text = e.code === 'bad_cell'
      ? 'One of your entries could not be opened in this browser, so none are shown rather than a partial list. Its stored value is not one this browser wrote.'
      : e.code === 'network' ? 'The server could not be reached.' : `Your entries could not be loaded (${e.code}).`;
    return mount(slot, h('div', { class: 'notice error' }, icon('alert'),
      h('div', null, h('p', null, text), h('button', { class: 'btn secondary small', type: 'button', onclick: () => { view.status = 'loading'; renderEntries(); load(); } }, 'Try again'))));
  }
  if (!view.entries.length) {
    return mount(slot, h('div', { class: 'empty' },
      h('p', { class: 'empty-title' }, 'No entries yet'),
      h('p', null, 'Write the first one above. As soon as it is saved, the other side of this page shows the row exactly as the server stores it.')));
  }
  let lastDay = '';
  mount(slot, h('ol', { class: 'entries' }, view.entries.map(e => {
    const when = new Date(e.created_at);
    const day = DAY.format(when);
    const head = day !== lastDay ? h('li', { class: 'day' }, h('h2', null, day)) : null;
    lastDay = day;
    return [head, view.editing === e.id ? editEntry(e) : entryItem(e, when)];
  })));
}

function entryItem(e, when) {
  return h('li', { class: ['entry', view.fresh === e.id && 'fresh'], 'data-id': e.id, tabindex: '-1',
    onmouseenter: () => link(e.id, true), onmouseleave: () => link(e.id, false), onfocusin: () => link(e.id, true), onfocusout: () => link(e.id, false) },
    h('div', { class: 'entry-head' },
      h('h3', null, e.title || h('span', { class: 'muted' }, 'Untitled')),
      h('time', { datetime: e.created_at }, TIME.format(when))),
    e.body ? h('p', { class: 'entry-body' }, e.body) : h('p', { class: 'entry-body muted' }, 'No text.'),
    h('div', { class: 'entry-actions' },
      h('button', { class: 'btn quiet small', type: 'button', onclick: () => { view.editing = e.id; renderEntries(); root.querySelector('.edit-title')?.focus(); } }, icon('pen'), 'Edit'),
      h('button', { class: 'btn quiet small danger-quiet', type: 'button', onclick: () => confirmDelete(e) }, icon('trash'), 'Delete')));
}

function editEntry(e) {
  const title = h('input', { class: 'field edit-title', value: e.title ?? '', 'aria-label': 'Title', maxlength: '200' });
  const body = h('textarea', { class: 'field edit-body', 'aria-label': 'Entry', rows: '5' });
  body.value = e.body ?? '';
  autosize(body);
  const save = h('button', { class: 'btn primary small', type: 'submit' }, 'Save changes');
  const err = h('p', { class: 'form-error', role: 'alert' });
  return h('li', { class: 'entry editing', 'data-id': e.id },
    h('form', { novalidate: true, onsubmit: async ev => {
      ev.preventDefault();
      const r = await busy(save, 'Saving', () => db.from(TABLE).update({ title: title.value.trim() || null, body: body.value || null }).eq('id', e.id));
      if (r.error && !r.error.stored) {
        if (await fatal(r.error)) return;
        err.textContent = writeMessage(r.error);
        return;
      }
      view.editing = null;
      view.fresh = e.id;
      toast('Changes saved');
      await load();
    } },
      title, body, err,
      h('div', { class: 'edit-actions' },
        h('button', { class: 'btn quiet small', type: 'button', onclick: () => { view.editing = null; renderEntries(); } }, 'Cancel'), save)));
}

function confirmDelete(e) {
  sheet('Delete this entry', close => {
    const del = h('button', { class: 'btn danger', type: 'button', autofocus: true, onclick: async () => {
      const r = await busy(del, 'Deleting', () => db.from(TABLE).delete().eq('id', e.id));
      if (r.error) {
        close();
        if (await fatal(r.error)) return;
        toast(writeMessage(r.error, 'deleted'), 'error');
        return;
      }
      close();
      toast('Entry deleted');
      await load();
    } }, 'Delete entry');
    return h('div', null, sheetHead('Delete this entry?', close),
      h('div', { class: 'sheet-body' },
        h('p', null, h('strong', null, e.title || 'Untitled'), ' is removed from the database. Backups made before now still hold its row; the text in them stays encrypted.'),
        h('footer', { class: 'sheet-foot' }, h('button', { class: 'btn quiet', type: 'button', onclick: close }, 'Keep it'), del)));
  });
}

/** Highlight an entry's stored row, and the other way round. */
function link(id, on) {
  for (const el of root.querySelectorAll(`[data-id="${CSS.escape(id)}"]`)) el.classList.toggle('linked', on);
}

// ---- What the server stores ----------------------------------------------------------------
const FORMS = {
  device: { name: 'Locked on your device', line: 'Encrypted in your browser before it was sent. Only your devices hold the key.' },
  sealed: { name: 'Sealed by the server', line: 'Sealed to you when the column was locked. Your browser re-encrypts it the next time you read it.' },
  waiting: { name: 'Waiting, still readable', line: 'Kept readable until you sign in once; then it is sealed.' },
};
function cellForm(v) {
  if (typeof v !== 'string') return null;
  if (/^hs1\.k\.\d+\./.test(v)) return 'device';
  if (/^hs1\.s\.\d+\./.test(v)) return 'sealed';
  if (v.startsWith('hs0.')) return 'waiting';
  return null;
}
function cellParts(v) {
  const m = /^(hs1\.[ks]\.\d+\.)(.*)$/s.exec(v) || /^(hs0\.)(.*)$/s.exec(v);
  return m ? [m[1], m[2]] : ['', v];
}

function renderStored() {
  const side = root.querySelector('#stored');
  if (!side) return;
  const rows = raw.rows ?? [];
  const forms = new Set(rows.map(r => cellForm(r.body)).filter(Boolean));
  mount(side,
    h('div', { class: 'stored-inner' },
      h('header', { class: 'stored-head' },
        h('h2', null, 'What the server stores'),
        h('p', null, 'Your entries as the server sent them to this browser, before this browser decrypted them. The database, its backups and anyone who copies them hold the same.'),
        h('p', { class: 'explain' }, icon('lock'), h('span', null,
          h('strong', null, 'The body is stored as ciphertext. '),
          DEMO ? 'Only this browser holds the key that opens it, so only this browser can read what you wrote. Even Haystash, which runs this server, can’t.'
            : 'Only your devices hold the key that opens it, so only they can read what you wrote. Even whoever runs the server can’t.'))),
      h('ul', { class: 'legend' },
        h('li', null, h('span', { class: 'sample plain' }, 'Aa'), h('span', null, h('strong', null, 'Readable. '), 'Stored as you typed it. Anyone with access to the database can read it.')),
        h('li', null, h('span', { class: 'sample device mono' }, 'hs1.k'), h('span', null, h('strong', null, `${FORMS.device.name}. `), FORMS.device.line)),
        forms.has('sealed') && h('li', null, h('span', { class: 'sample device mono' }, 'hs1.s'), h('span', null, h('strong', null, `${FORMS.sealed.name}. `), FORMS.sealed.line)),
        forms.has('waiting') && h('li', null, h('span', { class: 'sample waiting mono' }, 'hs0.'), h('span', null, h('strong', null, `${FORMS.waiting.name}. `), FORMS.waiting.line))),
      storedRows(rows),
      raw.rows && h('details', { class: 'raw' },
        h('summary', null, 'The rows as received, ', h('code', null, `GET /v1/rows/${TABLE}`)),
        h('pre', { class: 'mono' }, JSON.stringify({ rows: raw.rows }, null, 2)),
        h('p', { class: 'help' }, `Received ${STAMP.format(raw.at)}. Indented for reading; the values are exactly as sent.`)),
      breach()));
}

function storedRows(rows) {
  if (view.status === 'loading' && !raw.rows) return h('p', { class: 'loading' }, 'Waiting for the server', h('span', { class: 'dots', 'aria-hidden': 'true' }));
  if (!raw.rows) return h('p', { class: 'stored-empty' }, 'Nothing received yet.');
  if (!rows.length) return h('p', { class: 'stored-empty' }, 'No rows yet. Save an entry and its row appears here.');
  return h('ol', { class: 'records' }, rows.map(r => h('li', { class: ['record', view.fresh === r.id && 'fresh'], 'data-id': r.id,
    onmouseenter: () => link(r.id, true), onmouseleave: () => link(r.id, false) },
    h('dl', null,
      field('title', r.title, 'Readable'),
      field('body', r.body, null),
      field('created_at', r.created_at, 'Readable'),
      field('owner', r.owner, 'Your account id'),
      field('id', r.id, 'Row id')))));
}

function field(name, value, note) {
  const form = cellForm(value);
  let shown;
  if (value === null || value === undefined) shown = h('span', { class: 'null mono' }, 'NULL');
  else if (form) {
    const [prefix, rest] = cellParts(value);
    shown = h('span', { class: ['cell', form, 'mono'], title: `${value.length} characters` },
      h('span', { class: 'cell-text' }, h('span', { class: 'cell-prefix' }, prefix), h('span', { class: 'cell-rest' }, rest)));
  } else shown = h('span', { class: 'plain' }, String(value));
  const label = form ? FORMS[form].name : value === null ? 'Empty' : note;
  return [h('dt', { class: 'mono' }, name),
    h('dd', null, shown, label && h('span', { class: ['form-name', form ?? 'open'] }, form && icon(form === 'waiting' ? 'open' : 'lock'), label))];
}

function breach() {
  return h('section', { class: 'breach', 'aria-labelledby': 'breach-title' },
    h('h3', { id: 'breach-title' }, 'If someone copies this database'),
    h('div', { class: 'breach-cols' },
      h('div', null, h('p', { class: 'breach-label' }, 'They can read'),
        h('ul', null, h('li', null, 'every title'), h('li', null, 'when each entry was written'), h('li', null, 'your account id and how many entries you have'), h('li', null, 'roughly how long each entry is'))),
      h('div', null, h('p', { class: 'breach-label' }, 'They cannot read'),
        h('ul', null, h('li', null, 'what you wrote in any entry'), h('li', null, 'the key that opens it, which is never sent')))),
    h('p', { class: 'breach-limit' }, 'The server cannot read your entries, but it could delete them or swap one of your encrypted entries for another of yours.'));
}

// ---- Approving another device --------------------------------------------------------------
function startPolling(btn) {
  stopPolling();
  let timer = null, stopped = false;
  const tick = async () => {
    if (stopped || !db.auth.user) return;
    if (document.visibilityState === 'visible') {
      const r = await db.auth.pendingDevices();
      if (stopped) return;
      if (r.error?.code === 'unauthorized') return; // signed out: onChange showed sign-in
      if (!r.error) {
        view.pending = r.data;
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

let refreshDevices = null;
function devicesSheet() {
  sheet('Devices', close => {
    const list = h('div', { class: 'pending' });
    const drafts = new Map();
    refreshDevices = () => {
      const p = view.pending;
      if (!p.length) {
        mount(list, h('div', { class: 'empty small' },
          h('p', { class: 'empty-title' }, 'No device is waiting'),
          h('p', null, 'To add one, sign in to the journal on it. It shows a code; type that code here to approve it.')));
        return;
      }
      if (list.dataset.ids === p.map(d => d.id).join()) return; // keep what is being typed
      list.dataset.ids = p.map(d => d.id).join();
      mount(list, h('ul', { class: 'pending-list' }, p.map(d => {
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
            if (r.error.code === 'unauthorized') return; // signed out: onChange showed sign-in
            err.textContent = r.error.code === 'approval_failed'
              ? 'That code does not match the one on the new device. Check all six groups again; if you are not holding that device, do not approve it.'
              : r.error.code === 'network' ? 'The server could not be reached. Try again.' : `That device could not be approved (${r.error.code}).`;
            return;
          }
          toast(`Approved. ${d.name} can now open your journal.`);
          view.pending = view.pending.filter(x => x.id !== d.id);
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
        h('p', { class: 'help' }, 'A device you approve gets your keys, so it can read every entry. Approve only devices you are holding.'),
        list, waysBackIn(db.auth.user?.email ?? '')));
  }, () => { refreshDevices = null; });
}

// ---- Ways back in: the passkeys that can open the journal on a new device -------------------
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
      return h('li', null, icon('touch'), h('span', { class: 'ways-name' }, k.name), h('span', { class: 'muted' }, `Added ${ADDED.format(k.created)}`), remove);
    }));
  }
  refresh();
  db.auth.passkeys.supported().then(ok => { if (ok) list.after(add); });
  return h('section', { class: 'ways', 'aria-labelledby': 'ways-title' },
    h('h3', { id: 'ways-title' }, 'Ways back in'),
    h('p', { class: 'help' }, 'On a new device, your journal opens with a passkey listed here, an approval from a signed-in device, or your recovery code.'),
    list, err);
}

start();
