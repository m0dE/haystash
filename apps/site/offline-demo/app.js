// Offline notes: the Haystash DB example of offline tables (docs/db/SPEC.md §8.1).
//
// Notes live in the table `notes` (owner access, offline on): `title` is an ordinary column,
// `body` is locked. The client keeps this user's notes on the device (IndexedDB, every record
// sealed under a key kept for this browser), writes go into an encrypted outbox at once, and
// sync runs whenever the server can be reached. Search runs here, over the notes opened in
// memory, so it finds words inside bodies the server only holds as ciphertext.
//
// Strict mode: the key that opens bodies exists only in memory, after a sign-in or a session
// resumed online. Reload with no network and titles still read, bodies show as locked, and a
// body written then is sealed to the user's own public key (an Offline cell) until the next
// unlock settles it.
//
// Two side panels show what each place holds: "Stored on this device" lists the client's
// IndexedDB records (sizes only; they are opaque), "What the server stores" the rows exactly as
// the server sent them (`includeStored()`).
//
// No framework, no build step, no request to any other origin. The project's address comes from
// config.js, the client from that project's /sdk/; sw.js keeps this page and that client so that
// the page opens with no network.
//
// The same files are the offline live demo at /offline-demo/ on the Haystash website (DEMO), on
// its own hosted project: there one button makes a throwaway account (a random address on
// demo.invalid and a random password, kept only in this browser), so a visitor types nothing
// personal. The demo skips the recovery code: nobody needs a way back into an account that lives
// in one browser and is deleted with the demo's data.

import config from './config.js';

const DEMO = location.pathname.startsWith('/offline-demo/');
const ADDRESS = DEMO ? config.demoAddress : config.address;
const PROJECT = ADDRESS ? new URL(ADDRESS, location.href).href.replace(/\/+$/, '') : location.origin;
const TABLE = 'notes';
const LOCAL_DB = 'haystash-db-local'; // the client's IndexedDB database (indexedDbLocalStore)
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
  check: 'M3.5 8.5l3 3 6-7',
  close: 'M4 4l8 8M12 4l-8 8',
  alert: 'M8 5.5v3.25M8 11v.01M7.13 2.5 1.8 11.75A1 1 0 0 0 2.67 13.25h10.66a1 1 0 0 0 .87-1.5L8.87 2.5a1 1 0 0 0-1.74 0Z',
  device: 'M5 2.5h6c.41 0 .75.34.75.75v9.5c0 .41-.34.75-.75.75H5a.75.75 0 0 1-.75-.75v-9.5c0-.41.34-.75.75-.75ZM7.25 11h1.5',
  server: 'M3 3.5h10v3.5H3zM3 9h10v3.5H3zM5.5 5.25v.01M5.5 10.75v.01',
  search: 'M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10ZM10.75 10.75 14 14',
  pen: 'M10.5 3 13 5.5 6 12.5H3.5V10L10.5 3Z',
  trash: 'M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8.4c.03.4.37.6.75.6h4.3c.38 0 .72-.2.75-.6l.6-8.4',
};
function icon(name, cls) {
  return h('svg', { class: ['icon', cls], viewBox: '0 0 16 16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    h('path', { d: PATHS[name] }));
}
function mark() { return h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span')); }
function brand() {
  return h('div', { class: 'brand' }, mark(), h('span', null, 'Offline notes'),
    DEMO && h('a', { class: 'demo-tag', href: '/', title: 'Haystash' }, 'Live demo'));
}
/** A `{ kind: 'ok' | 'warn', text }` notice above a form. */
const noticeLine = notice => h('p', { class: ['notice', notice.kind] }, icon(notice.kind === 'ok' ? 'check' : 'alert'), h('span', null, notice.text));
/** Both the browser and the sync loop say the server can be reached. */
const isOnline = () => db.sync.status.online && navigator.onLine;

let toastRegion;
function toast(message, kind = 'ok') {
  if (!toastRegion) { toastRegion = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastRegion); }
  const t = h('div', { class: ['toast', kind] }, icon(kind === 'error' ? 'alert' : 'check'), h('span', null, message));
  toastRegion.append(t);
  setTimeout(() => { t.classList.add('leaving'); setTimeout(() => t.remove(), 300); }, kind === 'error' ? 6000 : 3000);
}

/** A modal sheet on <dialog>. `render(close)` returns its content. */
function sheet(label, render) {
  const d = h('dialog', { class: 'sheet', 'aria-label': label });
  const close = () => d.close();
  d.addEventListener('close', () => d.remove());
  d.append(render(close));
  document.body.append(d);
  d.showModal();
  d.querySelector('[autofocus]')?.focus();
  return close;
}

async function busy(btn, label, fn) {
  const was = btn.textContent;
  btn.disabled = true; btn.classList.add('busy'); btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove('busy'); btn.textContent = was; }
}

const TIME = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const CLOCK = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
function bytes(n) { return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`; }
const isLockedValue = v => v !== null && typeof v === 'object' && v.locked === true;

// ---- Start ---------------------------------------------------------------------------------
let db = null;
let signingOut = false;
let stopNotes = () => {};
let notes = [];        // the rows of the local copy, as the app reads them
let search = '';
let editing = null;    // id of the note being edited
let shownUser = null;  // whose notes the screen shows

/** The service worker, which keeps this page and the client so that the page opens with no
 * network. It is told where the client is (`sdk`, a path on this origin) and serves nothing but
 * this folder and that /sdk/: its scope is this folder, so no other page of the site is touched. */
function registerWorker() {
  const project = new URL(PROJECT);
  if (!navigator.serviceWorker || project.origin !== location.origin) return;
  const sdk = `${project.pathname.replace(/\/+$/, '')}/sdk/`;
  navigator.serviceWorker.register(`sw.js?sdk=${encodeURIComponent(sdk)}`, { scope: './' }).catch(() => {});
}

async function start() {
  if (DEMO && !ADDRESS) return demoNotReady();
  registerWorker();
  loading(DEMO ? 'Opening the demo' : 'Opening your notes');
  let createClient;
  try {
    ({ createClient } = await import(`${PROJECT}/sdk/db.js`));
  } catch {
    return startError({ code: 'network' });
  }
  try {
    db = await createClient(PROJECT, { pinned: [`${TABLE}.body`], offline: { tables: [TABLE] } });
    db.local(TABLE); // not_offline: the table is not set up as an offline table
  } catch (e) {
    if (e?.code === 'manifest_pin_missing' || e?.code === 'not_offline') return DEMO ? demoNotReady() : setupScreen();
    return startError(e);
  }
  db.auth.onChange(user => {
    // Signed out elsewhere (another tab, the server ended the session and the copy is gone).
    if (!user && !signingOut && !db.sync.status.user && shownUser) signInScreen({ kind: 'warn', text: 'You were signed out.' });
  });
  db.sync.on('status', status => {
    if (shownUser && status.user && status.user !== shownUser) notesScreen();
    else if (shownUser && !status.user && !signingOut) signInScreen({ kind: 'warn', text: 'You were signed out, and this device’s copy of your notes was deleted.' });
    else renderStatus();
  });
  db.sync.on('error', e => {
    const what = e.op ? `A ${e.op.kind === 'insert' ? 'new note' : e.op.kind === 'update' ? 'change' : 'deletion'}` : 'A change';
    toast(e.code === 'row_gone'
      ? 'A note you changed was deleted on another device, so your change was dropped.'
      : `${what} was refused by the server and dropped (${e.code}).`, 'error');
    refreshPanels();
  });
  addEventListener('online', renderStatus);
  addEventListener('offline', renderStatus);
  if (db.sync.status.user) notesScreen();
  else signInScreen();
}

/** Sign-in, or in the demo its one button. */
function signInScreen(notice = null) {
  return DEMO ? demoScreen({ notice }) : authScreen({ mode: 'signin', notice });
}

function loading(what) {
  mount(root, h('main', { class: 'center-screen', 'aria-busy': 'true' }, brand(),
    h('p', { class: 'loading' }, what, h('span', { class: 'dots', 'aria-hidden': 'true' }))));
}

function problemScreen({ title, body, code, actions }) {
  shownUser = null;
  mount(root, h('main', { class: 'problem' }, brand(), h('h1', null, title),
    h('div', { class: 'prose' }, body),
    code && h('p', { class: 'error-code' }, 'Error code ', h('code', null, code)),
    h('div', { class: 'actions' }, actions ?? h('button', { class: 'btn primary', type: 'button', onclick: () => location.reload() }, 'Reload'))));
}

function startError(e) {
  const code = e?.code ?? 'unexpected';
  if (code === 'network' || code.startsWith('http_')) {
    return problemScreen({ title: 'The server did not answer', code,
      body: [h('p', null, 'Offline notes opens without a connection only after this browser has opened it online once (it needs the server’s signed list of locked columns, and your session).'),
        h('p', null, 'Check that the server is running and your connection works, then try again.')] });
  }
  if (code.startsWith('manifest_')) {
    return problemScreen({ title: 'This browser refused the server’s list of locked columns', code,
      body: [h('p', null, 'Until that is resolved the app reads and sends nothing, so that no note body is ever sent unencrypted.'),
        h('p', null, 'If you reset the development server at this address, this browser still remembers the old one: clear this site’s data and reload.')] });
  }
  return problemScreen({ title: 'Offline notes could not start', code, body: h('p', null, e?.message ?? 'Something went wrong in this browser. Reload to try again.') });
}

function setupScreen() {
  problemScreen({
    title: 'Set up the notes table',
    body: [
      h('p', null, 'This app keeps notes in an offline table named ', h('code', null, 'notes'), ' (owner access) whose ', h('code', null, 'body'), ' column is locked. This server does not have it yet.'),
      h('p', null, 'From the repository, with the admin token that ', h('code', null, 'scripts/db-dev.sh'), ' printed:'),
      h('pre', { class: 'cmd' }, `HAYSTASH_URL=${PROJECT} HAYSTASH_ADMIN_TOKEN=… node apps/site/offline-demo/setup.mjs`),
      h('p', null, 'Then reload this page. apps/site/offline-demo/README.md has the details.'),
    ],
  });
}

// ---- Sign in, create an account, a new device ---------------------------------------------
function authScreen({ mode, email = '', notice = null }) {
  stopNotes();
  shownUser = null;
  const signup = mode === 'signup';
  const err = h('p', { class: 'form-error', role: 'alert' });
  const emailIn = h('input', { class: 'field', id: 'email', type: 'email', autocomplete: 'email', required: true, value: email, autofocus: !email });
  const pwIn = h('input', { class: 'field', id: 'password', type: 'password', autocomplete: signup ? 'new-password' : 'current-password', required: true, autofocus: !!email });
  const submit = h('button', { class: 'btn primary wide', type: 'submit' }, signup ? 'Create account' : 'Sign in');
  const form = h('form', { class: 'auth-form', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    const creds = { email: emailIn.value.trim(), password: pwIn.value };
    if (!creds.email || !creds.password) { err.textContent = 'Enter your email and password.'; return; }
    if (signup && creds.password.length < 10) { err.textContent = 'Use at least 10 characters for the password.'; return; }
    const r = await busy(submit, signup ? 'Making your keys' : 'Signing in', () => (signup ? db.auth.signUp(creds) : db.auth.signIn(creds)));
    if (r.data?.recoveryCode) return codeScreen(r.data.recoveryCode, !r.error && !!db.auth.user, creds.email);
    if (r.error) { err.textContent = authMessage(r.error); return; }
    if (r.data.status === 'new_device') return newDeviceScreen(r.data);
    notesScreen();
  } },
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'email' }, 'Email'), emailIn),
    h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'password' }, 'Password'), pwIn,
      signup && h('p', { class: 'help' }, 'At least 10 characters.')),
    err, submit);
  mount(root, h('main', { class: 'auth' },
    h('section', { class: 'auth-side' }, brand(),
      h('h1', null, signup ? 'Notes that work offline' : 'Sign in to your notes'),
      h('p', { class: 'auth-lede' }, 'Write with or without a connection. Bodies are encrypted on this device before they are stored or sent; titles are ordinary columns.'),
      notice && noticeLine(notice),
      form,
      h('p', { class: 'switch' }, signup ? 'Already have an account? ' : 'New here? ',
        h('button', { class: 'link', type: 'button', onclick: () => authScreen({ mode: signup ? 'signin' : 'signup', email: emailIn.value.trim() }) },
          signup ? 'Sign in' : 'Create an account'))),
    h('aside', { class: 'explain-side' },
      h('h2', null, 'What this example shows'),
      h('ul', { class: 'explain-list' },
        h('li', null, h('strong', null, 'Offline first. '), 'Add, edit and delete notes with no network; they sync when it is back, and your other devices catch up.'),
        h('li', null, h('strong', null, 'Search inside locked bodies. '), 'It runs on this device, where the bodies are open. The server could never do it.'),
        h('li', null, h('strong', null, 'Two places, side by side. '), 'What this browser stores (encrypted records) and what the server stores (ciphertext cells for bodies).'),
        h('li', null, h('strong', null, 'Strict keys. '), 'The key that opens bodies is only ever in memory. Reload offline and bodies stay locked until you are back online.')))));
}

function authMessage(e) {
  switch (e.code) {
    case 'invalid_credentials': return 'That email and password do not match an account.';
    case 'email_taken': return 'An account with this email already exists. Sign in instead.';
    case 'too_many_attempts': return 'Too many attempts. Wait a few minutes, then try again.';
    case 'network': return 'Could not reach the server. Signing in needs a connection; after that, the notes work offline.';
    case 'recovery_failed': return 'That recovery code was not accepted. Check it and try again.';
    case 'pending_writes': return 'Changes made before are still waiting to sync.';
    default: return e.message || `Something went wrong (${e.code}).`;
  }
}

/** After sign-up: the recovery code, once. */
function codeScreen(code, signedIn, email) {
  const done = h('button', { class: 'btn primary', type: 'button', id: 'code-done', onclick: () => {
    if (signedIn && db.auth.user) notesScreen();
    else if (DEMO) signInScreen();
    else authScreen({ mode: 'signin', email, notice: { kind: 'warn', text: 'Your account is ready. Sign in to finish.' } });
  } }, 'I saved it');
  mount(root, h('main', { class: 'problem' }, brand(),
    h('h1', null, 'Save your recovery code'),
    h('div', { class: 'prose' },
      h('p', null, 'You need it to open your notes on another device. It is shown once; Haystash cannot show it again or reset it.'),
      h('p', { class: 'recovery mono', id: 'recovery-code' }, code)),
    h('div', { class: 'actions' }, done)));
  done.focus();
}

/** The password was right, but this browser has never held this account's keys. */
function newDeviceScreen(data) {
  const err = h('p', { class: 'form-error', role: 'alert' });
  const codeIn = h('input', { class: 'field mono', id: 'recovery-input', autocomplete: 'off', spellcheck: 'false', autofocus: true });
  const go = h('button', { class: 'btn primary', type: 'submit' }, 'Open my notes');
  mount(root, h('main', { class: 'problem' }, brand(),
    h('h1', null, 'A new device'),
    h('div', { class: 'prose' },
      h('p', null, 'This browser has not held your keys before. Enter the recovery code you saved when you made the account; your notes then sync here and stay on this device.'),
      h('form', { class: 'recover-form', onsubmit: async e => {
        e.preventDefault();
        err.textContent = '';
        const r = await busy(go, 'Opening your keys', () => data.recover(codeIn.value.trim()));
        if (r.error) { err.textContent = authMessage(r.error); return; }
        notesScreen();
      } }, h('label', { class: 'label', for: 'recovery-input' }, 'Recovery code'), codeIn, err, go)),
    h('div', { class: 'actions' }, h('button', { class: 'btn quiet', type: 'button', onclick: () => { db.auth.signOut(); signInScreen(); } }, 'Cancel'))));
}

// ---- The live demo: throwaway accounts -------------------------------------------------------
// The account's address and password are kept here, in this browser only, per project. The key
// is the journal demo's (apps/site/demo/app.js): were both demos ever on one project, they would
// share the account as the client shares its session there.
const DEMO_KEY = `haystash.demo.account.${PROJECT}`;
function demoAccount() {
  try {
    const a = JSON.parse(localStorage.getItem(DEMO_KEY));
    return typeof a?.email === 'string' && typeof a?.password === 'string' ? a : null;
  } catch { return null; }
}
const forgetDemoAccount = () => localStorage.removeItem(DEMO_KEY);
function randomText(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}

function demoWarning() {
  return h('p', { class: 'notice warn demo-warning' }, icon('alert'),
    h('span', null, h('strong', null, 'This is a demo. '), 'Its data is deleted regularly. Don’t type anything real.'));
}

function demoNotReady() {
  problemScreen({ title: 'The demo is not set up yet',
    body: [h('p', null, 'This page is ready, but the Haystash project it writes to has not been set up for it yet.'),
      h('p', null, 'Try again later, or read how offline tables work in the ', h('a', { href: '/docs.html' }, 'docs'), '.')],
    actions: h('a', { class: 'btn primary', href: '/' }, 'Back to Haystash') });
}

function demoScreen({ notice = null } = {}) {
  stopNotes();
  shownUser = null;
  const saved = demoAccount();
  const err = h('p', { class: 'form-error', role: 'alert' });
  const go = h('button', { class: 'btn primary wide', type: 'button', id: 'try-it', autofocus: true, onclick: async () => {
    err.textContent = '';
    const problem = await busy(go, saved ? 'Opening your demo notes' : 'Making a throwaway account and its keys',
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
    h('section', { class: 'auth-side' }, brand(),
      h('h1', null, 'Try notes that work offline'),
      h('p', { class: 'auth-lede' }, 'A small app on a real Haystash project. Write with or without a connection: bodies are encrypted in this browser before they are stored or sent, and beside your notes you see what this browser and the server each hold.'),
      demoWarning(),
      notice && noticeLine(notice),
      go, err,
      h('p', { class: 'help demo-how' }, saved
        ? 'Your demo account is kept in this browser.'
        : 'No email needed: this makes a throwaway account with a random address on demo.invalid and a random password that stays in this browser.'),
      fresh && h('p', { class: 'switch' }, fresh),
      h('p', { class: 'switch' }, h('a', { href: '/' }, 'What is Haystash?'))),
    h('aside', { class: 'explain-side' },
      h('h2', null, 'Try this'),
      h('ul', { class: 'explain-list' },
        h('li', null, h('strong', null, 'Write a note, then go offline. '), 'Turn the network off (your browser’s developer tools, or flight mode) and keep writing: changes wait on this device.'),
        h('li', null, h('strong', null, 'Come back online. '), 'Waiting changes sync by themselves; the server panel shows the bodies as ciphertext.'),
        h('li', null, h('strong', null, 'Search inside locked bodies. '), 'It runs on this device, where the bodies are open. The server could never do it.'),
        h('li', null, h('strong', null, 'Reload while offline. '), 'The page still opens: titles read, bodies stay locked until you’re back online, because the key that opens them is only ever in memory.')))));
}

/** Make a throwaway account and open the notes; a message for the person if it fails. */
async function demoStart() {
  const creds = { email: `demo-${randomText(6)}@demo.invalid`, password: randomText(24) };
  localStorage.setItem(DEMO_KEY, JSON.stringify(creds));
  const r = await db.auth.signUp(creds);
  if (r.error || !db.auth.user) {
    forgetDemoAccount();
    return r.error ? authMessage(r.error) : 'The demo account was not finished. Try again.';
  }
  notesScreen();
  return null;
}

/** Sign in to this browser's demo account; if it is gone (demo data is deleted regularly), make
 * a new one. */
async function demoContinue(saved) {
  const r = await db.auth.signIn(saved);
  if (!r.error && r.data.status !== 'new_device') { notesScreen(); return null; }
  if (r.error && ['network', 'too_many_attempts'].includes(r.error.code)) return authMessage(r.error);
  // Gone from the server, or this browser lost its keys: nobody can get back in, so start over.
  if (r.data?.status === 'new_device') {
    signingOut = true;
    try { await db.auth.signOut({ discardPending: true }); } catch { /* nothing to end */ } finally { signingOut = false; }
  }
  forgetDemoAccount();
  toast('Your earlier demo account is gone (demo data is deleted regularly), so here is a new one.');
  return demoStart();
}

// ---- The notes ----------------------------------------------------------------------------
function notesScreen() {
  stopNotes();
  const status = db.sync.status;
  shownUser = status.user;
  editing = null;
  const titleIn = h('input', { class: 'compose-title', id: 'new-title', placeholder: 'Title', 'aria-label': 'Title', maxlength: '200' });
  const bodyIn = h('textarea', { class: 'compose-body', id: 'new-body', placeholder: 'Write something only you can read…', 'aria-label': 'Body', rows: '3' });
  const save = h('button', { class: 'btn primary', type: 'submit', id: 'save-note' }, 'Save note');
  const err = h('p', { class: 'form-error', role: 'alert' });
  const composer = h('form', { class: 'composer', onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    const title = titleIn.value.trim();
    const body = bodyIn.value;
    if (!title && !body.trim()) { titleIn.focus(); return; }
    try {
      await db.local(TABLE).insert({ title: title || 'Untitled', body });
      titleIn.value = ''; bodyIn.value = '';
      titleIn.focus();
    } catch (x) { err.textContent = `Not saved: ${authMessage(x)}`; }
  } }, titleIn, bodyIn, err,
    h('div', { class: 'compose-foot' }, h('p', { class: 'compose-note', id: 'compose-note' }), save));
  const searchIn = h('input', { class: 'field search-field', id: 'search', type: 'search', placeholder: 'Search titles and bodies', 'aria-label': 'Search notes', value: search,
    oninput: () => { search = searchIn.value; renderNotes(); } });

  mount(root, h('div', { class: 'shell' },
    h('header', { class: 'topbar' }, brand(),
      h('div', { class: 'pills' },
        h('span', { class: 'pill', id: 'sync-pill', role: 'status', 'aria-live': 'polite' }),
        h('span', { class: 'pill keys', id: 'keys-pill', hidden: true }, icon('lock'), 'Keys locked until you’re back online')),
      h('div', { class: 'account' },
        h('span', { class: 'who', id: 'who' }),
        h('button', { class: 'btn quiet small', type: 'button', id: 'sign-out', onclick: e => signOutFlow(e.currentTarget) }, 'Sign out'))),
    h('p', { class: 'notice warn strict', id: 'strict', hidden: true }),
    h('div', { class: 'layout' },
      h('aside', { class: 'panel device-panel', id: 'device', 'aria-label': 'Stored on this device' }),
      h('main', { class: 'notes-main' }, DEMO && demoWarning(), composer,
        h('div', { class: 'search' }, h('div', { class: 'search-box' }, icon('search'), searchIn),
          h('p', { class: 'search-why', id: 'search-why' })),
        h('ul', { class: 'notes', id: 'notes', 'aria-live': 'polite' })),
      h('aside', { class: 'panel server-panel', id: 'server', 'aria-label': 'What the server stores' }))));
  renderStatus();
  renderDevice([]);
  renderServer();
  stopNotes = db.local(TABLE).subscribe(rows => { notes = rows; renderNotes(); refreshPanels(); });
  refreshPanels();
}

/** The sync pill: what the person needs to know about where their writes are. */
function syncState(s) {
  const online = s.online && navigator.onLine;
  const waiting = s.pending ? plural(s.pending, 'change') + ' waiting' : '';
  if (!online) return { state: 'offline', text: s.pending ? `Offline · ${waiting}` : 'Offline' };
  if (s.stopped) return { state: 'stopped', text: 'Sync paused: sign in again' };
  if (s.syncing) return { state: 'syncing', text: s.pending ? `Syncing ${waiting.replace(' waiting', '')}` : 'Syncing' };
  if (s.pending) return { state: 'waiting', text: waiting };
  if (!db.auth.user) return { state: 'waiting', text: 'Connecting' };
  return { state: 'online', text: 'Online · synced' };
}

let lastKeysOpen = null;
let lastSynced = null;
function renderStatus() {
  const pill = root.querySelector('#sync-pill');
  if (!pill || !db) return;
  const s = db.sync.status;
  shownUser ??= s.user; // right after a sign-in the copy may open a moment after the screen
  const { state, text } = syncState(s);
  pill.dataset.state = state;
  pill.textContent = text;
  const closed = !!s.user && !s.keysOpen;
  root.querySelector('#keys-pill').hidden = !closed;
  const strict = root.querySelector('#strict');
  strict.hidden = !closed;
  if (closed) {
    mount(strict, icon('lock'), h('span', null, s.stopped
      ? 'Your session ended, so the key that opens note bodies is gone from memory: titles still read, bodies stay locked and new ones are sealed to your public key until you sign in again. '
      : 'This page opened offline, and the key that opens bodies is never stored, only held in memory after an online sign-in: so titles read as usual, bodies stay locked, and new ones are sealed so only your keys open them, until you’re back online.'),
    s.stopped && h('button', { class: 'link', type: 'button', onclick: () => signInScreen({ kind: 'warn', text: DEMO
      ? 'Continue the demo: the same account signs in again, nothing on this device is lost, and waiting changes sync.'
      : 'Sign in again as the same account: nothing on this device is lost, and waiting changes sync.' }) }, 'Sign in again'));
  }
  root.querySelector('#who').textContent = DEMO ? 'Throwaway account' : db.auth.user?.email ?? (closed ? 'Offline session' : '');
  root.querySelector('#search-why').textContent = closed
    ? 'Bodies can’t be searched until your keys are open again; titles can.'
    : 'Search runs on this device over notes opened in memory, so it finds words inside bodies the server only ever holds as ciphertext.';
  root.querySelector('#compose-note').replaceChildren(icon('lock'), closed
    ? 'The body is sealed to your public key now; you can read it again once you’re back online.'
    : 'The body is encrypted on this device before it is stored or sent.');
  if (lastKeysOpen !== null && lastKeysOpen !== s.keysOpen) renderNotes();
  lastKeysOpen = s.keysOpen;
  if (s.lastSynced !== lastSynced) { lastSynced = s.lastSynced; refreshPanels(); }
}

function matches(note, q) {
  const has = v => typeof v === 'string' && v.toLowerCase().includes(q);
  return has(note.title) || has(note.body);
}

/** Newest first; notes not on the server yet (no created_at) on top. */
function sorted(rows) {
  return [...rows].sort((a, b) => (b.created_at ?? '￿').localeCompare(a.created_at ?? '￿') || String(a.id).localeCompare(String(b.id)));
}

function renderNotes() {
  const list = root.querySelector('#notes');
  if (!list) return;
  const q = search.trim().toLowerCase();
  const shown = sorted(q ? notes.filter(n => matches(n, q)) : notes);
  if (!notes.length) return mount(list, h('li', { class: 'empty' }, h('p', { class: 'empty-title' }, 'No notes yet'), h('p', null, 'Write one above. Then try it with the network off.')));
  if (!shown.length) return mount(list, h('li', { class: 'empty' }, h('p', null, 'No note matches “', search.trim(), '”.')));
  mount(list, shown.map(n => (n.id === editing ? editForm(n) : noteItem(n))));
}

function noteItem(n) {
  const locked = isLockedValue(n.body);
  return h('li', { class: 'note', 'data-id': n.id },
    h('div', { class: 'note-head' }, h('h3', { class: 'note-title' }, n.title || 'Untitled'),
      n.created_at ? h('time', null, TIME.format(new Date(n.created_at))) : h('span', { class: 'tag' }, 'Not on the server yet')),
    locked
      ? h('p', { class: 'note-body locked' }, icon('lock'), 'Locked until you’re back online')
      : n.body ? h('p', { class: 'note-body' }, n.body) : null,
    h('div', { class: 'note-actions' },
      h('button', { class: 'btn quiet small', type: 'button', onclick: () => { editing = n.id; renderNotes(); root.querySelector('.edit-title')?.focus(); } }, icon('pen'), 'Edit'),
      h('button', { class: 'btn quiet small danger-quiet', type: 'button', onclick: async () => {
        try { await db.local(TABLE).delete(n.id); toast('Deleted'); } catch (e) { toast(`Not deleted: ${authMessage(e)}`, 'error'); }
      } }, icon('trash'), 'Delete')));
}

function editForm(n) {
  const locked = isLockedValue(n.body);
  const titleIn = h('input', { class: 'field edit-title', value: n.title ?? '', 'aria-label': 'Title' });
  const bodyIn = h('textarea', { class: 'field edit-body', rows: '4', 'aria-label': 'Body',
    placeholder: locked ? 'The body is locked until you’re back online. Anything you type here replaces it.' : '' });
  if (!locked) bodyIn.value = n.body ?? '';
  const err = h('p', { class: 'form-error', role: 'alert' });
  return h('li', { class: 'note editing', 'data-id': n.id },
    h('form', { onsubmit: async e => {
      e.preventDefault();
      const values = {};
      if (titleIn.value.trim() !== (n.title ?? '')) values.title = titleIn.value.trim() || 'Untitled';
      if (locked ? bodyIn.value !== '' : bodyIn.value !== (n.body ?? '')) values.body = bodyIn.value;
      try {
        if (Object.keys(values).length) await db.local(TABLE).update(n.id, values);
        editing = null;
        renderNotes();
      } catch (x) { err.textContent = `Not saved: ${authMessage(x)}`; }
    } }, titleIn, bodyIn, err,
    h('div', { class: 'edit-actions' },
      h('button', { class: 'btn quiet small', type: 'button', onclick: () => { editing = null; renderNotes(); } }, 'Cancel'),
      h('button', { class: 'btn primary small', type: 'submit' }, 'Save'))));
}

// ---- Sign out: never drop waiting changes without asking -----------------------------------
async function signOutFlow(btn) {
  const r = await busy(btn, 'Signing out', () => signOut());
  if (r.error?.code === 'pending_writes') return pendingSheet();
  if (r.error && r.error.code !== 'network') toast(`Signed out, but: ${r.error.message}`, 'error');
}

async function signOut(opts) {
  signingOut = true;
  try {
    const r = await db.auth.signOut(opts);
    if (r.error?.code !== 'pending_writes') {
      stopNotes();
      signInScreen({ kind: 'ok', text: DEMO
        ? 'Signed out. This device’s copy of your notes was deleted; your demo account stays in this browser: continue it any time.'
        : 'Signed out. This device’s copy of your notes was deleted.' });
    }
    return r;
  } finally { signingOut = false; }
}

function pendingSheet() {
  const n = db.sync.status.pending;
  const online = isOnline();
  sheet('Changes not synced', close => h('div', { class: 'sheet-body', id: 'pending-sheet' },
    h('h2', null, `${plural(n, 'change')} not synced yet`),
    h('p', null, `${n === 1 ? 'One change' : `${n} changes`} on this device ${n === 1 ? 'has' : 'have'} not reached the server. Signing out deletes this device’s copy of your notes, and ${n === 1 ? 'that change' : 'those changes'} with it.`),
    h('p', null, online ? 'Sync first and nothing is lost.' : 'You’re offline, so they can’t be sent now. Stay signed in and they sync when you’re back online.'),
    h('div', { class: 'sheet-foot' },
      h('button', { class: 'btn secondary', type: 'button', autofocus: true, onclick: close }, 'Stay signed in'),
      online && h('button', { class: 'btn secondary', type: 'button', onclick: async e => {
        const r = await busy(e.currentTarget, 'Syncing', () => db.sync.now());
        close();
        if (r.error || r.data.pending) toast('Some changes could not be sent yet.', 'error');
        else await signOut();
      } }, 'Sync, then sign out'),
      h('button', { class: 'btn danger', type: 'button', id: 'discard', onclick: async () => { close(); await signOut({ discardPending: true }); } }, 'Sign out and discard'))));
}

// ---- The two panels ------------------------------------------------------------------------
let panelTimer = null;
/** Both panels, at most four times a second (a burst of changes is one refresh). */
function refreshPanels() {
  if (panelTimer) return;
  panelTimer = setTimeout(() => { panelTimer = null; refreshDevice(); refreshServer(); }, 250);
}

/** The client's records in IndexedDB for this user: `{ store, key, size }`. Read-only, and never
 * creates the database (it belongs to the client). */
function deviceRecords(user) {
  return new Promise(resolve => {
    const q = indexedDB.open(LOCAL_DB);
    q.onupgradeneeded = () => q.transaction.abort();
    q.onerror = () => resolve([]);
    q.onsuccess = () => {
      const d = q.result;
      if (!d.objectStoreNames.contains('records')) { d.close(); return resolve([]); }
      const out = [];
      const c = d.transaction('records').objectStore('records').openCursor();
      c.onerror = () => { d.close(); resolve(out); };
      c.onsuccess = e => {
        const cur = e.target.result;
        if (!cur) { d.close(); return resolve(out); }
        const [ns, store, key] = cur.key;
        if (typeof ns === 'string' && ns.endsWith(`|${user}`)) out.push({ store, key, size: cur.value.byteLength });
        cur.continue();
      };
    };
  });
}

async function refreshDevice() {
  const user = db.sync.status.user;
  if (!user || !root.querySelector('#device')) return;
  renderDevice(await deviceRecords(user));
}

function recordLabel({ store, key }) {
  if (store.startsWith('row:')) return ['Note', String(key).slice(0, 8)];
  if (store === 'outbox') return ['Change waiting', ''];
  if (key.startsWith('cursor:')) return ['Sync position', ''];
  if (key === 'box') return ['Your public key', ''];
  if (key === 'schema' || key.startsWith('locked:')) return ['Table info', ''];
  return ['Other', key];
}

function renderDevice(records) {
  const side = root.querySelector('#device');
  if (!side) return;
  const total = records.reduce((a, r) => a + r.size, 0);
  const order = r => (r.store.startsWith('row:') ? 0 : r.store === 'outbox' ? 1 : 2);
  const list = [...records].sort((a, b) => order(a) - order(b));
  mount(side, h('header', { class: 'panel-head' }, icon('device'), h('h2', null, 'Stored on this device')),
    h('p', { class: 'panel-lede' }, 'IndexedDB, as any script on this page could read it. Every record is sealed with AES-256-GCM under a key kept for this browser: titles, bodies and waiting changes alike. There is nothing readable to show, so only sizes.'),
    h('p', { class: 'panel-sum', id: 'device-sum' }, records.length ? `${plural(records.length, 'record')} · ${bytes(total)}` : 'Nothing stored yet.'),
    h('ul', { class: 'device-records' }, list.map(r => {
      const [label, hint] = recordLabel(r);
      return h('li', { class: ['device-record', r.store === 'outbox' && 'pending'] },
        h('span', { class: 'rec-label' }, label, hint && h('span', { class: 'rec-hint mono' }, hint)),
        h('span', { class: 'rec-bar', 'aria-hidden': 'true' }, h('span', { style: null })),
        h('span', { class: 'rec-size mono' }, bytes(r.size)));
    })));
  // Bar widths without inline styles (the CSP has no 'unsafe-inline'): a CSS custom property.
  const max = Math.max(1, ...list.map(r => r.size));
  side.querySelectorAll('.rec-bar > span').forEach((el, i) => el.style.setProperty('--w', `${Math.max(4, Math.round((list[i].size / max) * 100))}%`));
}

const server = { rows: null, at: 0, error: null };
let serverBusy = false;
async function refreshServer() {
  if (!root.querySelector('#server')) return;
  const online = isOnline();
  if (!db.auth.user || !online || serverBusy) return renderServer();
  serverBusy = true;
  try {
    const r = await db.from(TABLE).select('id, title, body, created_at').order('created_at', { ascending: false }).limit(50).includeStored();
    if (r.error) server.error = r.error;
    else { server.rows = r.stored; server.at = Date.now(); server.error = null; }
  } catch (e) { server.error = e; }
  serverBusy = false;
  renderServer();
}

function cellKind(v) {
  if (typeof v !== 'string') return null;
  if (v.startsWith('hs1.k.')) return ['device', 'Device cell'];
  if (v.startsWith('hs1.o.')) return ['offline', 'Offline cell: written with the keys locked, sealed to your public key; replaced at the next unlock'];
  if (v.startsWith('hs1.s.')) return ['sealed', 'Sealed cell'];
  return ['plain', 'Not a cell'];
}

function renderServer() {
  const side = root.querySelector('#server');
  if (!side) return;
  const online = isOnline();
  const when = server.at
    ? (online && db.auth.user ? `As of ${CLOCK.format(server.at)}.` : `Last fetched ${CLOCK.format(server.at)}; you’re offline now.`)
    : (online ? '' : 'You’re offline: nothing fetched yet.');
  mount(side, h('header', { class: 'panel-head' }, icon('server'), h('h2', null, 'What the server stores')),
    h('p', { class: 'panel-lede' }, 'Your rows exactly as the server sent them. The title is an ordinary column; the body is a cell that only your keys open. The server, its database and its backups never see more.'),
    h('p', { class: 'panel-sum' }, when),
    server.error && h('p', { class: 'notice error' }, icon('alert'), h('span', null, `Could not fetch: ${server.error.code ?? server.error.message}`)),
    server.rows && (server.rows.length
      ? h('ul', { class: 'server-rows', id: 'server-rows' }, server.rows.map(row => {
        const kind = cellKind(row.body);
        return h('li', { class: 'server-row', 'data-id': row.id },
          h('dl', null,
            h('dt', null, 'title'), h('dd', { class: 'plain' }, row.title ?? 'null'),
            h('dt', null, 'body'), h('dd', null, kind
              ? [h('code', { class: ['cell', kind[0]] }, h('span', { class: 'cell-prefix' }, row.body.slice(0, 7)), row.body.slice(7, 120), row.body.length > 120 ? '…' : ''),
                h('span', { class: ['cell-kind', kind[0]] }, kind[1])]
              : h('span', { class: 'null' }, 'null'))));
      }))
      : h('p', { class: 'panel-empty' }, 'No rows on the server yet.')));
}

start();
