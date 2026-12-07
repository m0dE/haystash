// The own-sign-in demo's page (docs/db/README.md, "Your app keeps its own sign-in").
//
// The app (server.mjs) signs people in its own way: here a pretend sign-in, three demo people,
// no password. Once it has, this page asks the app for a one-time ticket and hands it to the
// Haystash DB client (db.auth.signInWithTicket). The client's keys still come from this device,
// the recovery code or an approval. Notes live in the table `entries`: `title` is readable,
// `body` is locked, so it is encrypted in this browser before it is sent.
//
// Every request goes to this page's own origin: the app forwards /v1/, /gate/ and /sdk/.

import { createClient } from '/sdk/db.js';

const TABLE = 'entries';
const root = document.getElementById('app');

// ---- DOM helpers (as in the journal, apps/site/demo) ------------------------------------------------------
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
  for (const c of children.flat(Infinity)) if (c != null && c !== false && c !== true) el.append(c instanceof Node ? c : String(c));
}
function mount(el, ...children) { el.replaceChildren(); append(el, children); return el; }

const PATHS = {
  lock: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.5 0v1.75M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  copy: 'M5.5 5.5V3.25c0-.41.34-.75.75-.75h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75H10.5M3.25 5.5h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75h-6.5a.75.75 0 0 1-.75-.75v-6.5c0-.41.34-.75.75-.75Z',
  check: 'M3.5 8.5l3 3 6-7',
  alert: 'M8 5.5v3.25M8 11v.01M7.13 2.5 1.8 11.75A1 1 0 0 0 2.67 13.25h10.66a1 1 0 0 0 .87-1.5L8.87 2.5a1 1 0 0 0-1.74 0Z',
  device: 'M5 2.5h6c.41 0 .75.34.75.75v9.5c0 .41-.34.75-.75.75H5a.75.75 0 0 1-.75-.75v-9.5c0-.41.34-.75.75-.75ZM7.25 11h1.5',
  key: 'M10.25 2.75a3 3 0 1 1-2.6 4.5L3 11.9v1.6h1.6v-1.1h1.1v-1.1h1.1l1.4-1.4a3 3 0 0 1 2.05-7.15ZM10.75 5.25v.01',
  touch: 'M3.2 5.5a5.75 5.75 0 0 1 9.6 0M3.4 11.5c.4-.8.6-1.6.6-2.5a4 4 0 0 1 8 0c0 1.5-.2 2.9-.6 4.2M5.6 13.6c.8-1.2 1.15-2.8 1.15-4.6a1.25 1.25 0 0 1 2.5 0c0 2-.4 3.8-1.2 5.2',
};
function icon(name) {
  return h('svg', { class: 'icon', viewBox: '0 0 16 16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    h('path', { d: PATHS[name] }));
}
const brand = () => h('div', { class: 'brand' }, h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span')), h('span', null, 'Notes'));

let toastRegion;
function toast(message, kind = 'ok') {
  if (!toastRegion) { toastRegion = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastRegion); }
  const t = h('div', { class: ['toast', kind] }, icon(kind === 'error' ? 'alert' : 'check'), h('span', null, message));
  toastRegion.append(t);
  setTimeout(() => { t.classList.add('leaving'); setTimeout(() => t.remove(), 300); }, kind === 'error' ? 6000 : 3200);
}
async function busy(btn, label, fn) {
  const was = btn.textContent;
  btn.disabled = true; btn.classList.add('busy'); btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove('busy'); btn.textContent = was; }
}
const page = (...children) => mount(root, h('main', { class: 'page' }, brand(), children));

// ---- The app's own sign-in (server.mjs), not Haystash's --------------------------------------
async function app(method, path, body) {
  const r = await fetch(path, { method, headers: body ? { 'content-type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
}

// ---- Start ---------------------------------------------------------------------------------
let db = null;
let people = [];
let stopPolling = () => {};
let signingOut = false;

async function start(notice) {
  page(h('p', { class: 'loading' }, 'Opening', h('span', { class: 'dots', 'aria-hidden': 'true' })));
  let me;
  try {
    me = await app('GET', '/app/me');
    db ??= await createClient(location.origin, { pinned: [`${TABLE}.body`] });
  } catch (e) {
    return problem(e?.code === 'manifest_pin_missing' ? 'The notes table is not set up'
      : 'The demo could not start', e?.code === 'manifest_pin_missing'
      ? ['This Haystash DB server does not list ', h('code', null, 'entries.body'), ' as locked, so nothing is sent to it. ', h('code', null, 'scripts/own-signin-demo.sh'), ' sets it up: run it, then reload.']
      : `Something went wrong (${e?.code ?? 'network'}). Check that the Haystash DB server is running, then reload.`);
  }
  db.auth.onChange(user => { if (!user && !signingOut && root.querySelector('.notes-page')) signOut({ kind: 'warn', text: 'Your Haystash session ended (an administrator signed you out, or this browser was removed). Sign in again.' }); });
  people = me.body.people;
  if (me.body.person) return connect(me.body.person);
  // Signed out of the app: then out of Haystash too, so the two never disagree.
  if (db.auth.user) await db.auth.signOut();
  signInScreen(notice);
}

function problem(title, text) {
  stopPolling();
  page(h('h1', null, title), h('p', { class: 'lede' }, text),
    h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: () => location.reload() }, 'Reload')));
}

async function signOut(notice) {
  stopPolling();
  signingOut = true;
  try { await db.auth.signOut(); } finally { signingOut = false; }
  await app('POST', '/app/logout', {});
  signInScreen(notice ?? { kind: 'ok', text: 'Signed out of the app and of Haystash DB. This browser keeps its keys for next time.' });
}

function signInScreen(notice) {
  stopPolling();
  const err = h('p', { class: 'form-error', role: 'alert' });
  page(
    h('h1', null, 'Sign in to Notes'),
    notice && h('p', { class: ['notice', notice.kind] }, icon(notice.kind === 'ok' ? 'check' : 'alert'), h('span', null, notice.text)),
    h('div', { class: 'explain' },
      h('p', null, h('strong', null, 'This app signs people in itself. '), 'A real app would check a password here, or use Google. This demo does not check anything: pick a person.'),
      h('p', null, 'Either way, Haystash DB never sees a password. After its own sign-in, this app’s server asks Haystash DB for a one-time ticket for that person, and this page hands the ticket over.')),
    h('div', { class: 'people' }, people.map(p => {
      const b = h('button', { class: 'btn secondary', type: 'button', onclick: async () => {
        err.textContent = '';
        const r = await busy(b, 'Signing in', () => app('POST', '/app/login', { person: p.id }));
        if (r.status !== 200) { err.textContent = `The app did not sign you in (${r.body?.code ?? r.status}).`; return; }
        connect(r.body.person);
      } }, `Sign in as ${p.name}`);
      return b;
    })),
    err);
}

/** Signed in to the app as `person`: now to Haystash DB, with a ticket only if needed. */
async function connect(person) {
  page(h('p', { class: 'loading' }, `Signing in as ${person.name}`, h('span', { class: 'dots', 'aria-hidden': 'true' })));
  // A stored session resumed for this person: no ticket needed. For someone else: sign out first.
  if (db.auth.user?.id === person.id) return openNotes(person);
  if (db.auth.user) await db.auth.signOut();
  const t = await app('POST', '/app/ticket', {});
  if (t.status === 401) return signInScreen({ kind: 'warn', text: 'The app’s sign-in ended. Sign in again.' });
  if (t.status !== 200) return retry(person, `The app could not get a ticket (${t.body?.code ?? t.status}).`);
  const r = await db.auth.signInWithTicket({ userId: t.body.userId, ticket: t.body.ticket });
  if (r.data?.recoveryCode && (r.error || !db.auth.user)) return codeScreen(person, r.data.recoveryCode, r.error);
  if (r.data?.recoveryCode) return protect(person, r.data.recoveryCode);
  if (r.error) return retry(person, `Haystash DB did not sign you in (${r.error.code}).`);
  if (r.data.status === 'new_device') return newDevice(person, r.data, r.data.hasPasskey && await db.auth.passkeys.supported());
  openNotes(person);
}

// ---- A way back in before the notes: a passkey, or a recovery code saved on this browser -----
// The flag says only that the person confirmed saving a code here; it never holds the code.
const savedKey = id => `haystash.own-signin.code-saved.${id}`;
const codeSaved = id => localStorage.getItem(savedKey(id)) === '1';
const markCodeSaved = id => localStorage.setItem(savedKey(id), '1');

/** The notes, for a person with a way back in; otherwise "Protect your notes". An error listing
 * the passkeys opens the notes: nobody is locked out by a failed request. */
async function openNotes(person) {
  if (!codeSaved(person.id)) {
    const r = await db.auth.listPasskeys();
    if (!r.error && !r.data.length) return protect(person, null);
  }
  notes(person);
}

function retry(person, text) {
  page(h('p', { class: 'notice error' }, icon('alert'), h('span', null, text)),
    h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: () => connect(person) }, 'Try again with a new ticket'), ' ',
      h('button', { class: 'btn quiet', type: 'button', onclick: () => signOut() }, 'Sign out')));
}

// ---- First time: a passkey, or the recovery code once ---------------------------------------
// The code stays in memory here until there is a passkey or the person says they saved it.
async function protect(person, code) {
  const supported = await db.auth.passkeys.supported();
  if (!supported && code) return codeScreen(person, code, null, 'This browser cannot use a passkey, so save a recovery code instead.');
  const err = h('p', { class: 'form-error', role: 'alert' });
  // No code in memory (a reload lost it): the link gets a new one with a fresh ticket.
  const other = h('button', { class: 'link', type: 'button', onclick: async () => {
    if (code) return codeScreen(person, code);
    err.textContent = '';
    const r = await busy(other, 'Getting a new code', async () => {
      const t = await app('POST', '/app/ticket', {});
      if (t.status !== 200) return { error: { code: t.body?.code ?? String(t.status) } };
      return db.auth.newRecoveryCode({ ticket: t.body.ticket });
    });
    if (r.error) { err.textContent = `No new code was made (${r.error.code}). Try again.`; return; }
    codeScreen(person, r.data.recoveryCode, null, 'This new code replaces any recovery code you had before.');
  } }, 'Use a recovery code instead');
  const use = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    err.textContent = '';
    const r = await busy(use, 'Waiting for your passkey', () => db.auth.addPasskey({ name: person.name }));
    if (!r.error) { toast('Passkey added. It opens your notes on a new device.'); return notes(person); }
    if (r.error.code === 'passkey_unsupported' && code) return codeScreen(person, code, null, 'This browser or passkey could not be used to protect your notes, so save a recovery code instead.');
    if (r.error.code === 'passkey_unsupported') { err.textContent = 'This browser or passkey could not be used to protect your notes. Use a recovery code instead.'; return; }
    err.textContent = r.error.code === 'passkey_cancelled' ? 'Nothing was set up. Try again, or use a recovery code instead.' : `The passkey was not added (${r.error.code}). Try again, or use a recovery code instead.`;
  } }, 'Use fingerprint, face or screen lock');
  page(
    h('h1', null, 'Protect your notes'),
    h('p', { class: 'lede' }, code
      ? `This is ${person.name}’s first sign-in on Haystash DB, so this browser just made the keys. If this browser is lost, you need a way to open the locked notes on a new one.`
      : `${person.name} has no passkey yet, and this browser has no record of a saved recovery code. If this browser is lost, you need a way to open the locked notes on a new one.`),
    supported
      ? h('p', { class: 'lede' }, 'A passkey does that: your phone or computer keeps the key, synced by Apple, Google or your password manager. There is nothing to write down.')
      : h('p', { class: 'notice warn' }, icon('alert'), h('span', null, 'This browser cannot use a passkey, so use a recovery code.')),
    h('div', { class: 'protect-actions' }, supported && use, other),
    err);
}

function codeScreen(person, code, error, why) {
  const saved = h('input', { type: 'checkbox', id: 'saved' });
  const next = h('button', { class: 'btn primary', type: 'button', disabled: true, onclick: () => { markCodeSaved(person.id); return db.auth.user ? notes(person) : connect(person); } }, 'I saved it, open my notes');
  saved.addEventListener('change', () => { next.disabled = !saved.checked; });
  page(
    h('h1', null, 'Save your recovery code'),
    why && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, why)),
    h('p', { class: 'lede' }, `This is ${person.name}’s first sign-in on Haystash DB, so this browser just made the keys. If every device is lost, this code is the only way back to the locked notes. Nobody else has a copy: not this app and not Haystash DB. It is shown only now.`),
    error && h('p', { class: 'notice warn' }, icon('alert'), h('span', null, `The last step did not finish (${error.code}). Save the code; the next button signs in again.`)),
    h('figure', { class: 'recovery', 'data-code': code },
      h('figcaption', { class: 'sr-only' }, 'Recovery code'),
      h('div', { class: 'groups mono' }, code.split('-').map(g => h('span', null, g))),
      h('button', { class: 'btn secondary small', type: 'button', onclick: () => navigator.clipboard.writeText(code).then(() => toast('Recovery code copied'), () => toast('Select the code and copy it.', 'error')) }, icon('copy'), 'Copy')),
    h('div', { class: 'code-confirm' }, h('label', { class: 'check', for: 'saved' }, saved, 'I have saved the recovery code'), next));
}

// ---- A browser this person has not used before ---------------------------------------------
function newDevice(person, nd, passkey) {
  let waiting = false;
  const pkErr = h('p', { class: 'form-error passkey-error', role: 'alert' });
  const pk = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    pkErr.textContent = '';
    const r = await busy(pk, 'Waiting for your passkey', () => nd.usePasskey());
    if (r.error) { pkErr.textContent = passkeyMessage(r.error); return; }
    waiting = false;
    markCodeSaved(person.id); // a device that got in this way has a way back
    toast('This browser can now open the notes');
    notes(person);
  } }, 'Use your passkey');

  const slot = h('div', { class: 'option-body' });
  const approveErr = h('p', { class: 'form-error', role: 'alert' });
  const ask = h('button', { class: 'btn secondary', type: 'button', onclick: async () => {
    approveErr.textContent = '';
    const r = await busy(ask, 'Asking', () => nd.requestApproval());
    if (r.error) { approveErr.textContent = `Could not ask (${r.error.code}).`; return; }
    waiting = true;
    mount(slot, h('p', { class: 'approval-code mono', 'data-approval-code': r.data.code }, r.data.code),
      h('p', { class: 'waiting' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), 'Waiting for approval. Keep this page open.'));
    const done = await r.data.done;
    if (!waiting || done.error?.code === 'cancelled') return;
    if (done.error) { mount(slot, ask); approveErr.textContent = `The approval stopped (${done.error.code}). Try again.`; return; }
    markCodeSaved(person.id); // approved from another device: the person has a way back
    toast('This browser is approved');
    notes(person);
  } }, 'Show the approval code');
  slot.append(ask);

  const codeIn = h('input', { class: 'field mono', id: 'recovery-code', autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-…' });
  const recErr = h('p', { class: 'form-error', role: 'alert' });
  const use = h('button', { class: 'btn secondary', type: 'submit' }, 'Use recovery code');
  const recover = h('form', { class: 'option-body', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    recErr.textContent = '';
    const typed = codeIn.value.replace(/\s+/g, '');
    if (!typed) { recErr.textContent = 'Type the recovery code shown at the first sign-in.'; return; }
    const r = await busy(use, 'Checking', () => nd.recover(typed));
    if (r.error) { recErr.textContent = r.error.code === 'cancelled' ? '' : 'That recovery code was not accepted. Check it and try again.'; return; }
    waiting = false;
    markCodeSaved(person.id); // a device that got in this way has a way back
    toast('This browser can now open the notes');
    notes(person);
  } }, h('label', { class: 'label', for: 'recovery-code' }, 'Recovery code'), codeIn, recErr, use);

  page(
    h('h1', null, 'This browser is new to your account'),
    h('p', { class: 'lede' }, `The app signed you in as ${person.name}, and the ticket was accepted. The locked notes open only with keys from your devices, so this browser needs them first. Choose one way.`),
    h('div', { class: 'options' },
      passkey && h('section', { class: 'option wide' }, h('h2', null, icon('touch'), 'Use your passkey'),
        h('p', null, 'Your fingerprint, face or screen lock, with the passkey you added before.'), h('div', { class: 'option-body' }, pk), pkErr),
      h('section', { class: 'option' }, h('h2', null, icon('device'), 'Approve from another device'),
        h('p', null, 'On a browser where you are signed in, type the code shown here.'), slot, approveErr),
      h('section', { class: 'option' }, h('h2', null, icon('key'), 'Use your recovery code'),
        h('p', null, 'The code shown at your first sign-in.'), recover)),
    h('p', { class: 'switch' }, h('button', { class: 'link', type: 'button', onclick: () => { waiting = false; signOut(); } }, 'Sign out')));
}

function passkeyMessage(e) {
  switch (e.code) {
    case 'passkey_cancelled': return 'The passkey prompt was closed, so nothing changed. Try again, or choose another way below.';
    case 'passkey_failed': return 'That passkey answered, but it does not open these notes. Choose another way below.';
    case 'no_passkey': return 'That passkey is not one this account has. Choose another way below.';
    case 'passkey_unsupported': return 'This browser cannot use the passkey here. Choose another way below.';
    default: return `The passkey did not work (${e.code}). Choose another way below.`;
  }
}

// ---- Signed in: the notes ------------------------------------------------------------------
function notes(person) {
  const list = h('div', { id: 'notes', 'aria-live': 'polite' }, h('p', { class: 'loading' }, 'Opening your notes', h('span', { class: 'dots', 'aria-hidden': 'true' })));
  const pending = h('div', { id: 'pending' });
  const title = h('input', { class: 'compose-title', id: 'new-title', placeholder: 'Title (stored readable)', 'aria-label': 'Title', maxlength: '200', autocomplete: 'off' });
  const body = h('textarea', { class: 'compose-body', id: 'new-body', placeholder: 'Note (locked: encrypted in this browser)', 'aria-label': 'Note', rows: '3' });
  const save = h('button', { class: 'btn primary', type: 'submit', id: 'save' }, 'Save note');
  const err = h('p', { class: 'form-error', role: 'alert' });
  const form = h('form', { class: 'composer', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    if (!body.value.trim() && !title.value.trim()) { err.textContent = 'Write a title or a note first.'; return; }
    const id = crypto.randomUUID(); // chosen here, so sending again cannot make a copy
    const r = await busy(save, 'Encrypting and saving', () => db.from(TABLE).insert({ id, title: title.value.trim() || null, body: body.value || null }));
    if (r.error && !r.error.stored) { if (r.error.code !== 'unauthorized') err.textContent = `Not saved (${r.error.code}). Try again.`; return; }
    title.value = ''; body.value = '';
    toast('Note saved');
    load(list);
  } }, title, body,
    h('div', { class: 'compose-foot' },
      h('p', { class: 'compose-note' }, icon('lock'), h('span', null, 'The note is encrypted in this browser before it is sent. The title is not.')), save), err);

  page(
    h('header', { class: 'topbar' }, h('h1', null, 'Your notes'),
      h('div', { class: 'account' }, h('span', { class: 'who' }, `Signed in as ${person.name} (${person.id})`),
        h('button', { class: 'btn quiet small', type: 'button', id: 'sign-out', onclick: () => signOut() }, 'Sign out'))),
    h('div', { class: 'explain' }, h('p', null, 'This app signed you in by itself. Haystash DB got a one-time ticket for ', h('code', null, person.id), ' from the app’s server, never a password. Under each note is what the Haystash DB server stores for it: it cannot read the note.')),
    pending, waysBackIn(person), form, list);
  root.querySelector('main').classList.add('notes-page');
  load(list);
  startPolling(pending);
}

async function load(list) {
  const r = await db.from(TABLE).select('*').order('created_at', { ascending: false }).limit(100).includeStored();
  if (r.error) {
    if (r.error.code !== 'unauthorized') mount(list, h('p', { class: 'notice error' }, icon('alert'), h('span', null, `Your notes could not be loaded (${r.error.code}).`)));
    return;
  }
  if (!r.data.length) return mount(list, h('div', { class: 'empty' }, h('p', { class: 'empty-title' }, 'No notes yet'), h('p', null, 'Write the first one above.')));
  // `stored` holds the rows of this same answer as the server sent them, before decrypting.
  const stored = new Map(r.stored.map(row => [row.id, row.body]));
  mount(list, h('ol', { class: 'notes' }, r.data.map(n => {
    const cell = stored.get(n.id);
    return h('li', { class: 'entry', 'data-id': n.id },
      h('div', { class: 'entry-head' }, h('h3', null, n.title || h('span', { class: 'muted' }, 'Untitled'))),
      n.body ? h('p', { class: 'entry-body' }, n.body) : h('p', { class: 'entry-body muted' }, 'No text.'),
      typeof cell === 'string' && h('p', { class: 'stored-line' }, icon('lock'), 'The server stores the note as',
        h('code', { class: 'cell', 'data-stored': cell, title: `${cell.length} characters` }, cell.length > 40 ? `${cell.slice(0, 40)}…` : cell),
        `(${cell.length} characters), which only your devices can open.`));
  })));
}

// ---- Ways back in: the passkeys that can open the notes on a new device -----------------------
const ADDED = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });

function waysBackIn(person) {
  const list = h('ul', { class: 'ways-list' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const add = h('button', { class: 'btn secondary small', type: 'button', onclick: async () => {
    err.textContent = '';
    const r = await busy(add, 'Waiting for your passkey', () => db.auth.addPasskey({ name: person.name }));
    if (r.error) {
      err.textContent = { passkey_cancelled: 'Nothing was added.', passkey_exists: 'That passkey is already on the list.', passkey_unsupported: 'This browser or passkey cannot be used for this.' }[r.error.code] ?? `The passkey was not added (${r.error.code}).`;
      return;
    }
    toast('Passkey added');
    refresh();
  } }, 'Add a passkey');
  const panel = h('section', { class: 'ways', 'aria-labelledby': 'ways-title' },
    h('h2', { id: 'ways-title' }, 'Ways back in'),
    h('p', { class: 'help' }, 'On a new browser, your notes open with a passkey listed here, an approval from a signed-in device, or your recovery code if you saved one.'),
    list, err);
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
  return panel;
}

// ---- Approving another device, while one is waiting ----------------------------------------
function startPolling(slot) {
  stopPolling();
  let timer = null, stopped = false, shown = '';
  const tick = async () => {
    if (stopped || !db.auth.user) return;
    const r = document.visibilityState === 'visible' ? await db.auth.pendingDevices() : null;
    if (stopped) return;
    if (r && !r.error) {
      const ids = r.data.map(d => d.id).join();
      if (ids !== shown) { shown = ids; mount(slot, r.data.map(approveForm)); }
    }
    timer = setTimeout(tick, 2500);
  };
  tick();
  stopPolling = () => { stopped = true; clearTimeout(timer); };
}

function approveForm(d) {
  const input = h('input', { class: 'field mono', id: `code-${d.id}`, autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const approve = h('button', { class: 'btn primary', type: 'submit' }, 'Approve');
  const form = h('form', { class: 'approve-panel', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    err.textContent = '';
    if (!input.value.trim()) { err.textContent = 'Type the code the new device shows.'; return; }
    const r = await busy(approve, 'Approving', () => db.auth.approveDevice(d.id, input.value.trim()));
    if (r.error) {
      err.textContent = r.error.code === 'approval_failed' ? 'That code does not match the one on the new device. If you are not holding that device, do not approve it.' : `Not approved (${r.error.code}).`;
      return;
    }
    toast(`Approved. ${d.name} can now open your notes.`);
    form.remove();
  } },
    h('h2', null, icon('device'), `${d.name} is waiting to be approved`),
    h('p', { class: 'help' }, 'A device you approve gets your keys and can read every note. Approve only a device you are holding.'),
    h('label', { class: 'label', for: `code-${d.id}` }, 'Code shown on that device'),
    h('div', { class: 'pending-row' }, input, approve), err);
  return form;
}

start();
