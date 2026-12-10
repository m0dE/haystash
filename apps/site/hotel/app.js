// Stash Hotel: a hotel's staff-side property management (calendar, front desk, guests, rooms)
// on Haystash DB, with no backend of its own. Derived from miniCal (its data model, booking
// states and screens); the sign-in and key screens are apps/journal's.
//
// Every guest and booking detail is in a locked column (schema.js): encrypted in this browser
// before it is sent, decrypted here when read. The project's server, its database and its
// backups hold only ciphertext for them; the key never leaves the account's devices.
//
// No framework and no build step: static files served from haystash.com/hotel/.

import { PROJECT_URL } from './config.js';
import { PINNED } from './schema.js';
import { h, mount, icon, brand, themeButton, toast } from './ui.js';
import { setupAuth, authScreen, openApp, signOut, loading, startError, startPolling, devicesSheet, problemScreen } from './auth.js';
import { data, useClient, loadAll, today, deskBuckets } from './store.js';
import { calendarView } from './calendar.js';
import { deskView } from './desk.js';
import { guestsView } from './guests.js';
import { roomsView, setupScreen } from './rooms.js';
import { storedView } from './stored.js';
import { openBooking } from './booking.js';

const root = document.getElementById('app');
let db = null;

const VIEWS = {
  calendar: { label: 'Calendar', icon: 'calendar', render: calendarView },
  desk: { label: 'Front desk', icon: 'desk', render: deskView },
  guests: { label: 'Guests', icon: 'guests', render: guestsView },
  rooms: { label: 'Rooms', icon: 'rooms', render: roomsView },
  stored: { label: 'Server view', icon: 'server', render: storedView },
};
const current = () => (location.hash.slice(1) in VIEWS ? location.hash.slice(1) : 'calendar');

async function start() {
  loading('Opening Stash Hotel');
  try {
    // The client comes from the project itself, so it always matches its server.
    const { createClient } = await import(`${PROJECT_URL}/sdk/db.js`);
    db = await createClient(PROJECT_URL, { pinned: PINNED });
  } catch (e) {
    return startError(e, start);
  }
  useClient(db);
  setupAuth({ db, onOpen: open });
  if (db.auth.user) openApp();
  else authScreen({ mode: 'signin' });
}

/** Loads everything, then shows the hotel (or its first-run set-up). */
async function open() {
  loading('Decrypting your hotel');
  const error = await loadAll();
  if (error) return failed(error, open);
  if (!data.hotel) return setupScreen(root, ctx);
  shell();
}

/** Errors every read or write can meet. */
function failed(error, retry) {
  if (error.code === 'unauthorized') return; // signed out: auth showed sign-in
  if (error.code.startsWith('manifest_') && error.code !== 'manifest_refresh_failed') return startError(error);
  if (error.code === 'bad_cell') {
    return problemScreen({ title: 'Some of your data could not be opened', code: error.code,
      body: h('p', null, 'A stored value is not one your devices wrote, so nothing is shown rather than a partial hotel. Tell whoever runs the database.') });
  }
  return startError(error, retry);
}

function writeError(e, what = 'saved') {
  if (e.code === 'network') return `Not ${what}: the server could not be reached. Try again; it will not happen twice.`;
  if (e.code === 'manifest_refresh_failed') return `Not ${what}: the database changed which columns are locked, and this browser could not catch up. Try again.`;
  if (e.code === 'unauthorized') return 'Your session ended. Sign in again.';
  return `Not ${what}: something went wrong (${e.code}). Try again.`;
}

const ctx = { refresh: () => (root.querySelector('.shell') ? render() : open()), writeError };

function shell() {
  const user = db.auth.user;
  const devicesBtn = h('button', { class: 'icon-btn', type: 'button', id: 'devices', 'aria-label': 'Devices', title: 'Devices and passkeys', onclick: devicesSheet },
    icon('device'), h('span', { class: 'badge', hidden: true }));
  mount(root, h('div', { class: 'shell' },
    h('header', { class: 'topbar' },
      h('a', { class: 'home', href: '#calendar' }, brand(), h('span', { class: 'hotel-name' }, data.hotel.name)),
      h('nav', { class: 'nav', 'aria-label': 'Sections' }, Object.entries(VIEWS).map(([k, v]) =>
        h('a', { href: `#${k}`, class: 'nav-link', 'data-view': k }, icon(v.icon), h('span', null, v.label), k === 'desk' && h('span', { class: 'badge', hidden: true, id: 'desk-badge' })))),
      h('div', { class: 'account' },
        h('button', { class: 'btn primary small', type: 'button', id: 'new-booking', onclick: () => openBooking(null, ctx.refresh, writeError) }, icon('plus'), 'Booking'),
        devicesBtn, themeButton(),
        h('span', { class: 'who', title: user.email }, user.email),
        h('button', { class: 'btn quiet small', type: 'button', id: 'sign-out', onclick: () => signOut({ kind: 'ok', text: 'Signed out. This browser stays approved for your account.' }) }, 'Sign out'))),
    h('main', { class: 'view', id: 'view' })));
  startPolling(devicesBtn);
  render();
}

function render() {
  const view = root.querySelector('#view');
  if (!view) return;
  const k = current();
  for (const a of root.querySelectorAll('.nav-link')) a.toggleAttribute('aria-current', a.dataset.view === k);
  const due = deskBuckets(today());
  const badge = root.querySelector('#desk-badge');
  const n = due.arrivals.length + due.departures.length;
  badge.hidden = !n; badge.textContent = String(n);
  view.dataset.view = k;
  VIEWS[k].render(view, ctx);
}

window.addEventListener('hashchange', render);

// Another device may have changed something: read again when the tab comes back after a while.
document.addEventListener('visibilitychange', async () => {
  if (document.visibilityState !== 'visible' || !root.querySelector('.shell') || document.querySelector('dialog[open]')) return;
  if (Date.now() - data.loadedAt < 30_000) return;
  const error = await loadAll();
  if (error) { if (error.code !== 'unauthorized') toast('Could not refresh from the server.', 'error'); return; }
  render();
});

start();
