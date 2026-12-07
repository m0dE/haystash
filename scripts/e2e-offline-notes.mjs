// End-to-end: Offline notes (apps/site/offline-demo, served at /offline-notes/), the example of
// offline tables, in a real browser against a real haystash-db server. Device A signs up, writes
// a note, goes offline, edits and adds, searches inside a locked body, reloads with no network
// (strict: titles read, bodies locked, a new note still saves), comes back and syncs. Device B
// signs in with the recovery code and sees the same notes; a change on B reaches A. The server
// holds only cells for bodies; IndexedDB holds no readable title or body. Signing out with a
// change waiting asks first, and discarding deletes the local copy.
//   node scripts/e2e-offline-notes.mjs     (CHROME=/path/to/chromium to use another browser)
//   SHOTS_DIR=/tmp/shots node scripts/e2e-offline-notes.mjs   (also saves screenshots there)
//
// The server comes from packages/db/test/server.mjs (its own database on the scripts/pg-dev.sh
// cluster, removed at the end); the table is made by apps/site/offline-demo/setup.mjs.

import { chromium } from 'playwright-core';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../packages/db/test/server.mjs';

const repo = fileURLToPath(new URL('..', import.meta.url));
const PW = 'a long enough password';
const EMAIL = `e2e-${Date.now()}@notes.test`;
const word = () => Math.random().toString(36).slice(2, 10);
// Words that must never be readable anywhere but on the page.
const W = { first: `pomegranate${word()}`, edit: `marmalade${word()}`, train: `zeppelin${word()}`, sealed: `quokka${word()}`, b: `walrus${word()}` };
const T = { first: `Groceries ${word()}`, train: `On the train ${word()}`, sealed: `After the reload ${word()}`, gone: `Never synced ${word()}` };

const srv = await startServer({ examples: true, ratePerSec: 10000 });
const BASE = srv.url;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const errors = [];
let lastPage = null;
const finish = async () => {
  await browser.close().catch(() => {});
  await srv.stop();
};
function assert(cond, msg) { if (!cond) throw new Error(msg); }
async function step(name, fn) {
  const t = Date.now();
  try {
    await fn();
    console.log(`  ok ${name} (${Date.now() - t} ms)`);
  } catch (e) {
    console.log(`  FAILED ${name}\n    ${String(e.message).split('\n').slice(0, 8).join('\n    ')}`);
    await lastPage?.screenshot({ path: '/tmp/offline-notes-e2e-fail.png', fullPage: true }).catch(() => {});
    console.log('    (screenshot of the last page: /tmp/offline-notes-e2e-fail.png)');
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  }
}
const until = async (check, what, ms = 20000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting: ${what}`);
    await new Promise(r => setTimeout(r, 150));
  }
};

/** A browser context standing in for one device. */
async function device(name) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  page.on('request', r => {
    const u = new URL(r.url());
    if (!['data:', 'blob:'].includes(u.protocol) && u.origin !== BASE) errors.push(`${name} requested another origin: ${r.url()}`);
  });
  page.ctx = ctx;
  lastPage = page;
  return page;
}

async function shot(page, name) {
  if (!process.env.SHOTS_DIR) return;
  await page.waitForTimeout(600); // the side panels refresh at most four times a second
  await page.screenshot({ path: `${process.env.SHOTS_DIR}/${name}.png`, fullPage: true });
}
const pill = page => page.locator('#sync-pill').textContent();
const pillState = page => page.locator('#sync-pill').getAttribute('data-state');
const note = (page, title) => page.locator('.note', { has: page.locator('.note-title', { hasText: title }) });
const synced = page => until(async () => (await pillState(page)) === 'online' && !(await page.locator('#keys-pill').isVisible()), 'online, synced and keys open');
async function addNote(page, title, body) {
  await page.fill('#new-title', title);
  await page.fill('#new-body', body);
  await page.click('#save-note');
  await note(page, title).waitFor();
}
async function serverRows() {
  const r = await srv.admin('GET', '/admin/tables/notes/rows?limit=200');
  assert(r.status === 200, `admin rows: ${r.status} ${r.text}`);
  return r.body.rows;
}
/** Every record of the client's IndexedDB, as latin1 text (read from the page, as any script could). */
const idbText = page => page.evaluate(() => new Promise((resolve, reject) => {
  const q = indexedDB.open('haystash-db-local');
  q.onupgradeneeded = () => q.transaction.abort();
  q.onerror = () => resolve({ count: 0, text: '' });
  q.onsuccess = () => {
    const d = q.result;
    if (!d.objectStoreNames.contains('records')) { d.close(); return resolve({ count: 0, text: '' }); }
    const out = [];
    const c = d.transaction('records').objectStore('records').openCursor();
    c.onerror = () => reject(c.error);
    c.onsuccess = e => {
      const cur = e.target.result;
      if (!cur) { d.close(); return resolve({ count: out.length, text: out.join('\n') }); }
      out.push(JSON.stringify(cur.key) + ' ' + Array.from(new Uint8Array(cur.value.buffer ?? cur.value), b => String.fromCharCode(b)).join(''));
      cur.continue();
    };
  };
}));
async function nothingReadableAtRest(page, words) {
  const { count, text } = await idbText(page);
  assert(count > 0, 'the local copy is in IndexedDB');
  for (const w of words) assert(!text.includes(w), `"${w}" is not readable in IndexedDB`);
}

console.log(`Offline notes end to end against ${BASE}`);
const a = await device('A');

await step('before setup the app explains how to set up the table', async () => {
  await a.goto(`${BASE}/offline-notes/`);
  await a.getByRole('heading', { name: 'Set up the notes table' }).waitFor();
});

await step('setup.mjs makes notes an offline owner table with body locked (and is safe to run again)', async () => {
  for (let i = 0; i < 2; i++) {
    const r = spawnSync('node', ['apps/site/offline-demo/setup.mjs'], { cwd: repo, encoding: 'utf8', env: { ...process.env, HAYSTASH_URL: BASE, HAYSTASH_ADMIN_TOKEN: srv.adminToken } });
    assert(r.status === 0, r.stderr + r.stdout);
  }
  const t = (await srv.admin('GET', '/admin/tables/notes')).body;
  assert(t.offline === true && t.access === 'owner', JSON.stringify(t));
});

let recoveryCode;
await step('device A signs up, sees its recovery code, writes a note that syncs', async () => {
  await a.reload();
  await a.getByRole('button', { name: 'Create an account' }).click();
  await a.fill('#email', EMAIL);
  await a.fill('#password', PW);
  await a.click('button[type=submit]');
  recoveryCode = (await a.locator('#recovery-code').textContent({ timeout: 20000 })).trim();
  assert(recoveryCode.length > 20, `a recovery code: ${recoveryCode}`);
  await a.click('#code-done');
  await a.locator('.composer').waitFor();
  await addNote(a, T.first, `Buy ${W.first} and bread`);
  await synced(a);
  await until(async () => (await serverRows()).length === 1, 'the note on the server');
  // The service worker controls the page, so it can open with no network.
  await until(() => a.evaluate(() => !!navigator.serviceWorker.controller), 'service worker in control');
});

await step('offline: the pill says so, edits and a new note wait, search finds words in locked bodies', async () => {
  await a.ctx.setOffline(true);
  await until(async () => (await pillState(a)) === 'offline', 'pill offline');
  await note(a, T.first).getByRole('button', { name: 'Edit' }).click();
  await a.fill('.note.editing .edit-body', `Buy ${W.first} and ${W.edit}`);
  await a.locator('.note.editing').getByRole('button', { name: 'Save' }).click();
  await addNote(a, T.train, `Somewhere in a tunnel: ${W.train}`);
  await until(async () => /Offline · 2 changes waiting/.test(await pill(a)), `pill counts changes: ${await pill(a)}`);
  await a.fill('#search', W.train);
  await until(async () => (await a.locator('.note').count()) === 1 && (await note(a, T.train).count()) === 1, 'search finds the train note by its body');
  await a.fill('#search', W.edit.toUpperCase());
  await until(async () => (await a.locator('.note').count()) === 1 && (await note(a, T.first).count()) === 1, 'search finds the edited body');
  assert(/server only ever holds as ciphertext/.test(await a.locator('#search-why').textContent()), 'the line saying why');
  await shot(a, 'offline-search');
  await a.fill('#search', '');
  // The device panel lists encrypted records with their sizes, two of them waiting changes.
  await until(async () => (await a.locator('.device-record.pending').count()) === 2, 'two waiting records in the device panel');
  await nothingReadableAtRest(a, [...Object.values(W), T.first, T.train]);
  assert((await serverRows()).length === 1, 'nothing reached the server');
});

await step('reload with no network: titles read, bodies locked, a new note still saves', async () => {
  await a.reload();
  await note(a, T.train).waitFor({ timeout: 20000 });
  await a.locator('#keys-pill').waitFor();
  assert(await a.locator('#strict').isVisible(), 'the strict-mode sentence');
  assert((await a.locator('.note-body.locked').count()) === 2, 'both bodies locked');
  assert(!(await a.locator('.notes').textContent()).includes(W.first), 'no body readable');
  await until(async () => /2 changes waiting/.test(await pill(a)), 'still two changes waiting');
  await a.fill('#search', W.train);
  await until(async () => (await a.locator('.note').count()) === 0, 'locked bodies are not searchable');
  await a.fill('#search', T.train.split(' ').pop());
  await until(async () => (await a.locator('.note').count()) === 1, 'titles are');
  await a.fill('#search', '');
  await addNote(a, T.sealed, `Written with the keys locked: ${W.sealed}`);
  assert(await note(a, T.sealed).locator('.note-body.locked').isVisible(), 'a body written while locked reads as locked');
  await until(async () => /3 changes waiting/.test(await pill(a)), 'three changes waiting');
  await shot(a, 'offline-reload-strict');
  await nothingReadableAtRest(a, [...Object.values(W), T.first, T.train, T.sealed]);
});

await step('back online: everything syncs, the keys open, the offline cell is settled', async () => {
  await a.ctx.setOffline(false);
  await a.evaluate(() => window.dispatchEvent(new Event('online')));
  await synced(a);
  await until(async () => (await a.locator('.note-body.locked').count()) === 0, 'no body locked');
  assert((await note(a, T.sealed).locator('.note-body').textContent()).includes(W.sealed), 'the body written while locked opens');
  assert((await note(a, T.first).locator('.note-body').textContent()).includes(W.edit), 'the offline edit');
  const rows = await until(async () => {
    const rs = await serverRows();
    return rs.length === 3 && rs.every(r => /^hs1\.k\./.test(r.body)) && rs;
  }, 'three rows on the server, every body a Device cell (the Offline cell settled)');
  const text = JSON.stringify(rows);
  for (const w of Object.values(W)) assert(!text.includes(w), `the server holds no "${w}"`);
  assert(rows.some(r => r.title === T.sealed), 'titles are ordinary columns');
  // The server panel shows the same: cells for bodies.
  await until(async () => (await a.locator('#server-rows .server-row').count()) === 3, 'server panel rows');
  assert((await a.locator('#server-rows code.cell.device').count()) === 3, 'three Device cells in the panel');
  const panel = await a.locator('#server').textContent();
  for (const w of Object.values(W)) assert(!panel.includes(w), `the server panel shows no "${w}"`);
  await shot(a, 'synced');
});

const b = await device('B');
await step('device B signs in with the recovery code and sees the same notes', async () => {
  await b.goto(`${BASE}/offline-notes/`);
  await b.fill('#email', EMAIL);
  await b.fill('#password', PW);
  await b.click('button[type=submit]');
  await b.fill('#recovery-input', recoveryCode);
  await b.getByRole('button', { name: 'Open my notes' }).click();
  await until(async () => (await b.locator('.note').count()) === 3, 'three notes on B');
  assert((await note(b, T.sealed).locator('.note-body').textContent()).includes(W.sealed), 'B reads the bodies');
  await synced(b);
});

await step('a change on B reaches A', async () => {
  const before = (await serverRows()).find(r => r.title === T.train).body;
  await note(b, T.train).getByRole('button', { name: 'Edit' }).click();
  await b.fill('.note.editing .edit-body', `Arrived: ${W.b}`);
  await b.locator('.note.editing').getByRole('button', { name: 'Save' }).click();
  await until(async () => (await serverRows()).find(r => r.title === T.train).body !== before, 'B’s change on the server');
  // A hears of it by a ping on its change stream, by its next poll, or (as here, which is
  // prompt whatever the stream does) when its window gets the focus.
  await a.evaluate(() => window.dispatchEvent(new Event('focus')));
  await until(async () => (await note(a, T.train).locator('.note-body').textContent()).includes(W.b), 'A has B’s change');
});

await step('a change on A reaches B by itself (the change stream pings B)', async () => {
  await note(a, T.first).getByRole('button', { name: 'Edit' }).click();
  await a.fill('.note.editing .edit-title', `${T.first} (done)`);
  await a.locator('.note.editing').getByRole('button', { name: 'Save' }).click();
  await until(async () => (await note(b, `${T.first} (done)`).count()) === 1, 'B has A’s change', 10000);
});

await step('signing out with a change waiting asks first; discarding deletes the local copy', async () => {
  await a.ctx.setOffline(true);
  await until(async () => (await pillState(a)) === 'offline', 'pill offline');
  await addNote(a, T.gone, 'this one is discarded');
  await a.click('#sign-out');
  await a.locator('#pending-sheet').waitFor();
  assert(/1 change not synced yet/.test(await a.locator('#pending-sheet').textContent()), 'says how many');
  await shot(a, 'sign-out-pending');
  await a.getByRole('button', { name: 'Stay signed in' }).click();
  await note(a, T.gone).waitFor();
  await a.click('#sign-out');
  await a.click('#discard');
  await a.locator('#email').waitFor();
  const { count } = await idbText(a);
  assert(count === 0, `the local copy is gone (${count} records left)`);
  await a.ctx.setOffline(false);
  assert(!(await serverRows()).some(r => r.title === T.gone), 'the discarded note never reached the server');
});

if (errors.length) {
  console.log('Browser errors:\n  ' + errors.join('\n  '));
  await finish();
  process.exit(1);
}
await finish();
console.log('All Offline notes end-to-end steps passed.');
