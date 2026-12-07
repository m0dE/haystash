// End-to-end: offline tables (SPEC §8.1) in a real browser against a real haystash-db server:
// the local copy in IndexedDB holds no readable value (O4), two tabs of one browser share it
// (one syncs, the other follows), a write made with the network cut syncs when it is back, and
// signing out in one tab wipes the copy and drops the keys in the other.
//   node scripts/e2e-offline.mjs       (CHROME=/path/to/chromium to use another browser)

import { chromium } from 'playwright-core';
import { startServer } from '../packages/db/test/server.mjs';

const PW = 'a long enough password';
const EMAIL = `e2e-${Date.now()}@offline.test`;
const TITLE = `title ${Math.random().toString(36).slice(2, 10)}`;
const BODY = `body ${Math.random().toString(36).slice(2, 10)}`;

const srv = await startServer({ ratePerSec: 10000 });
const BASE = srv.url;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const errors = [];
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
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  }
}
const until = async (check, what, ms = 15000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting: ${what}`);
    await new Promise(r => setTimeout(r, 100));
  }
};

/** A tab with the client loaded from /sdk/ as `window.db`. */
async function tab(ctx, name) {
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  await page.goto(`${BASE}/health`);
  await page.evaluate(async () => {
    const m = await import('/sdk/db.js');
    window.db = await m.createClient(location.origin, { offline: { tables: ['notes'], pollMs: 60_000 } });
    window.seen = [];
    window.db.sync.on('change', () => {});
  });
  return page;
}

/** Every record of the local copy in IndexedDB, as `[key, latin1 text of the bytes]`. */
const rawRecords = page => page.evaluate(() => new Promise((resolve, reject) => {
  const q = indexedDB.open('haystash-db-local');
  q.onerror = () => reject(q.error);
  q.onsuccess = () => {
    const d = q.result;
    if (!d.objectStoreNames.contains('records')) return resolve([]);
    const out = [];
    const c = d.transaction('records').objectStore('records').openCursor();
    c.onsuccess = e => {
      const cur = e.target.result;
      if (!cur) { d.close(); return resolve(out); }
      out.push([JSON.stringify(cur.key), Array.from(new Uint8Array(cur.value), b => String.fromCharCode(b)).join('')]);
      cur.continue();
    };
  };
}));

console.log(`Offline tables end to end against ${BASE}`);
await step('an offline owner table with a locked column', async () => {
  let r = await srv.admin('POST', '/admin/tables', { name: 'notes', access: 'owner', columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }] });
  assert(r.status === 201, r.text);
  r = await srv.admin('PATCH', '/admin/tables/notes', { offline: true });
  assert(r.status === 200, r.text);
  await until(async () => (await srv.admin('GET', '/admin/tables/notes')).body.offline === true, 'offline');
});

const ctx = await browser.newContext();
const a = await tab(ctx, 'A');

await step('sign up, write, sync: IndexedDB holds no readable value, ordinary columns included', async () => {
  const r = await a.evaluate(async ([email, pw, title, body]) => {
    const up = await db.auth.signUp({ email, password: pw });
    if (up.error) return up.error;
    const row = await db.local('notes').insert({ title, body });
    const s = await db.sync.now();
    return { row, error: s.error, status: db.sync.status };
  }, [EMAIL, PW, TITLE, BODY]);
  assert(!r.code, JSON.stringify(r));
  assert(r.error === null && r.status.pending === 0, JSON.stringify(r));
  assert(r.row.body === BODY, 'read back at once');
  const held = (await srv.admin('GET', '/admin/tables/notes/rows')).body.rows;
  assert(held.length === 1 && held[0].title === TITLE && /^hs1\.k\./.test(held[0].body), JSON.stringify(held));
  const records = await rawRecords(a);
  assert(records.some(([k]) => k.includes('row:notes')), 'the row is kept in IndexedDB');
  const text = records.map(r => r[1]).join('\n');
  for (const v of [TITLE, BODY, held[0].body]) assert(!text.includes(v), `${v.slice(0, 12)}… is not readable at rest`);
});

const b = await tab(ctx, 'B');

await step('a second tab follows the first: it sees the rows and its writes are pushed', async () => {
  await b.evaluate(() => {
    window.rows = [];
    db.local('notes').subscribe(rows => { window.rows = rows; }, { order: 'title' });
  });
  await until(() => b.evaluate(() => window.rows.length === 1 && db.sync.status.keysOpen), 'tab B reads the row');
  assert((await b.evaluate(() => window.rows[0].body)) === BODY, 'opened in tab B');
  await b.evaluate(() => db.local('notes').insert({ title: 'from tab B', body: 'second' }));
  await until(async () => (await srv.admin('GET', '/admin/tables/notes/rows')).body.rows.length === 2, 'pushed by the tab that syncs');
  await a.evaluate(() => db.local('notes').insert({ title: 'from tab A', body: 'third' }));
  await until(() => b.evaluate(() => window.rows.length === 3), 'tab B hears tab A');
});

await step('a write made with the network cut syncs when it is back', async () => {
  await ctx.setOffline(true);
  const pending = await a.evaluate(async () => {
    await db.local('notes').insert({ title: 'offline', body: 'written on the train' });
    await db.sync.now();
    return db.sync.status;
  });
  assert(pending.pending === 1 && pending.online === false, JSON.stringify(pending));
  await ctx.setOffline(false);
  await a.evaluate(() => window.dispatchEvent(new Event('online')));
  await until(() => a.evaluate(() => db.sync.status.pending === 0), 'pushed after online');
  assert((await srv.admin('GET', '/admin/tables/notes/rows')).body.rows.length === 4, 'on the server');
});

await step('a tab whose lock is stolen stops syncing at once, and one tab leads again once it is free', async () => {
  const leaders = async () => [await a.evaluate(() => db.sync.leader), await b.evaluate(() => db.sync.leader)];
  await until(async () => (await leaders()).filter(Boolean).length === 1, 'one tab syncs');
  await b.evaluate(() => {
    navigator.locks.request(db.sync.lockName, { steal: true }, () => new Promise(r => { window.giveBack = r; }));
  });
  await until(async () => (await leaders()).every(l => !l), 'the tab it was taken from stopped');
  await b.evaluate(() => window.giveBack());
  await until(async () => (await leaders()).filter(Boolean).length === 1, 'one tab syncs again');
});

await step('signing out in one tab wipes the local copy and drops the keys in the other', async () => {
  const r = await a.evaluate(() => db.auth.signOut());
  assert(r.error === null, JSON.stringify(r.error));
  await until(() => b.evaluate(() => db.auth.user === null && db.sync.status.user === null), 'tab B signed out');
  const left = await rawRecords(a);
  assert(left.length === 0, `nothing is left: ${left.map(r => r[0]).join(', ')}`);
  const err = await b.evaluate(() => db.local('notes').select().then(() => null, e => e.code));
  assert(err === 'not_signed_in', `tab B has no rows: ${err}`);
});

if (errors.length) {
  console.log('Browser errors:\n  ' + errors.join('\n  '));
  await finish();
  process.exit(1);
}
await finish();
console.log('All offline end-to-end steps passed.');
