// Offline tables (SPEC §6.4, §8) against a real haystash-db server: what the device keeps at
// rest (O4), the outbox replayed in order and once (O5, O13), a column locked while offline
// (O6), a strict offline restart (O7), the wipe and keep rules (O8), and a full resync after
// `410`. The network is cut and restored with a `fetch` wrapper; what the database holds is
// read through the admin API.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, createServiceClient, indexedDbLocalStore, memoryLocalStore, memoryStorage } from '../db.js';
import { startServer } from './server.mjs';
import { leaks, spellings } from './support.mjs';

const PW = 'a long enough password';
let srv;
let n = 0;
const email = tag => `${tag}-${++n}-${Date.now()}@offline.test`;
const marker = tag => `${tag} marker ${Math.random().toString(36).slice(2)}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function admin(method, path, body, status) {
  const r = await srv.admin(method, path, body);
  if (status !== undefined) assert.equal(r.status, status, `${method} ${path}: ${r.text}`);
  return r.body;
}

async function until(check, what, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) assert.fail(`timed out waiting: ${what}`);
    await sleep(50);
  }
}

/** An owner table made offline, once its index is built. */
async function offlineTable(name, columns) {
  await admin('POST', '/admin/tables', { name, access: 'owner', columns }, 201);
  await admin('PATCH', `/admin/tables/${name}`, { offline: true }, 200);
  await until(async () => (await admin('GET', `/admin/tables/${name}`)).offline === true, `${name} offline`);
}

before(async () => {
  srv = await startServer({ ratePerSec: 10000 });
  await offlineTable('notes', [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }]);
});
after(() => srv?.stop());

const storedRows = async name => (await admin('GET', `/admin/tables/${name}/rows?limit=200`, undefined, 200)).rows;

function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

/**
 * A `fetch` that records every request and can be cut (`down`), or have one request answered
 * or broken by `hook(req)`: return a Response to answer it, `'lose'` to let it reach the
 * server and lose the answer, or nothing to pass it on. `edit(req, response)` may change an
 * answer that came back.
 */
function net() {
  const f = async (url, init = {}) => {
    const req = { url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {}, body: init.body };
    f.calls.push(req);
    if (f.down) throw new TypeError('fetch failed');
    const h = f.hook?.(req);
    if (h instanceof Response) return h;
    const r = await fetch(url, init);
    if (h === 'lose') {
      await r.arrayBuffer().catch(() => {});
      throw new TypeError('fetch failed');
    }
    return f.edit ? f.edit(req, r) : r;
  };
  f.calls = [];
  f.down = false;
  f.hook = null;
  f.edit = null;
  return f;
}

const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const path = req => new URL(req.url).pathname;

/** A client with offline tables; everything it keeps is in `storage` and `local`. */
async function client({ storage = memoryStorage(), local = memoryLocalStore(), f = net(), tables = ['notes'], stream = false, ...rest } = {}) {
  const db = await createClient(srv.url, {
    storage, fetch: f, persistSession: true, pinned: ['notes.body'],
    offline: { tables, store: local, pollMs: 60_000, stream }, ...rest,
  });
  return { db, storage, local, f };
}

const closing = [];
after(() => Promise.all(closing.map(db => db.close())));

async function signedUp(opts) {
  const c = await client(opts);
  closing.push(c.db);
  const up = data(await c.db.auth.signUp({ email: email('off'), password: PW }));
  await until(() => c.db.sync.status.keysOpen, 'local copy open');
  return { ...c, user: up.user };
}

/** The local store's bytes as text, to look for any spelling of a value. */
const atRest = local => local.records().map(([, , , bytes]) => Buffer.from(bytes).toString('latin1')).join('\n');

test('O4: the local copy and the outbox hold no readable value, ordinary columns included', async () => {
  const { db, local } = await signedUp();
  const title = marker('title');
  const body = marker('body');
  const notes = db.local('notes');
  const row = await notes.insert({ title, body });
  assert.equal(row.title, title);
  assert.equal(row.body, body, 'read back at once, before any sync');
  // Pending: the outbox holds it.
  let text = atRest(local);
  for (const s of [...spellings(title), ...spellings(body)]) assert.ok(!text.includes(s), 'not readable in the outbox');
  data(await db.sync.now());
  assert.equal(db.sync.status.pending, 0);
  const [held] = (await storedRows('notes')).filter(r => r.id === row.id);
  assert.equal(held.title, title);
  assert.match(held.body, /^hs1\.k\./);
  // Synced: the local copy holds the server's row, sealed.
  text = atRest(local);
  assert.ok(local.records().some(([, store]) => store === 'row:notes'), 'the row is kept locally');
  for (const s of [...spellings(title), ...spellings(body), ...spellings(held.body)]) assert.ok(!text.includes(s), 'not readable at rest');
  const [read] = await db.local('notes').select({ where: { id: row.id } });
  assert.deepEqual([read.title, read.body], [title, body]);
});

test('O5: offline writes replay in order, coalesced, exactly once', async () => {
  const { db, f } = await signedUp();
  const notes = db.local('notes');
  f.down = true;
  const a = await notes.insert({ title: 'a', body: 'first' });
  await notes.update(a.id, { title: 'a2' });
  const b = await notes.insert({ title: 'b', body: 'gone soon' });
  await notes.delete(b.id);
  const c = await notes.insert({ title: 'c' });
  await notes.update(c.id, { body: 'c body' });
  assert.equal(db.sync.status.pending, 6);
  assert.deepEqual((await notes.select({ order: 'title' })).map(r => r.title), ['a2', 'c']);
  assert.equal((await db.sync.now()).error?.code, 'network');
  assert.equal(db.sync.status.online, false);
  assert.equal(db.sync.status.pending, 6, 'kept while offline');

  f.down = false;
  f.calls.length = 0;
  data(await db.sync.now());
  assert.equal(db.sync.status.pending, 0);
  const writes = f.calls.filter(c => path(c).startsWith('/v1/rows/'));
  assert.deepEqual(writes.map(c => c.method), ['POST', 'POST'], 'coalesced: two inserts, nothing for b');
  assert.ok(writes.every(c => /^[0-9a-f-]{36}$/.test(c.headers['x-haystash-op'])), 'every write carries an op id');
  const held = (await storedRows('notes')).filter(r => [a.id, b.id, c.id].includes(r.id));
  assert.deepEqual(held.map(r => r.title).sort(), ['a2', 'c']);
  assert.ok(held.every(r => /^hs1\.k\./.test(r.body)));
  const rows = await notes.select({ order: ['title', 'asc'] });
  assert.deepEqual(rows.map(r => [r.title, r.body]), [['a2', 'first'], ['c', 'c body']]);
});

test('O13: a write whose answer was lost is replayed under its id and applied once', async () => {
  const { db, f } = await signedUp();
  const notes = db.local('notes');
  const title = marker('lost');
  const row = await notes.insert({ title, body: 'once' });
  let lost = 0;
  f.hook = req => (req.method === 'POST' && path(req) === '/v1/rows/notes' && lost++ === 0 ? 'lose' : undefined);
  assert.equal((await db.sync.now()).error?.code, 'network');
  assert.equal(db.sync.status.pending, 1, 'kept: the answer never came');
  assert.equal((await storedRows('notes')).filter(r => r.title === title).length, 1, 'the server applied it');
  f.hook = null;
  data(await db.sync.now());
  assert.equal(db.sync.status.pending, 0);
  const posts = f.calls.filter(c => c.method === 'POST' && path(c) === '/v1/rows/notes');
  assert.equal(posts.length, 2);
  assert.equal(posts[0].headers['x-haystash-op'], posts[1].headers['x-haystash-op'], 'the same op id');
  assert.equal((await storedRows('notes')).filter(r => r.title === title).length, 1, 'applied once');
  assert.equal((await notes.select({ where: { id: row.id } }))[0].body, 'once');
});

test('O5: a refused write is reported and dropped with what depends on it; row_gone too', async () => {
  const { db, f } = await signedUp();
  const notes = db.local('notes');
  const errors = [];
  db.sync.on('error', e => errors.push(e));
  const kept = await notes.insert({ title: 'kept' });
  data(await db.sync.now());

  f.down = true;
  // The server refuses this insert (an unknown column); the update depends on it.
  const bad = await notes.insert({ title: 'refused', nope: 1 });
  await notes.update(bad.id, { title: 'refused too' });
  await notes.update(kept.id, { title: 'changed offline' });
  // Meanwhile the row is deleted on the server.
  const service = createServiceClient(srv.url, srv.serviceKey);
  data(await service.from('notes').delete().eq('id', kept.id));
  f.down = false;
  const r = await db.sync.now();
  assert.equal(r.error, null);
  assert.equal(db.sync.status.pending, 0, 'nothing is retried forever');
  // The update of the refused row was merged into its insert before the push.
  assert.equal(errors.length, 2);
  const refused = errors.find(e => e.op.pk === bad.id);
  assert.deepEqual([refused.op.kind, refused.status], ['insert', 400]);
  assert.deepEqual(errors.find(e => e.op.pk === kept.id)?.code, 'row_gone');
  assert.equal((await notes.select()).length, 0, 'both are gone locally');
  assert.ok(!(await storedRows('notes')).some(r => r.title.startsWith('refused')));
});

test('O6: a column locked while a device was offline never receives plaintext', async () => {
  await offlineTable('diary', [{ name: 'day', type: 'text' }, { name: 'mood', type: 'text' }]);
  const { db, f } = await signedUp({ tables: ['diary'] });
  const diary = db.local('diary');
  await diary.insert({ day: 'mon', mood: 'pulled before the lock' });
  data(await db.sync.now());
  f.down = true;
  const mood = marker('mood');
  const row = await diary.insert({ day: 'tue', mood });
  await admin('POST', '/admin/tables/diary/columns/mood/lock', {}, 200);
  await until(async () => (await admin('GET', '/admin/tables/diary')).columns.find(c => c.name === 'mood').lock?.state === 'locked', 'mood locked');
  f.down = false;
  f.calls.length = 0;
  data(await db.sync.now());
  assert.deepEqual(leaks(f.calls, [mood]), [], 'the value was rewritten into a cell before the push');
  const held = (await storedRows('diary')).find(r => r.id === row.id);
  assert.match(held.mood, /^hs1\.k\./);
  const rows = await diary.select({ order: 'day' });
  assert.deepEqual(rows.map(r => r.mood), ['pulled before the lock', mood], 'the local copy was pulled again');
});

test('O7: strict offline restart: ordinary columns read, locked values stay locked, Offline cells settle on the next unlock', async () => {
  const storage = memoryStorage();
  const local = memoryLocalStore();
  const first = await signedUp({ storage, local });
  const body = marker('secret');
  const row = await first.db.local('notes').insert({ title: 'before', body });
  data(await first.db.sync.now());
  await first.db.close();

  // The app starts again with no network.
  const f = net();
  f.down = true;
  const { db } = await client({ storage, local, f });
  closing.push(db);
  assert.equal(db.auth.user, null);
  assert.equal(db.sync.status.keysOpen, false);
  const notes = db.local('notes');
  const [read] = await notes.select({ where: { id: row.id } });
  assert.equal(read.title, 'before');
  assert.deepEqual(read.body, { locked: true }, 'no locked value opens');
  await assert.rejects(notes.update(row.id, { title: 'x', body: read.body }), e => e.code === 'invalid_value', 'a placeholder is not written back');
  const later = marker('offline');
  const written = await notes.insert({ title: 'while offline', body: later });
  assert.deepEqual(written.body, { locked: true }, 'written sealed: it cannot be read back yet');
  assert.ok(!atRest(local).includes(later));
  assert.equal((await notes.select({ search: { body: 'secret' } })).length, 0, 'nothing to search while locked');

  // Back online: the stored session resumes, the write is pushed as an Offline cell, and the
  // unlocked device settles it into a Device cell.
  f.down = false;
  data(await db.sync.now());
  assert.ok(db.auth.user, 'resumed');
  assert.equal(db.sync.status.keysOpen, true);
  const posted = f.calls.find(c => c.method === 'POST' && path(c) === '/v1/rows/notes');
  assert.match(JSON.parse(posted.body).body, /^hs1\.o\./);
  assert.deepEqual(leaks(f.calls, [later, body]), []);
  await until(async () => /^hs1\.k\./.test((await storedRows('notes')).find(r => r.id === written.id)?.body ?? ''), 'settled', 10000);
  const rows = await notes.select({ search: { body: 'marker' }, order: 'title' });
  assert.deepEqual(rows.map(r => r.body), [body, later], 'search over locked values, once open');
});

test('O8: signOut is refused while writes are pending, then wipes the local copy', async () => {
  const { db, local, storage, f } = await signedUp();
  const ns = `${srv.url}|${db.auth.user.id}`;
  await db.local('notes').insert({ title: 'synced' });
  data(await db.sync.now());
  f.down = true;
  await db.local('notes').insert({ title: 'pending' });
  assert.equal((await db.auth.signOut()).error?.code, 'pending_writes');
  assert.ok(db.auth.user, 'still signed in');
  f.down = false;
  data(await db.auth.signOut({ discardPending: true }));
  assert.equal(db.auth.user, null);
  assert.equal(local.records().filter(([s]) => s === ns).length, 0, 'nothing of the user is left');
  assert.equal(await storage.get(`haystash-db/v1/${srv.url}/local/${ns.split('|')[1]}`), null, 'the storage key is gone');
  assert.equal(db.sync.status.pending, 0);
});

test('O8: a revoked device wipes; an ended session keeps everything and replays after sign-in', async () => {
  // Ended session: the server answers 401; the device stops syncing and keeps its outbox.
  const { db, local, storage, user, f } = await signedUp();
  const ns = `${srv.url}|${user.id}`;
  const title = marker('kept');
  await db.local('notes').insert({ title });
  f.hook = req => (path(req).startsWith('/v1/rows/') ? answer(401, { error: 'unauthorized', message: 'sign in again' }) : undefined);
  await db.sync.now();
  f.hook = null;
  assert.equal(db.auth.user, null, 'signed out here');
  assert.equal(db.sync.status.pending, 1, 'kept');
  assert.equal(db.sync.status.stopped, 'session_expired');
  assert.equal((await db.local('notes').select()).length, 1);
  data(await db.auth.signIn({ email: user.email, password: PW }));
  await until(() => db.sync.status.pending === 0, 'replayed after sign-in');
  assert.equal((await storedRows('notes')).filter(r => r.title === title).length, 1);

  // Revoked: a later start whose unlock is refused as revoked wipes the user's copy.
  await db.close();
  assert.ok(local.records().some(([s]) => s === ns));
  const g = net();
  g.hook = req => (path(req) === '/gate/v1/unlock' ? answer(403, { error: 'unlock refused: device revoked', code: 'device_revoked' }) : undefined);
  const again = await client({ storage, local, f: g });
  closing.push(again.db);
  await until(() => !local.records().some(([s]) => s === ns), 'wiped');
  assert.equal(await storage.get(`haystash-db/v1/${srv.url}/local/${user.id}`), null);
});

test('410: a full resync drops rows the server no longer has and keeps pending ones', async () => {
  const { db, f } = await signedUp();
  const notes = db.local('notes');
  const r1 = await notes.insert({ title: 'r1' });
  const r2 = await notes.insert({ title: 'r2' });
  data(await db.sync.now());
  // r2 goes on the server; this device misses the tombstone (its cursor is refused).
  const service = createServiceClient(srv.url, srv.serviceKey);
  data(await service.from('notes').delete().eq('id', r2.id));
  const r3 = await notes.insert({ title: 'r3' });
  let refused = 0;
  f.hook = req => {
    if (req.method === 'POST' && path(req) === '/v1/rows/notes') return answer(503, { error: 'busy', message: 'try again' });
    if (path(req) === '/v1/changes/notes' && new URL(req.url).searchParams.has('since') && refused++ === 0) {
      return answer(410, { error: 'resync_required', message: 'start again' });
    }
    return undefined;
  };
  assert.equal((await db.sync.now()).error?.code, 'busy');
  f.hook = null;
  const ids = (await notes.select()).map(r => r.id).sort();
  assert.deepEqual(ids, [r1.id, r3.id].sort(), 'r2 dropped, r3 (pending) kept');
  assert.equal(db.sync.status.pending, 1);
  data(await db.sync.now());
  assert.equal(db.sync.status.pending, 0);
});

test('a write made elsewhere reaches the device through the stream, with no poll', async () => {
  const { db, user, f } = await signedUp({ stream: true });
  await until(() => f.calls.some(c => path(c) === '/v1/changes/stream'), 'stream opened');
  data(await db.sync.now());
  const title = marker('pinged');
  const service = createServiceClient(srv.url, srv.serviceKey);
  data(await service.from('notes').insert({ title, owner: user.id }));
  await until(async () => (await db.local('notes').select({ where: { title } })).length === 1, 'pulled after a ping', 10000);
  const streams = f.calls.filter(c => path(c) === '/v1/changes/stream');
  assert.ok(streams.every(c => !c.url.includes('token') && c.headers.authorization?.startsWith('Bearer ')), 'the session goes in a header');
});

test('db.local refuses a table that is not offline', async () => {
  await admin('POST', '/admin/tables', { name: 'plain', access: 'owner', columns: [{ name: 'x', type: 'text' }] }, 201);
  const { db } = await signedUp({ tables: ['notes', 'plain'] });
  assert.throws(() => db.local('plain'), e => e.code === 'not_offline');
  assert.throws(() => db.local('other'), e => e.code === 'not_offline');
  assert.ok(db.local('notes'));
});

test('a replayed write does not roll back a newer row pulled since it was sent', async () => {
  const { db, f } = await signedUp();
  const notes = db.local('notes');
  const row = await notes.insert({ title: 'first' });
  data(await db.sync.now());
  await notes.update(row.id, { title: 'mine' });
  let lost = 0;
  f.hook = req => (req.method === 'PATCH' && lost++ === 0 ? 'lose' : undefined);
  assert.equal((await db.sync.now()).error?.code, 'network');
  const service = createServiceClient(srv.url, srv.serviceKey);
  data(await service.from('notes').update({ title: 'newer' }).eq('id', row.id));
  // The push is put off (busy); the pull of the same round brings 'newer' in.
  f.hook = req => (req.method === 'PATCH' ? answer(503, { error: 'busy', message: 'later' }) : undefined);
  assert.equal((await db.sync.now()).error?.code, 'busy');
  f.hook = null;
  // The replay is answered with no row, and there is nothing newer to pull.
  data(await db.sync.now());
  assert.equal(db.sync.status.pending, 0);
  const patches = f.calls.filter(c => c.method === 'PATCH');
  assert.equal(patches.length, 3);
  assert.equal(new Set(patches.map(c => c.headers['x-haystash-op'])).size, 1, 'one op, replayed');
  assert.equal((await notes.select({ where: { id: row.id } }))[0].title, 'newer');
});

test('a row the server sends with a value that is not a cell is skipped and reported; pulling goes on', async () => {
  const { db, f, user } = await signedUp();
  const errors = [];
  db.sync.on('error', e => errors.push(e));
  const notes = db.local('notes');
  await notes.insert({ title: 'good', body: 'fine' });
  const bad = crypto.randomUUID();
  f.edit = async (req, r) => {
    if (path(req) !== '/v1/changes/notes') return r;
    const page = await r.json();
    page.rows.push({ ...page.rows[0], id: bad, title: 'bad', body: 'plain text' });
    return answer(r.status, page);
  };
  data(await db.sync.now());
  f.edit = null;
  assert.deepEqual(errors.map(e => [e.code, e.table, e.pk]), [['bad_cell', 'notes', bad]]);
  assert.deepEqual((await notes.select()).map(r => r.title), ['good']);
  const service = createServiceClient(srv.url, srv.serviceKey);
  data(await service.from('notes').insert({ title: 'later', owner: user.id }));
  // A pull may lag a write by the oldest running transaction (§6.4.3): sync until it arrives.
  await until(async () => (data(await db.sync.now()), (await notes.select()).length === 2), 'the later row');
  assert.deepEqual((await notes.select({ order: 'title' })).map(r => r.title), ['good', 'later']);
});

test('a lost storage key wipes the local copy and reports the pending writes it held', async () => {
  const storage = memoryStorage();
  const local = memoryLocalStore();
  const first = await signedUp({ storage, local });
  first.f.down = true;
  await first.db.local('notes').insert({ title: 'pending' });
  await first.db.close();
  const key = `haystash-db/v1/${srv.url}/local/${first.user.id}`;
  await storage.delete(key);
  const { db } = await client({ storage, local });
  closing.push(db);
  const errors = [];
  db.sync.on('error', e => errors.push(e));
  assert.deepEqual(errors.map(e => e.code), ['storage_key_lost'], 'told to the first listener');
  assert.equal(db.sync.status.pending, 0);
  assert.equal((await db.local('notes').select()).length, 0);
  assert.ok(await storage.get(key), 'a new key');
});

test('a local store kept across reloads is refused with a storage that forgets its key', async () => {
  const offline = { tables: ['notes'], store: indexedDbLocalStore() };
  await assert.rejects(createClient(srv.url, { storage: memoryStorage(), offline }), TypeError);
});

test('a subscription outlives a sign-out and a switch of user', async () => {
  const { db } = await client();
  closing.push(db);
  const seen = [];
  db.local('notes').subscribe(rows => seen.push(rows.map(r => r.title)));
  data(await db.auth.signUp({ email: email('sub'), password: PW }));
  await db.local('notes').insert({ title: 'first user' });
  await until(() => seen.at(-1)?.[0] === 'first user', 'the first user\'s row');
  data(await db.sync.now());
  data(await db.auth.signOut());
  await until(() => seen.at(-1)?.length === 0, 'told [] at sign-out');
  data(await db.auth.signUp({ email: email('sub'), password: PW }));
  await until(() => db.sync.status.user, 'second local copy open');
  await db.local('notes').insert({ title: 'second user' });
  await until(() => seen.at(-1)?.join() === 'second user', 'the second user\'s row only');
});

test('a value for a column dropped while offline is taken out and reported; the write still goes', async () => {
  await offlineTable('scrap', [{ name: 'title', type: 'text' }, { name: 'secret', type: 'text', locked: true }]);
  const { db, f } = await signedUp({ tables: ['scrap'] });
  const errors = [];
  db.sync.on('error', e => errors.push(e));
  data(await db.sync.now());
  f.down = true;
  const row = await db.local('scrap').insert({ title: 'kept', secret: 'gone' });
  await admin('DELETE', '/admin/tables/scrap/columns/secret', { confirm: 'scrap.secret' }, 200);
  f.down = false;
  data(await db.sync.now());
  data(await db.sync.now());
  assert.deepEqual(errors.map(e => e.code), ['column_dropped'], 'reported once');
  assert.equal(db.sync.status.pending, 0);
  const held = (await storedRows('scrap')).find(r => r.id === row.id);
  assert.equal(held.title, 'kept');
  assert.equal(held.secret, undefined);
});

test('a write sent more than 29 days ago with no known outcome is dropped and reported', async () => {
  const { db, f } = await signedUp();
  const errors = [];
  db.sync.on('error', e => errors.push(e));
  await db.local('notes').insert({ title: 'old' });
  f.hook = req => (req.method === 'POST' && path(req) === '/v1/rows/notes' ? 'lose' : undefined);
  assert.equal((await db.sync.now()).error?.code, 'network');
  f.hook = null;
  const real = Date.now;
  Date.now = () => real() + 30 * 24 * 3600_000;
  try {
    await db.sync.now();
  } finally {
    Date.now = real;
  }
  assert.deepEqual(errors.map(e => e.code), ['op_expired']);
  assert.equal(db.sync.status.pending, 0);
});
