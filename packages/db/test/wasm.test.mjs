// The WebAssembly client in Node, against a real Key Gate (accounts and gate-signed manifests).
// The data API is canned by the injected fetch; full tests against the server come later.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, isLocked, memoryStorage } from '../db.js';
import { cannedFetch, spyStorage, startGate, until } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked'], ['notes', 'score', 'integer', 'locked'], ['notes', 'old', 'text', 'locked']]);
  await gate.advance([['notes', 'old', 'text', 'dropped']]);
});
after(() => gate?.stop());

/** A canned server that stores rows the way the real one would: id and owner added. */
function rowServer() {
  const s = { rows: [], owner: null, next: 1, version: () => '2', extra: () => null };
  s.fetch = cannedFetch(async req => {
    const extra = await s.extra(req);
    if (extra) return extra;
    const headers = { 'x-haystash-manifest': s.version() };
    if (req.path === '/v1/rows/notes' && req.method === 'POST') {
      const added = [].concat(req.body).map(r => ({ id: `r${s.next++}`, owner: s.owner, ...r }));
      s.rows.push(...added);
      return { status: 201, body: { rows: added }, headers };
    }
    if (req.path === '/v1/rows/notes' && req.method === 'PATCH') {
      return { body: { rows: s.rows.map(r => ({ ...r, ...req.body })) }, headers };
    }
    if (req.path === '/v1/rows/notes' && req.method === 'GET') return { body: { rows: s.rows }, headers };
    return { status: 404, body: { error: 'not_found', message: 'no route' }, headers };
  }, gate.url);
  s.posts = () => s.fetch.data().filter(c => c.method !== 'GET' && c.path.startsWith('/v1/rows/'));
  return s;
}

const email = (() => { let n = 0; return () => `user${++n}-${Date.now()}@x.test`; })();

/** `{ data, error }` with no error: the data. */
function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

async function signedUp(s, options = {}) {
  const db = await createClient(gate.url, { fetch: s.fetch, ...options });
  const up = data(await db.auth.signUp({ email: email(), password: PW, name: 'Ada' }));
  s.owner = up.user.id;
  return { db, ...up };
}

test('lock then open rows with a gate-signed manifest', async () => {
  const s = rowServer();
  const { db, user, recoveryCode } = await signedUp(s, { pinned: ['notes.body'] });
  assert.equal(typeof recoveryCode, 'string');

  const ins = await db.from('notes').insert({ title: 'Monday', body: 'only I can read this', score: 7 });
  assert.deepEqual(data(ins), [{ id: 'r1', owner: user.id, title: 'Monday', body: 'only I can read this', score: 7 }]);

  const sent = s.posts()[0];
  assert.equal(sent.headers.authorization.startsWith('Bearer '), true);
  assert.equal(sent.headers['x-haystash-manifest'], '2');
  assert.equal(sent.body.title, 'Monday', 'unlocked columns go as they are');
  assert.ok(isLocked(sent.body.body) && sent.body.body.startsWith('hs1.k.1.'), 'body is a Device cell');
  assert.ok(isLocked(sent.body.score), 'score is a Device cell');
  assert.ok(!JSON.stringify(s.fetch.calls).includes('only I can read this'), 'the plaintext never left the device');

  assert.deepEqual(data(await db.from('notes').select('*').order('created_at', { ascending: false })),
    [{ id: 'r1', owner: user.id, title: 'Monday', body: 'only I can read this', score: 7 }]);

  // A value that is not a cell is an error for the read, never data.
  s.rows.push({ id: 'r9', owner: user.id, body: 'plaintext from somewhere' });
  const bad = await db.from('notes').select();
  assert.equal(bad.data, null);
  assert.equal(bad.error.code, 'bad_cell');
  assert.ok(!bad.error.message.includes('plaintext from somewhere'));
  s.rows.pop();

  // Refused before any request: wrong type, a dropped column (even null), filters and ordering
  // on a locked column, and names that differ from a locked column only in letter case.
  const before = s.fetch.calls.length;
  const refused = [
    [db.from('notes').insert({ score: 'seven' }), 'invalid_value'],
    [db.from('notes').insert({ title: 't', old: 'retired column' }), 'invalid_value'],
    [db.from('notes').insert({ old: null }), 'invalid_value'],
    [db.from('notes').update({ old: 'x' }).eq('id', 'r1'), 'invalid_value'],
    [db.from('notes').insert({ Body: 'plaintext' }), 'invalid_rows'],
    [db.from('notes').update({ BODY: 'plaintext' }).eq('id', 'r1'), 'invalid_rows'],
    [db.from('notes').select().eq('body', 'x'), 'locked_column'],
    [db.from('notes').select().eq('Body', 'x'), 'locked_column'],
    [db.from('notes').select().order('score'), 'locked_column'],
    [db.from('notes').update({ title: 't' }).eq('body', 'x'), 'locked_column'],
  ];
  for (const [q, code] of refused) {
    const r = await q;
    assert.equal(r.data, null);
    assert.equal(r.error.code, code);
  }
  assert.equal(s.fetch.calls.length, before);

  // Signed out, locked values cannot be written or read.
  assert.deepEqual(await db.auth.signOut(), { data: null, error: null });
  assert.equal(db.auth.user, null);
  assert.equal((await db.from('notes').insert({ body: 'x' })).error.code, 'not_signed_in');
  assert.equal((await db.from('notes').select()).error.code, 'not_signed_in');
});

test('update and bulk insert lock every locked value', async () => {
  const s = rowServer();
  const { db } = await signedUp(s);
  data(await db.from('notes').insert([{ body: 'first secret', score: 1 }, { body: 'second secret', title: 't' }, { body: null }]));
  const [bulk] = s.posts();
  assert.equal(bulk.body.length, 3);
  assert.ok(isLocked(bulk.body[0].body) && isLocked(bulk.body[0].score) && isLocked(bulk.body[1].body));
  assert.equal(bulk.body[1].title, 't');
  assert.equal(bulk.body[2].body, null, 'null stays null');

  const up = await db.from('notes').update({ body: 'changed secret', title: 'x' }).eq('title', 't');
  assert.ok(data(up).every(r => r.body === 'changed secret'));
  const patch = s.posts()[1];
  assert.equal(patch.method, 'PATCH');
  assert.ok(isLocked(patch.body.body));
  assert.equal(patch.body.title, 'x');
  assert.ok(!JSON.stringify(s.fetch.calls).match(/first secret|second secret|changed secret/));
});

test('settling pairs each cell with its own row, even if the app reorders data at once', async () => {
  await gate.advance([['notes', 'mood', 'text', 'locking']]);
  const s = rowServer();
  s.version = () => '3';
  const settles = [];
  let settleStatus = 200;
  s.extra = req => {
    if (req.path === '/v1/schema') return { body: { tables: { notes: { pk: 'id', access: 'owner', columns: [] } } } };
    if (req.path === '/v1/settle/notes') {
      settles.push(req);
      return { status: settleStatus, body: settleStatus === 200 ? { settled: req.body.length } : { error: 'boom', message: 'boom' } };
    }
    return null;
  };
  const { db, user } = await signedUp(s);
  s.rows = [
    { id: 'w1', owner: user.id, mood: 'hs0."happy"' },
    { id: 'w2', owner: user.id, mood: null },
    { id: 'w3', owner: user.id, mood: 'hs0."sad"' },
  ];
  const rows = data(await db.from('notes').select());
  assert.deepEqual(rows.map(x => x.mood), ['happy', null, 'sad']);
  rows.reverse();          // the app reorders and edits its result straight away
  rows[0].id = 'w1';
  rows.sort((a, b) => String(a.mood).localeCompare(String(b.mood)));
  await until(() => settles.length === 1);
  const [req] = settles;
  assert.equal(req.headers['x-haystash-manifest'], '3');
  assert.ok(req.headers.authorization.startsWith('Bearer '));
  assert.deepEqual(req.body.map(e => e.pk), ['w1', 'w3']);
  assert.ok(req.body.every(e => e.set.mood.cell.startsWith('hs1.k.1.') && /^[0-9a-f]{64}$/.test(e.set.mood.was)), 'settled as Device cells');
  assert.ok(!JSON.stringify(req.body).match(/happy|sad/));

  // Each settled cell reads back as its own row's value.
  s.rows = req.body.map(e => ({ id: e.pk, owner: user.id, mood: e.set.mood.cell }));
  assert.deepEqual(data(await db.from('notes').select()).map(r => [r.id, r.mood]), [['w1', 'happy'], ['w3', 'sad']]);

  // A failed settle does not fail the read.
  settleStatus = 500;
  s.rows = [{ id: 'w4', owner: user.id, mood: 'hs0."calm"' }];
  assert.deepEqual(await db.from('notes').select(), { data: [{ id: 'w4', owner: user.id, mood: 'calm' }], error: null });
  await until(() => settles.length === 2);
  assert.equal((await db.from('notes').select()).error, null);
  assert.equal(s.fetch.calls.filter(c => c.path === '/v1/schema').length, 1, 'the primary key is looked up once');

  // Rows that come back without a value for their primary key are not settled.
  s.rows = [{ owner: user.id, mood: 'hs0."unkeyed"' }];
  const n = settles.length;
  assert.equal(data(await db.from('notes').select('owner,mood'))[0].mood, 'unkeyed');
  await new Promise(r => setTimeout(r, 100));
  assert.equal(settles.length, n);
});

test('a settle refused as manifest_stale is retried once, after a refresh', async () => {
  const was = await gate.advance([['notes', 'calm', 'text', 'locking']]);
  const s = rowServer();
  s.version = () => String(was);
  const settles = [];
  let next;
  s.extra = req => {
    if (req.path === '/v1/schema') return { body: { tables: { notes: { pk: 'id' } } } };
    if (req.path !== '/v1/settle/notes') return null;
    settles.push(req);
    if (req.headers['x-haystash-manifest'] !== String(next)) {
      return { status: 409, body: { error: 'manifest_stale', message: 'newer manifest' }, headers: { 'x-haystash-manifest': String(next) } };
    }
    return { body: { settled: req.body.length } };
  };
  const { db, user } = await signedUp(s);
  const manifests = () => s.fetch.calls.filter(c => c.path === '/v1/manifest').length;
  // The lock completes on the server while the read is on its way; its response still names
  // the version before.
  next = await gate.advance([['notes', 'calm', 'text', 'locked']]);
  s.rows = [{ id: 'c1', owner: user.id, calm: 'hs0."still"' }];
  const m = manifests();
  assert.equal(data(await db.from('notes').select())[0].calm, 'still');
  await until(() => settles.length === 2);
  assert.equal(manifests(), m + 1, 'one refresh before the retry');
  assert.equal(settles[0].headers['x-haystash-manifest'], String(was));
  assert.equal(settles[1].headers['x-haystash-manifest'], String(next));
  assert.deepEqual(settles[1].body, settles[0].body);
  await new Promise(r => setTimeout(r, 100));
  assert.equal(settles.length, 2, 'retried once only');
});

test('includeStored: settling still happens; an error result has no stored', async () => {
  const v = await gate.advance([['notes', 'kept', 'text', 'locking']]);
  const s = rowServer();
  s.version = () => String(v);
  const settles = [];
  s.extra = req => {
    if (req.path === '/v1/schema') return { body: { tables: { notes: { pk: 'id' } } } };
    if (req.path === '/v1/settle/notes') { settles.push(req); return { body: { settled: req.body.length } }; }
    return null;
  };
  const { db, user } = await signedUp(s);
  s.rows = [{ id: 'k1', owner: user.id, kept: 'hs0."as typed"' }];
  const r = await db.from('notes').select().includeStored();
  assert.deepEqual(r, { data: [{ id: 'k1', owner: user.id, kept: 'as typed' }], error: null, stored: [{ id: 'k1', owner: user.id, kept: 'hs0."as typed"' }] });
  await until(() => settles.length === 1);
  assert.deepEqual(settles[0].body.map(e => e.pk), ['k1']);
  assert.ok(settles[0].body[0].set.kept.cell.startsWith('hs1.k.1.'), 'settled as a Device cell');

  // A read that fails, here or at the server, has no `stored`.
  s.rows = [{ id: 'k2', owner: user.id, kept: 'not a cell' }];
  const bad = await db.from('notes').select().includeStored();
  assert.equal(bad.error.code, 'bad_cell');
  assert.equal('stored' in bad, false);
  const missing = await db.from('elsewhere').select().includeStored();
  assert.equal(missing.error.code, 'not_found');
  assert.equal('stored' in missing, false);
});

test('a settle goes out only under the session its cells were opened under', async () => {
  const v = await gate.advance([['notes', 'owned', 'text', 'locking']]);
  const s = rowServer();
  s.version = () => String(v);
  const settles = [];
  let onSettle = async () => null;
  s.extra = async req => {
    if (req.path === '/v1/schema') return { body: { tables: { notes: { pk: 'id' } } } };
    if (req.path === '/v1/settle/notes') { settles.push(req); return (await onSettle(req)) ?? { body: { settled: req.body.length } }; }
    return null;
  };
  const { db, user } = await signedUp(s);

  // Rust makes the settle as it opens the rows, and it goes out at once, under the session the
  // rows were read and opened under.
  s.rows = [{ id: 'o1', owner: user.id, owned: 'hs0."first"' }];
  assert.equal(data(await db.from('notes').select())[0].owned, 'first');
  await until(() => settles.length === 1);
  const read = s.fetch.calls.filter(c => c.path === '/v1/rows/notes').at(-1);
  assert.equal(settles[0].headers.authorization, read.headers.authorization);
  settles.length = 0;

  // Signed out while the first send is refused as stale: the retry is not sent.
  const second = data(await db.auth.signUp({ email: email(), password: PW })).user;
  assert.notEqual(second.id, user.id);
  s.owner = second.id;
  s.rows = [{ id: 'o2', owner: second.id, owned: 'hs0."second"' }];
  onSettle = async () => {
    await db.auth.signOut();
    return { status: 409, body: { error: 'manifest_stale', message: 'newer manifest' }, headers: { 'x-haystash-manifest': s.version() } };
  };
  assert.equal(data(await db.from('notes').select())[0].owned, 'second');
  await until(() => settles.length === 1);
  await until(() => db.auth.user === null);
  await new Promise(r => setTimeout(r, 150));
  assert.equal(settles.length, 1, 'no retry once signed out');
});

test('a background settle sends nothing once the client has refused a manifest', async () => {
  const s = rowServer();
  s.version = () => '3';
  const settles = [];
  s.extra = async req => {
    if (req.path === '/v1/schema') return { body: { tables: { notes: { pk: 'id' } } } };
    if (req.path === '/v1/settle/notes') {
      settles.push(req);
      // Stale: the client refreshes before its retry, and is shown a manifest it refuses.
      await gate.serve('bad_signature');
      return { status: 409, body: { error: 'manifest_stale', message: 'newer manifest' }, headers: { 'x-haystash-manifest': '99' } };
    }
    return null;
  };
  const { db, user } = await signedUp(s);
  try {
    s.rows = [{ id: 'w1', owner: user.id, mood: 'hs0."happy"' }];
    data(await db.from('notes').select());
    await until(() => settles.length === 1);
    await new Promise(r => setTimeout(r, 300));
    const sent = s.fetch.calls.length;
    assert.equal((await db.from('other').select()).error.code, 'manifest_bad_signature');
    assert.equal(s.fetch.calls.length, sent);
  } finally {
    await gate.serve('good');
  }
  assert.equal(settles.length, 1, 'the retry is not sent');
});

test('a newer manifest is fetched before a response is used; a stale write is re-locked and retried', async () => {
  const s = rowServer();
  let version = await gate.advance([['notes', 'tag', 'text', 'locked']]);
  s.version = () => String(version);
  const { db } = await signedUp(s);
  const manifests = () => s.fetch.calls.filter(c => c.path === '/v1/manifest').length;
  assert.equal(manifests(), 1);
  data(await db.from('notes').select().eq('title', 'x'));

  // The server locks notes.title. A response that says so makes the client catch up.
  version = await gate.advance([['notes', 'title', 'text', 'locked']]);
  data(await db.from('notes').select());
  assert.equal(manifests(), 2);
  assert.equal((await db.from('notes').select().eq('title', 'x')).error.code, 'locked_column');

  // Locked again while this client is behind: the write goes out under the old manifest, the
  // server refuses it, and the client re-locks the row under the new one and retries once.
  version = await gate.advance([['notes', 'label', 'text', 'locked']]);
  const n = s.posts().length;
  let refused = false;
  s.extra = req => {
    if (req.method === 'POST' && req.body.label !== undefined && !isLocked(req.body.label) && !refused) {
      refused = true;
      return { status: 409, body: { error: 'manifest_stale', message: 'newer manifest' }, headers: { 'x-haystash-manifest': String(version) } };
    }
    return null;
  };
  s.version = () => String(version - 1); // the success response does not reveal it
  const m = manifests();
  const r = await db.from('notes').insert({ label: 'private label' });
  assert.equal(data(r)[0].label, 'private label');
  assert.equal(manifests(), m + 1, 'one refresh before the retry');
  const [first, second] = s.posts().slice(n);
  assert.equal(first.body.label, 'private label', 'sent before the client knew');
  assert.equal(first.headers['x-haystash-manifest'], String(version - 1));
  assert.ok(isLocked(second.body.label), 're-locked before the retry');
  assert.equal(second.headers['x-haystash-manifest'], String(version));
});

test('a refresh that leaves the client behind, or fails, is an error that says whether a write was stored', async () => {
  const s = rowServer();
  const current = String(await gate.advance([['notes', 'note2', 'text', 'locked']]));
  s.version = () => current;
  const { db } = await signedUp(s);
  const manifests = () => s.fetch.calls.filter(c => c.path === '/v1/manifest').length;

  // The server claims a version it does not serve: refresh, refresh once more, then an error.
  s.version = () => String(Number(current) + 5);
  const m = manifests();
  const read = await db.from('notes').select();
  assert.equal(read.data, null);
  assert.equal(read.error.code, 'manifest_refresh_failed');
  assert.equal(read.error.stored, undefined);
  assert.equal(manifests(), m + 2);

  // A write the server stored, after which the newer manifest cannot be fetched.
  s.fetch.down = req => req.path === '/v1/manifest';
  const w = await db.from('notes').insert({ title: 't' });
  assert.equal(w.data, null);
  assert.equal(w.error.code, 'manifest_refresh_failed');
  assert.equal(w.error.stored, true);
  assert.match(w.error.message, /was stored/);
  // Not a refusal: once the server is reachable and consistent again, the client works.
  s.fetch.down = null;
  s.version = () => current;
  data(await db.from('notes').select());
});

test('persistSession: a reload resumes without a password; a session signed out on the server is dropped', async () => {
  const s = rowServer();
  const storage = spyStorage(memoryStorage());
  const accountKey = `haystash-db/v1/${gate.url}/account`;
  const account = async () => JSON.parse(await storage.get(accountKey));
  const { db, user } = await signedUp(s, { storage, persistSession: true });
  data(await db.from('notes').insert({ body: 'still mine after a reload' }));
  assert.ok((await account()).session, 'the session is kept');
  assert.ok([...storage.keys].every(k => !k.includes('@')), 'no email in a key name');
  assert.deepEqual(Object.keys((await account()).devices[user.email]).sort(), ['device_id', 'device_secret', 'device_seed', 'user_id'],
    'only the device factors: the user keys are never stored');

  const reloaded = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.deepEqual(reloaded.auth.user, user);
  assert.equal(data(await reloaded.from('notes').select())[0].body, 'still mine after a reload');

  // The gate is unreachable during a reload: no user, the session is kept, and resume() retries.
  s.fetch.down = req => req.path.startsWith('/gate/');
  const offline = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.equal(offline.auth.user, null);
  assert.ok((await account()).session, 'a network failure does not delete the session');
  s.fetch.down = null;
  const seen = [];
  offline.auth.onChange(u => seen.push(u?.id));
  assert.deepEqual(data(await offline.auth.resume()), { user });
  assert.deepEqual(seen, [user.id]);

  // Signed out everywhere from the server: the next reload is refused and forgets the session.
  await gate.admin(`/admin/users/${user.id}/signout`);
  const later = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.equal(later.auth.user, null);
  assert.ok((await account()).session === null, 'the refused session was deleted');
  assert.ok((await account()).devices[user.email], 'the device stays enrolled');
  const again = await later.auth.signIn({ email: user.email, password: PW });
  assert.equal(data(again).status, 'signed_in');

  // signOut deletes it; without persistSession nothing is kept.
  assert.ok((await account()).session);
  data(await later.auth.signOut());
  assert.ok((await account()).session === null);
  const plain = await createClient(gate.url, { fetch: s.fetch, storage });
  data(await plain.auth.signIn({ email: user.email, password: PW }));
  assert.ok((await account()).session === null, 'persistSession is off outside browsers');
});

test('new devices: recovery code, approval, imported users; storage survives a reload', async () => {
  const s = rowServer();
  const storageA = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage: storageA });
  const seen = [];
  const off = a.auth.onChange(u => seen.push(u && u.email));
  const mail = email();
  const { user, recoveryCode } = data(await a.auth.signUp({ email: mail, password: PW, name: 'Ada' }));
  assert.deepEqual(a.auth.user, user);
  assert.deepEqual(seen, [mail]);
  off();

  // The same storage after a reload: this device is still enrolled.
  const reloaded = await createClient(gate.url, { fetch: s.fetch, storage: storageA });
  const again = data(await reloaded.auth.signIn({ email: mail.toUpperCase(), password: PW }));
  assert.equal(again.status, 'signed_in');
  assert.equal('recoveryCode' in again, false);
  assert.deepEqual(again.user, user);

  // Wrong password: a coded error that does not repeat the password.
  const wrong = await reloaded.auth.signIn({ email: mail, password: 'not the password' });
  assert.equal(wrong.data, null);
  assert.equal(wrong.error.code, 'invalid_credentials');
  assert.equal(wrong.error.status, 401);
  assert.ok(!JSON.stringify(wrong).includes('not the password'));

  // A new device with the recovery code.
  const b = await createClient(gate.url, { fetch: s.fetch });
  const nb = data(await b.auth.signIn({ email: mail, password: PW }));
  assert.equal(nb.status, 'new_device');
  assert.equal(b.auth.user, null);
  assert.equal((await nb.recover('AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA')).error.code, 'recovery_failed');
  assert.deepEqual(data(await nb.recover(recoveryCode)), { user });
  assert.deepEqual(b.auth.user, user);

  // A new device approved from a signed-in one.
  const c = await createClient(gate.url, { fetch: s.fetch });
  const nc = data(await c.auth.signIn({ email: mail, password: PW }));
  const { code, done } = data(await nc.requestApproval());
  assert.equal(typeof code, 'string');
  const pending = data(await a.auth.pendingDevices());
  assert.equal(pending.length, 1);
  assert.deepEqual(Object.keys(pending[0]).sort(), ['created', 'id', 'name']);
  assert.equal(pending[0].name, 'Node.js', 'the default name outside a browser');
  assert.deepEqual(data(await a.auth.approveDevice(pending[0].id, code)), null);
  assert.deepEqual(data(await done), { user });
  assert.deepEqual(c.auth.user, user);

  // Both new devices read what the first one wrote.
  s.owner = user.id;
  data(await a.from('notes').insert({ body: 'shared across my devices' }));
  for (const d of [b, c]) {
    assert.equal(data(await d.from('notes').select())[0].body, 'shared across my devices');
  }

  // A new recovery code needs the password.
  assert.equal((await a.auth.newRecoveryCode('wrong')).error.code, 'invalid_credentials');
  const fresh = data(await a.auth.newRecoveryCode(PW)).recoveryCode;
  assert.ok(typeof fresh === 'string' && fresh !== recoveryCode, 'a different code');

  // The first sign-in of an imported user returns their recovery code.
  const oldMail = email();
  await gate.importUser(`u_old_${Date.now()}`, oldMail);
  const d = await createClient(gate.url, { fetch: s.fetch });
  const imported = data(await d.auth.signIn({ email: oldMail, password: 'an imported password' }));
  assert.equal(imported.status, 'signed_in');
  assert.equal(typeof imported.recoveryCode, 'string');
});
