// Auth against a real Key Gate: overlapping calls, staying signed in, and results that must
// survive a storage failure.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { cannedFetch, startGate } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked']]);
});
after(() => gate?.stop());

const email = (() => { let n = 0; return () => `auth${++n}-${Date.now()}@x.test`; })();

function server() {
  const s = { rows: [], owner: null };
  s.fetch = cannedFetch(req => {
    if (req.method === 'POST') return { status: 201, body: { rows: s.respond ? s.respond(req) : [].concat(req.body).map(r => ({ id: 'r1', owner: s.owner, ...r })) } };
    return { body: { rows: s.rows } };
  }, gate.url);
  return s;
}

function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

/** The account record this device keeps for the test gate. */
const record = async storage => JSON.parse(await storage.get(`haystash-db/v1/${gate.url}/account`));

/** Hold the next `/gate/v1/unlock`: `arrived` resolves when it is held, `release()` lets it go. */
function holdUnlock(f) {
  let release, arrived;
  const go = new Promise(r => { release = r; });
  const reached = new Promise(r => { arrived = r; });
  let used = false;
  f.intercept = async req => {
    if (req.path === '/gate/v1/unlock' && !used) {
      used = true;
      arrived();
      await go;
    }
  };
  return { reached, release };
}

/** A client over `storage` whose start-up resume could not reach the gate. */
async function offlineStart(s, storage) {
  s.fetch.down = req => req.path === '/gate/v1/unlock';
  const db = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  s.fetch.down = null;
  assert.equal(db.auth.user, null);
  return db;
}

test('signOut during a pending resume wins', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);
  const seen = [];
  b.auth.onChange(u => seen.push(u?.id ?? null));

  const hold = holdUnlock(s.fetch);
  const resuming = b.auth.resume();
  await hold.reached;
  data(await b.auth.signOut());
  hold.release();
  const r = await resuming;

  assert.equal(r.data, null);
  assert.equal(r.error.code, 'cancelled');
  assert.equal(b.auth.user, null, 'the sign-out stands');
  assert.ok(!seen.includes(user.id), 'no onChange with the resumed user');
  assert.ok((await record(storage)).session === null, 'the stored session is gone');
  assert.equal((await b.from('notes').select().limit(1)).error, null);
  assert.ok(!s.fetch.calls.at(-1).headers.authorization, 'nothing is sent as the user');
  // The session the cancelled resume opened was ended on the gate too.
  assert.equal((await a.auth.pendingDevices()).error?.status, 401);
});

test('signIn as another user during a pending resume wins', async () => {
  const s = server();
  const storage = memoryStorage();
  const two = await createClient(gate.url, { fetch: s.fetch, storage }); // enrolls user 2 here
  const u2 = data(await two.auth.signUp({ email: email(), password: PW })).user;
  const one = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const u1 = data(await one.auth.signUp({ email: email(), password: PW })).user;
  const b = await offlineStart(s, storage);
  const seen = [];
  b.auth.onChange(u => seen.push(u?.id ?? null));

  const hold = holdUnlock(s.fetch);
  const resuming = b.auth.resume();
  await hold.reached;
  assert.equal(data(await b.auth.signIn({ email: u2.email, password: PW })).status, 'signed_in');
  hold.release();
  assert.equal((await resuming).error.code, 'cancelled');

  assert.deepEqual(b.auth.user, u2);
  assert.deepEqual(seen, [u2.id]);
  assert.equal((await record(storage)).session.email, u2.email, 'the stored session is the new user\'s');
});

test('resume keeps the session unless the gate refuses it (401 or 403)', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);

  for (const answer of [{ status: 404, body: { error: 'not here' } }, { status: 200, raw: 'not json' }, { status: 200, body: { wrap: 1 } }, { status: 502, raw: '<html>' }]) {
    s.fetch.intercept = async req => (req.path === '/gate/v1/unlock' ? answer : undefined);
    const r = await b.auth.resume();
    assert.equal(r.data, null);
    assert.notEqual(r.error.code, 'session_refused', JSON.stringify(answer));
    assert.ok((await record(storage)).session, 'kept, to retry');
    assert.equal(b.auth.user, null);
  }
  s.fetch.intercept = async req => (req.path === '/gate/v1/unlock' ? { status: 403, body: { error: 'device revoked' } } : undefined);
  assert.equal((await b.auth.resume()).error.code, 'session_refused');
  assert.ok((await record(storage)).session === null);
});

test('a refused resume of the current session signs out locally; persistSession: false drops a stored session', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.deepEqual(b.auth.user, user);
  const seen = [];
  b.auth.onChange(u => seen.push(u?.id ?? null));

  await gate.admin(`/admin/users/${user.id}/signout`);
  assert.equal((await b.auth.resume()).error.code, 'session_refused');
  assert.equal(b.auth.user, null, 'no account left in memory without its stored session');
  assert.deepEqual(seen, [null]);
  assert.ok((await record(storage)).session === null);

  // A session stored by an earlier run with persistSession is deleted by a run without it.
  data(await b.auth.signIn({ email: user.email, password: PW }));
  assert.ok((await record(storage)).session);
  const plain = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: false });
  assert.equal(plain.auth.user, null);
  assert.ok((await record(storage)).session === null);
});

test('a recovery code is returned even if this device could not save', async () => {
  const s = server();
  const inner = memoryStorage();
  let broken = false;
  const storage = { get: k => inner.get(k), set: (k, v) => (broken ? Promise.reject(new Error('quota')) : inner.set(k, v)), delete: k => inner.delete(k) };
  const db = await createClient(gate.url, { fetch: s.fetch, storage });
  broken = true;
  const up = await db.auth.signUp({ email: email(), password: PW });
  assert.equal(up.error.code, 'storage_failed');
  assert.equal(typeof up.data.recoveryCode, 'string', 'shown to the user even with an error');
  assert.equal(typeof up.data.user.id, 'string');

  const oldMail = email();
  await gate.importUser(`u_old_${Date.now()}`, oldMail);
  const claim = await db.auth.signIn({ email: oldMail, password: 'an imported password' });
  assert.equal(claim.error.code, 'storage_failed');
  assert.equal(claim.data.status, 'signed_in');
  assert.equal(typeof claim.data.recoveryCode, 'string');
});

test('stored: true only when the write was stored', async () => {
  const s = server();
  const db = await createClient(gate.url, { fetch: s.fetch });
  const { user } = data(await db.auth.signUp({ email: email(), password: PW }));
  // The server stored the row but answers with a value the device cannot open.
  s.respond = () => [{ id: 'r1', owner: user.id, body: 'not a cell' }];
  const w = await db.from('notes').insert({ body: 'secret' });
  assert.equal(w.error.code, 'bad_cell');
  assert.equal(w.error.stored, true);
  s.rows = [{ id: 'r1', owner: user.id, body: 'not a cell' }];
  const r = await db.from('notes').select();
  assert.equal(r.error.code, 'bad_cell');
  assert.equal('stored' in r.error, false);
});
