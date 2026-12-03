// Auth against a real Key Gate: overlapping calls, staying signed in, and results that must
// survive a storage failure.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, createServiceClient, memoryStorage } from '../db.js';
import { cannedFetch, startGate, until } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked']]);
});
after(() => gate?.stop());

const email = (() => { let n = 0; return () => `auth${++n}-${Date.now()}@x.test`; })();

function server() {
  const s = { rows: [], owner: null, hang: false };
  s.fetch = cannedFetch(req => {
    if (s.hang) return new Promise(() => {}); // a request that never settles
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

/**
 * Hold the next gate request to `path`: `reached` resolves once it is held; `release(answer)`
 * lets it through, or answers it with `answer` instead.
 */
function hold(f, path) {
  let release, arrived;
  const go = new Promise(r => { release = r; });
  const reached = new Promise(r => { arrived = r; });
  let used = false;
  f.intercept = async req => {
    if (req.path !== path || used) return undefined;
    used = true;
    arrived();
    return go;
  };
  return { reached, release };
}

/**
 * A storage whose `hold()` makes the next read of the account record slow (it reads the value
 * at once but hands it back only on `release()`), and whose `hold('set')` makes the next
 * write of it wait for `release()` before it is made.
 */
function slowStorage(inner) {
  const held = {};
  const wait = async kind => {
    const h = held[kind];
    if (!h) return;
    held[kind] = null;
    h.arrived();
    await h.go;
  };
  return {
    get: async k => {
      const v = await inner.get(k);
      if (k.endsWith('/account')) await wait('get');
      return v;
    },
    set: async (k, v) => {
      if (k.endsWith('/account')) await wait('set');
      return inner.set(k, v);
    },
    delete: k => inner.delete(k),
    hold(kind = 'get') {
      let release, arrived;
      const go = new Promise(r => { release = r; });
      const reached = new Promise(r => { arrived = r; });
      held[kind] = { go, arrived };
      return { reached, release };
    },
  };
}

/** The bearer token sent with the last gate request to `path` (compared, never printed). */
const bearer = (f, path) => f.calls.filter(c => c.path === path).at(-1)?.headers.authorization;

/** Does the gate still accept this `authorization` header? */
const accepted = async authorization => (await fetch(`${gate.url}/gate/v1/me`, { headers: { authorization } })).status === 200;

const unlocks = f => f.calls.filter(c => c.path === '/gate/v1/unlock').length;
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** A client over `storage` whose start-up resume could not reach the gate. */
async function offlineStart(s, storage) {
  s.fetch.down = req => req.path === '/gate/v1/unlock';
  const db = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  s.fetch.down = null;
  assert.equal(db.auth.user, null);
  return db;
}

/** `db.auth.user` as onChange reports it, in order. */
function watch(db) {
  const seen = [];
  db.auth.onChange(u => seen.push(u?.id ?? null));
  return seen;
}

test('signOut while a resume reads storage: the resume is cancelled and nothing is sent', async () => {
  const s = server();
  const storage = slowStorage(memoryStorage());
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);
  const seen = watch(b);

  const slow = storage.hold();
  const resuming = b.auth.resume();
  await slow.reached;
  const before = unlocks(s.fetch);
  data(await b.auth.signOut());
  slow.release();
  const r = await resuming;

  assert.equal(r.error?.code, 'cancelled');
  assert.equal(b.auth.user, null);
  assert.ok(!seen.includes(user.id), 'no onChange with the user');
  assert.equal(unlocks(s.fetch), before, 'the stored session was not used');
  assert.ok((await record(storage)).session === null, 'the stored session is gone');
});

test('signOut while a resume is at the gate: cancelled, and the shared session is left alone', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);
  const seen = watch(b);

  const held = hold(s.fetch, '/gate/v1/unlock');
  const resuming = b.auth.resume();
  await held.reached;
  data(await b.auth.signOut());
  held.release();
  const r = await resuming;

  assert.equal(r.data, null);
  assert.equal(r.error.code, 'cancelled');
  assert.equal(b.auth.user, null, 'the sign-out stands');
  assert.ok(!seen.includes(user.id), 'no onChange with the resumed user');
  assert.ok((await record(storage)).session === null, 'the stored session is gone');
  assert.equal((await b.from('notes').select().limit(1)).error, null);
  assert.ok(!s.fetch.calls.at(-1).headers.authorization, 'nothing is sent as the user');
  // The cancelled resume did not end the session it was given, which `a` still uses.
  assert.equal((await a.auth.pendingDevices()).error, null);
});

test('resume() while signIn as another user is in flight: that user ends signed in', async () => {
  const s = server();
  const storage = memoryStorage();
  const two = await createClient(gate.url, { fetch: s.fetch, storage }); // enrolls user 2 here
  const u2 = data(await two.auth.signUp({ email: email(), password: PW })).user;
  const one = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await one.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);
  const seen = watch(b);

  const before = unlocks(s.fetch);
  const held = hold(s.fetch, '/gate/v1/unlock');
  const signingIn = b.auth.signIn({ email: u2.email, password: PW });
  await held.reached;
  const resuming = b.auth.resume();
  held.release();
  assert.equal(data(await signingIn).status, 'signed_in');
  assert.deepEqual(data(await resuming), { user: u2 }, 'resume finds user 2 signed in and does nothing');

  assert.deepEqual(b.auth.user, u2);
  assert.deepEqual(seen, [u2.id]);
  assert.equal(unlocks(s.fetch), before + 1, 'no unlock with user 1\'s stored session');
  assert.equal((await record(storage)).session.email, u2.email, 'the stored session is user 2\'s');
  assert.equal((await b.auth.pendingDevices()).error, null);
});

test('two overlapping resume() calls: one unlock, the same user, a session that still works', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const b = await offlineStart(s, storage);
  const seen = watch(b);
  const before = unlocks(s.fetch);

  const [r1, r2] = await Promise.all([b.auth.resume(), b.auth.resume()]);
  assert.deepEqual(data(r1), { user });
  assert.deepEqual(data(r2), { user });
  assert.equal(unlocks(s.fetch), before + 1);
  assert.deepEqual(seen, [user.id]);
  assert.equal((await b.auth.pendingDevices()).error, null);
  assert.equal((await a.auth.pendingDevices()).error, null);
});

test('approval completing while a recover is in flight: one enrolment, one onChange', async () => {
  const s = server();
  const a = await createClient(gate.url, { fetch: s.fetch });
  const { user, recoveryCode } = data(await a.auth.signUp({ email: email(), password: PW }));
  const storage = memoryStorage();
  const n = await createClient(gate.url, { fetch: s.fetch, storage });
  const seen = watch(n);
  const nd = data(await n.auth.signIn({ email: user.email, password: PW }));
  assert.equal(nd.status, 'new_device');
  const { code, done } = data(await nd.requestApproval());
  const [pending] = data(await a.auth.pendingDevices());
  data(await a.auth.approveDevice(pending.id, code));

  const held = hold(s.fetch, '/gate/v1/recover');
  const recovering = nd.recover(recoveryCode);
  await held.reached;
  await sleep(2000); // the approval is checked meanwhile
  held.release();

  assert.deepEqual(data(await recovering), { user });
  assert.equal((await done).error?.code, 'cancelled');
  assert.deepEqual(n.auth.user, user);
  assert.deepEqual(seen, [user.id]);
  assert.equal((await n.auth.pendingDevices()).error, null, 'the session still works');
});

test('signIn as another user that reaches new_device signs the previous user out first', async () => {
  const s = server();
  const elsewhere = await createClient(gate.url, { fetch: s.fetch });
  const b = data(await elsewhere.auth.signUp({ email: email(), password: PW })).user;
  const storage = memoryStorage();
  const x = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await x.auth.signUp({ email: email(), password: PW }));
  const sharing = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.ok(sharing.auth.user);
  const seen = watch(x);

  assert.equal(data(await x.auth.signIn({ email: b.email, password: PW })).status, 'new_device');
  assert.equal(x.auth.user, null);
  assert.deepEqual(seen, [null]);
  assert.ok((await record(storage)).session === null, 'the previous user\'s stored session is gone');
  assert.equal((await sharing.auth.pendingDevices()).error?.status, 401, 'and their gate session ended');
  const reloaded = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.equal(reloaded.auth.user, null, 'a reload does not resume the previous user');
});

test('resume does nothing while a user is signed in', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const before = unlocks(s.fetch);
  const seen = watch(a);
  assert.deepEqual(data(await a.auth.resume()), { user });
  assert.equal(unlocks(s.fetch), before);
  assert.deepEqual(seen, []);
});

test('a refused resume deletes the stored session only if it is still the one refused', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  // Another client on this device stores a new session while this resume is at the gate.
  const b = await offlineStart(s, storage);
  const old = (await record(storage)).session.token;
  const held = hold(s.fetch, '/gate/v1/unlock');
  const resuming = b.auth.resume();
  await held.reached;
  const c = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await c.auth.signIn({ email: user.email, password: PW }));
  const fresh = (await record(storage)).session.token;
  assert.ok(fresh !== old); // tokens are compared, never printed
  held.release({ status: 401, body: { error: 'session ended' } });
  assert.equal((await resuming).error.code, 'session_refused');
  assert.ok((await record(storage)).session?.token === fresh, 'the newer session is kept');
});

test('persistSession: false drops a stored session', async () => {
  const s = server();
  const storage = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await a.auth.signUp({ email: email(), password: PW }));
  assert.ok((await record(storage)).session);
  const plain = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: false });
  assert.equal(plain.auth.user, null);
  assert.ok((await record(storage)).session === null);
});

test('a stored session that was never resumed does not survive another user\'s sign-in', async () => {
  const s = server();
  const elsewhere = await createClient(gate.url, { fetch: s.fetch });
  const b = data(await elsewhere.auth.signUp({ email: email(), password: PW })).user;
  const storage = memoryStorage();
  const first = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const c = data(await first.auth.signUp({ email: email(), password: PW })).user;
  const x = await offlineStart(s, storage); // C's session is stored but not resumed
  const seen = watch(x);

  assert.equal(data(await x.auth.signIn({ email: b.email, password: PW })).status, 'new_device');
  assert.ok((await record(storage)).session === null, 'C\'s stored session is gone');
  assert.equal(data(await x.auth.resume()), null);
  assert.equal(x.auth.user, null);
  assert.ok(!seen.includes(c.id), 'C was never signed in');
  const reloaded = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  assert.equal(reloaded.auth.user, null);
});

test('a new-device sign-in dropped by a resume has its gate session ended, and its approval is cancelled', async () => {
  const s = server();
  const elsewhere = await createClient(gate.url, { fetch: s.fetch });
  const b = data(await elsewhere.auth.signUp({ email: email(), password: PW })).user;
  const storage = memoryStorage();
  const x = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const nd = data(await x.auth.signIn({ email: b.email, password: PW }));
  assert.equal(nd.status, 'new_device');
  const { done } = data(await nd.requestApproval());
  const pendingSession = bearer(s.fetch, '/gate/v1/pending');
  // Another tab on this device signs C in and stores C's session; this one then resumes it.
  const tab = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const c = data(await tab.auth.signUp({ email: email(), password: PW })).user;
  assert.deepEqual(data(await x.auth.resume()), { user: c });
  assert.equal(await accepted(pendingSession), false, 'the dropped new-device session was ended');
  assert.equal((await done).error?.code, 'cancelled');
  assert.deepEqual(x.auth.user, c);
});

test('approval polling belongs to its own new-device sign-in', async () => {
  const s = server();
  const a = await createClient(gate.url, { fetch: s.fetch });
  const { user } = data(await a.auth.signUp({ email: email(), password: PW }));
  const n = await createClient(gate.url, { fetch: s.fetch });
  const first = data(await n.auth.signIn({ email: user.email, password: PW }));
  const { done: done1 } = data(await first.requestApproval());
  const second = data(await n.auth.signIn({ email: user.email, password: PW }));
  const { code, done: done2 } = data(await second.requestApproval());
  let approved = false;
  for (const p of data(await a.auth.pendingDevices()).reverse()) {
    if (!approved) approved = (await a.auth.approveDevice(p.id, code)).error === null;
  }
  assert.ok(approved);
  assert.equal((await done1).error?.code, 'cancelled', 'the first sign-in\'s done never takes the second\'s approval');
  assert.deepEqual(data(await done2), { user });
  assert.deepEqual(n.auth.user, user);
});

test('a signOut while a call is still saving makes that call cancelled; the recovery code is kept', async () => {
  const s = server();
  const storage = slowStorage(memoryStorage());
  const x = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  const seen = watch(x);
  const saving = storage.hold('set');
  const up = x.auth.signUp({ email: email(), password: PW });
  await saving.reached;
  const out = x.auth.signOut();
  saving.release();
  const r = await up;
  data(await out);
  assert.equal(r.error?.code, 'cancelled');
  assert.equal(typeof r.data?.recoveryCode, 'string', 'the code must still be shown');
  assert.equal(x.auth.user, null);
  assert.ok((await record(storage)).session === null);
  assert.deepEqual(seen, [], 'listeners never saw the user');
});

test('a hung request times out as a network error and does not hold the auth queue', { timeout: 15000 }, async () => {
  const s = server();
  const x = await createClient(gate.url, { fetch: s.fetch, timeoutMs: 300 });
  s.fetch.intercept = async req => (req.path === '/gate/v1/login' ? new Promise(() => {}) : undefined);
  const r = await x.auth.signIn({ email: email(), password: PW });
  assert.equal(r.error?.code, 'network');
  s.fetch.intercept = null;
  assert.equal(data(await x.auth.resume()), null, 'the next auth call runs');
  s.hang = true;
  assert.equal((await x.from('notes').select()).error?.code, 'network');
});

test('signOut with the gate unreachable signs out locally, with no unhandled rejection', async () => {
  const s = server();
  const inner = memoryStorage();
  const storage = { get: k => inner.get(k), set: async (k, v) => { await sleep(50); return inner.set(k, v); }, delete: k => inner.delete(k) };
  const x = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await x.auth.signUp({ email: email(), password: PW }));
  const unhandled = [];
  const onUnhandled = e => unhandled.push(e?.code ?? 'error');
  process.on('unhandledRejection', onUnhandled);
  try {
    s.fetch.down = req => req.path.startsWith('/gate/');
    const r = await x.auth.signOut();
    assert.equal(r.error?.code, 'network', 'the gate could not be told');
    assert.equal(x.auth.user, null);
    assert.ok((await record(storage)).session === null);
    await sleep(100);
    assert.deepEqual(unhandled, []);
  } finally {
    s.fetch.down = null;
    process.off('unhandledRejection', onUnhandled);
  }
});

test('a cancelled signUp or signIn ends the gate session it created', async () => {
  const s = server();
  const storage = memoryStorage();
  const x = await createClient(gate.url, { fetch: s.fetch, storage });
  const held = hold(s.fetch, '/gate/v1/signup/complete');
  const up = x.auth.signUp({ email: email(), password: PW });
  await held.reached;
  data(await x.auth.signOut());
  held.release();
  const r = await up;
  assert.equal(r.error?.code, 'cancelled');
  assert.equal(await accepted(bearer(s.fetch, '/gate/v1/signup/complete')), false, 'the sign-up\'s session was ended');

  // The device was enrolled all the same; a sign-in with its factors, cancelled at the unlock.
  const held2 = hold(s.fetch, '/gate/v1/unlock');
  const signingIn = x.auth.signIn({ email: r.data.user.email, password: PW });
  await held2.reached;
  data(await x.auth.signOut());
  held2.release();
  assert.equal((await signingIn).error?.code, 'cancelled');
  assert.equal(await accepted(bearer(s.fetch, '/gate/v1/unlock')), false, 'the sign-in\'s session was ended');
  assert.equal(x.auth.user, null);
});

test('a recovery code is returned even if this device could not save', async () => {
  const s = server();
  const inner = memoryStorage();
  let broken = false;
  const storage = { get: k => inner.get(k), set: (k, v) => (broken ? Promise.reject(new Error('quota')) : inner.set(k, v)), delete: k => inner.delete(k) };
  const db = await createClient(gate.url, { fetch: s.fetch, storage });
  const other = await createClient(gate.url, { fetch: s.fetch, storage });
  broken = true;
  const up = await db.auth.signUp({ email: email(), password: PW });
  assert.equal(up.error.code, 'storage_failed');
  assert.equal(typeof up.data.recoveryCode, 'string', 'shown to the user even with an error');
  assert.equal(typeof up.data.user.id, 'string');

  const oldMail = email();
  await gate.importUser(`u_old_${Date.now()}`, oldMail);
  const claim = await other.auth.signIn({ email: oldMail, password: 'an imported password' });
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

/**
 * Deliver every gate request to `path` and then lose its answer: held past the client's
 * timeout (`delay` ms), or failed at once (`delay` undefined), as a dropped connection would.
 * Returns how many were delivered.
 */
function loseAnswers(f, path, delay) {
  const delivered = { count: 0 };
  f.intercept = async req => {
    if (req.path !== path) return undefined;
    const body = req.body === undefined ? undefined : JSON.stringify(req.body);
    const r = await fetch(req.url, { method: req.method, headers: req.headers, body });
    delivered.count += 1;
    await r.arrayBuffer();
    if (delay === undefined) return { throw: true };
    await sleep(delay);
    return { status: r.status, raw: '{}' };
  };
  return delivered;
}

test('a signUp whose last answer is lost returns the code as unconfirmed; signIn then unlocks this device', { timeout: 20000 }, async () => {
  const s = server();
  const storage = memoryStorage();
  const x = await createClient(gate.url, { fetch: s.fetch, storage, timeoutMs: 300 });
  const seen = watch(x);
  const mail = email();
  const lost = loseAnswers(s.fetch, '/gate/v1/signup/complete', 600);
  const up = await x.auth.signUp({ email: mail, password: PW });
  s.fetch.intercept = null;

  assert.equal(up.error?.code, 'unconfirmed');
  assert.match(up.error.message, /recovery code/);
  assert.match(up.error.message, /sign in/);
  assert.equal(typeof up.data?.recoveryCode, 'string', 'the code must be shown');
  assert.deepEqual(Object.keys(up.data), ['recoveryCode']);
  assert.ok(lost.count >= 2, 'the last step was sent again');
  assert.equal(x.auth.user, null, 'nobody is signed in');
  assert.deepEqual(seen, []);
  const kept = await record(storage);
  assert.ok(kept.devices[mail], 'the device factors were kept');
  assert.equal(kept.session, null);

  const inAgain = data(await x.auth.signIn({ email: mail, password: PW }));
  assert.equal(inAgain.status, 'signed_in', 'this device is enrolled: not new_device');
  assert.equal(inAgain.recoveryCode, undefined);
  s.owner = inAgain.user.id;
  const [written] = data(await x.from('notes').insert({ body: 'only I can read this' }));
  assert.equal(written.body, 'only I can read this');
  s.rows = [].concat(s.fetch.data().filter(c => c.method === 'POST').at(-1).body).map(r => ({ id: 'r1', owner: s.owner, ...r }));
  assert.notEqual(s.rows[0].body, 'only I can read this', 'the server got a cell');
  const [row] = data(await x.from('notes').select());
  assert.equal(row.body, 'only I can read this');
});

test('a claiming signIn whose last answer is lost returns the code as unconfirmed', { timeout: 20000 }, async () => {
  const s = server();
  const storage = memoryStorage();
  const x = await createClient(gate.url, { fetch: s.fetch, storage, timeoutMs: 300 });
  const mail = email();
  await gate.importUser(`u_lost_${Date.now()}`, mail);
  loseAnswers(s.fetch, '/gate/v1/signup/complete');
  const claim = await x.auth.signIn({ email: mail, password: 'an imported password' });
  s.fetch.intercept = null;
  assert.equal(claim.error?.code, 'unconfirmed');
  assert.deepEqual(Object.keys(claim.data), ['recoveryCode']);
  assert.equal(x.auth.user, null);
  assert.ok((await record(storage)).devices[mail]);
  const r = data(await x.auth.signIn({ email: mail, password: 'an imported password' }));
  assert.equal(r.status, 'signed_in');
  assert.equal(r.recoveryCode, undefined, 'the claim was finished the first time');
});

test('a signUp whose first answer is lost can be made again with the same password', async () => {
  const s = server();
  const x = await createClient(gate.url, { fetch: s.fetch });
  const mail = email();
  const lost = loseAnswers(s.fetch, '/gate/v1/signup');
  const first = await x.auth.signUp({ email: mail, password: PW });
  s.fetch.intercept = null;
  assert.equal(lost.count, 1);
  assert.equal(first.error?.code, 'network');
  assert.equal(first.data, null);

  assert.equal((await x.auth.signUp({ email: mail, password: 'some other long password' })).error?.code, 'email_taken');
  const again = data(await x.auth.signUp({ email: mail, password: PW }));
  assert.equal(typeof again.recoveryCode, 'string');
  assert.deepEqual(x.auth.user, again.user);
});

test('timeoutMs must be a whole number of milliseconds up to ten minutes', async () => {
  const s = server();
  for (const timeoutMs of [0, -1, 1.5, 600001, '300', NaN, Infinity, null]) {
    await assert.rejects(createClient(gate.url, { fetch: s.fetch, timeoutMs }), TypeError, String(timeoutMs));
    assert.throws(() => createServiceClient(gate.url, 'key', { fetch: s.fetch, timeoutMs }), TypeError);
  }
  await createClient(gate.url, { fetch: s.fetch, timeoutMs: 600000 });
});

test('a stored session that cannot be deleted before another sign-in is still ended at the gate', async () => {
  const s = server();
  const inner = memoryStorage();
  let broken = false;
  const storage = { get: k => inner.get(k), set: (k, v) => (broken ? Promise.reject(new Error('quota')) : inner.set(k, v)), delete: k => inner.delete(k) };
  const a = await createClient(gate.url, { fetch: s.fetch, storage, persistSession: true });
  data(await a.auth.signUp({ email: email(), password: PW }));
  const stored = `Bearer ${(await record(storage)).session.token}`;
  assert.equal(await accepted(stored), true);
  const b = await offlineStart(s, storage); // the stored session is not resumed here
  broken = true;
  const r = await b.auth.signUp({ email: email(), password: PW });
  assert.equal(r.error?.code, 'storage_failed');
  assert.equal(await accepted(stored), false, 'the stored session was ended at the gate');
});

test('a 401 for an earlier session, after a newer sign-in, changes nothing', async () => {
  let release;
  const held = new Promise(r => { release = r; });
  const f = cannedFetch(async req => {
    if (req.path === '/v1/rows/notes') {
      await held;
      return { status: 401, body: { error: 'unauthorized', message: 'sign in again: the session is not valid' } };
    }
    return { body: { rows: [] } };
  }, gate.url);
  const storage = memoryStorage();
  const db = await createClient(gate.url, { fetch: f, storage, persistSession: true });
  const seen = watch(db);
  const ua = data(await db.auth.signUp({ email: email(), password: PW })).user;
  const reading = db.from('notes').select().then(r => r); // a query starts when awaited
  await until(() => f.calls.some(c => c.path === '/v1/rows/notes'));
  const ub = data(await db.auth.signUp({ email: email(), password: PW })).user;
  release();
  const r = await reading;
  assert.deepEqual(r.error && { code: r.error.code, status: r.error.status }, { code: 'unauthorized', status: 401 });
  assert.deepEqual(db.auth.user, ub, 'the newer user stays signed in');
  assert.deepEqual(seen, [ua.id, null, ub.id], 'no onChange for the earlier session');
  assert.equal((await record(storage)).session.email, ub.email, 'the stored session is kept');
  assert.equal((await db.auth.pendingDevices()).error, null);
});

test('a session ended on the server signs out at once, without the query waiting on storage', async () => {
  const f = cannedFetch(req => {
    if (req.path === '/v1/rows/notes') return { status: 401, body: { error: 'unauthorized', message: 'sign in again: the session is not valid' } };
    return { body: { rows: [] } };
  }, gate.url);
  const inner = memoryStorage();
  let hang = false;
  const never = new Promise(() => {});
  // The account record (factors and session) never answers; the list of locked columns, which
  // every query reads first (SPEC §3.1), still does.
  const stuck = k => hang && k.endsWith('/account');
  const storage = {
    get: k => (stuck(k) ? never : inner.get(k)),
    set: (k, v) => (stuck(k) ? never : inner.set(k, v)),
    delete: k => (stuck(k) ? never : inner.delete(k)),
  };
  const db = await createClient(gate.url, { fetch: f, storage, persistSession: true });
  const seen = watch(db);
  const u = data(await db.auth.signUp({ email: email(), password: PW })).user;
  hang = true; // from here on, the account record never answers
  const r = await Promise.race([db.from('notes').select(), new Promise(res => setTimeout(() => res('waited on storage'), 2000))]);
  assert.notEqual(r, 'waited on storage');
  assert.deepEqual(r.error && { code: r.error.code, status: r.error.status }, { code: 'unauthorized', status: 401 });
  assert.equal(db.auth.user, null);
  assert.deepEqual(seen, [u.id, null]);
});
