// M1 and L2 (SPEC §8, "A server's word alone never deletes a device's factors"): a server that
// says this device is revoked, or names another user for it, must not make the device forget its
// factors; they are replaced only once recovery or approval completes. Recovery stores the new
// factors under the email the person typed, never one the server sent.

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

const email = (() => { let n = 0; return tag => `${tag}${++n}-${Date.now()}@x.test`; })();
const data = r => { assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`); return r.data; };
const record = async storage => JSON.parse(await storage.get(`haystash-db/v1/${gate.url}/account`));
/** Factors compared without ever printing them (they are secrets, even in a test). */
const same = (a, b) => a !== undefined && JSON.stringify(a) === JSON.stringify(b);
const rows = () => cannedFetch(() => ({ body: { rows: [] } }), gate.url);

/** The Key Gate, called directly (what the server in front of it can do). */
async function asGate(req) {
  const r = await fetch(gate.url + req.path, {
    method: req.method,
    headers: { 'content-type': 'application/json', ...(req.headers.authorization ? { authorization: req.headers.authorization } : {}) },
    body: req.body === undefined ? undefined : JSON.stringify(req.body),
  });
  return { status: r.status, body: await r.json() };
}

test('m1_a_device_revoked_answer_keeps_the_factors_until_recovery_completes', async () => {
  const storage = memoryStorage();
  const mail = email('m1r');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  const { recoveryCode } = data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const factors = (await record(storage)).devices[mail];
  assert.ok(factors);

  // The server answers this device's unlock with "revoked"; the gate never said so.
  const f = rows();
  f.intercept = async req => req.path === '/gate/v1/unlock'
    ? { status: 403, body: { error: 'unlock refused: device revoked', code: 'device_revoked' } }
    : null;
  const b = await createClient(gate.url, { fetch: f, storage });
  const nd = data(await b.auth.signIn({ email: mail, password: PW }));
  assert.equal(nd.status, 'new_device');
  let kept = await record(storage);
  assert.ok(same(kept.devices[mail], factors), 'the factors are kept');
  assert.equal(kept.refused?.[mail], true, 'and marked refused');

  // The server's word was false: an honest sign-in still opens with the kept factors.
  f.intercept = null;
  assert.equal(data(await b.auth.signIn({ email: mail, password: PW })).status, 'signed_in');
  kept = await record(storage);
  assert.ok(same(kept.devices[mail], factors));
  assert.equal(kept.refused?.[mail], undefined, 'the mark is cleared');
  data(await b.auth.signOut());

  // Refused again; only a completed recovery replaces them.
  f.intercept = async req => req.path === '/gate/v1/unlock'
    ? { status: 403, body: { error: 'unlock refused: device revoked', code: 'device_revoked' } }
    : null;
  const again = data(await b.auth.signIn({ email: mail, password: PW }));
  assert.ok((await again.recover('AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA')).error, 'a wrong code is refused');
  assert.ok(same((await record(storage)).devices[mail], factors), 'a failed recovery replaces nothing');
  data(await again.recover(recoveryCode));
  kept = await record(storage);
  assert.ok(kept.devices[mail] && kept.devices[mail].device_id !== factors.device_id, 'recovery enrolled this device again');
  assert.equal(kept.refused?.[mail], undefined);
});

test('m1_a_login_naming_another_user_keeps_the_factors', async () => {
  const storage = memoryStorage();
  const mail = email('m1u');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const factors = (await record(storage)).devices[mail];

  const f = rows();
  f.intercept = async req => {
    if (req.path !== '/gate/v1/login') return null;
    const real = await asGate(req);
    return { status: real.status, body: { ...real.body, user_id: 'u_someone_else' } };
  };
  const b = await createClient(gate.url, { fetch: f, storage });
  assert.equal(data(await b.auth.signIn({ email: mail, password: PW })).status, 'new_device');
  const kept = await record(storage);
  assert.ok(same(kept.devices[mail], factors), 'the factors are kept');
  assert.equal(kept.refused?.[mail], true);

  f.intercept = null;
  assert.equal(data(await b.auth.signIn({ email: mail, password: PW })).status, 'signed_in');
});

test('l2_recovery_stores_the_factors_under_the_email_typed', async () => {
  const storage = memoryStorage(); // one browser, two accounts
  const x = email('l2x');
  const first = await createClient(gate.url, { fetch: rows(), storage });
  data(await first.auth.signUp({ email: x, password: PW }));
  data(await first.auth.signOut());
  const xFactors = (await record(storage)).devices[x];

  const y = email('l2y');
  const elsewhere = await createClient(gate.url, { fetch: rows(), storage: memoryStorage() });
  const { recoveryCode } = data(await elsewhere.auth.signUp({ email: y, password: PW }));

  // The server says the account being recovered is X's.
  const f = rows();
  f.intercept = async req => {
    if (req.path !== '/gate/v1/me') return null;
    const real = await asGate(req);
    return { status: real.status, body: { ...real.body, email: x } };
  };
  const b = await createClient(gate.url, { fetch: f, storage });
  const nd = data(await b.auth.signIn({ email: y, password: PW }));
  const { user } = data(await nd.recover(recoveryCode));
  assert.equal(user.email, y);
  const kept = await record(storage);
  assert.ok(same(kept.devices[x], xFactors), 'X\'s factors are untouched');
  assert.ok(kept.devices[y], 'the new factors are stored under the email typed');
});

// Review fix-d I2: a forged `claim_required` (a sign-up-shaped answer) must not replace the
// stored factors: it is refused, and the stored record is left byte for byte as it was. Also
// when it comes on the sign-in that follows a forged "revoked".
test('i2_a_forged_claim_leaves_the_stored_record_untouched', async () => {
  const storage = memoryStorage();
  const mail = email('i2');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const key = `haystash-db/v1/${gate.url}/account`;
  const before = await storage.get(key);

  const b64 = Buffer.alloc(32, 3).toString('base64url');
  const forged = { user_id: 'u_FAKEFAKEFAKE', device_id: 'd_FAKEFAKEFAKE', session: 'fake-session', device_gate_secret: b64, recovery_gate_secret: b64 };
  for (const revokedFirst of [false, true]) {
    const f = rows();
    f.intercept = async req => {
      if (req.path === '/gate/v1/unlock' && revokedFirst) return { status: 403, body: { error: 'unlock refused: device revoked', code: 'device_revoked' } };
      if (req.path === '/gate/v1/login' && (!revokedFirst || f.logins++ > 0)) return { body: { claim_required: true } };
      if (req.path === '/gate/v1/signup') return { body: forged };
      if (req.path === '/gate/v1/signup/complete') return { body: {} };
      return null;
    };
    f.logins = 0;
    const b = await createClient(gate.url, { fetch: f, storage });
    const r = await b.auth.signIn({ email: mail, password: PW });
    assert.equal(r.error?.code, 'claim_refused', `revoked first: ${revokedFirst}`);
    assert.equal(b.auth.user, null);
    assert.ok(!f.calls.some(c => c.path === '/gate/v1/signup'), 'nothing was signed up');
    const after = await storage.get(key);
    assert.ok(after === before, 'the stored record is byte-identical');
  }
  // The honest server still signs this device in with them.
  const c = await createClient(gate.url, { fetch: rows(), storage });
  assert.equal(data(await c.auth.signIn({ email: mail, password: PW })).status, 'signed_in');
});

// An explicit signUp for an email whose factors this device already holds (the account was
// deleted and made again, or a development server was reset) stores its new factors as the
// current ones and sets the old ones aside; the next sign-in needs no recovery, and a sign-in
// to the old account (the server names the old user id) uses the old factors (SPEC §8).
test('an explicit sign-up over held factors keeps the old ones, and both accounts sign in', async () => {
  const storage = memoryStorage();
  const key = `haystash-db/v1/${gate.url}/account`;
  // Factors this device kept for `mail` from the old account (planted: an account signed up
  // as `other`, standing in for the old account under `mail`).
  const mail = email('again');
  const other = email('old');
  const first = await createClient(gate.url, { fetch: rows(), storage });
  data(await first.auth.signUp({ email: other, password: PW }));
  data(await first.auth.signOut());
  const planted = JSON.parse(await storage.get(key));
  const old = planted.devices[other];
  planted.devices[mail] = old;
  await storage.set(key, JSON.stringify(planted));

  const db = await createClient(gate.url, { fetch: rows(), storage });
  data(await db.auth.signUp({ email: mail, password: PW }));
  let rec = JSON.parse(await storage.get(key));
  const fresh = rec.devices[mail];
  assert.ok(fresh && !same(fresh, old), 'the new factors are current');
  assert.ok(rec.kept?.[mail]?.some(k => same(k, old)), 'the old ones are kept aside');
  data(await db.auth.signOut());

  const enrolments = f => f.calls.filter(c => c.method === 'POST' && ['/gate/v1/signup', '/gate/v1/devices', '/gate/v1/recover'].includes(c.path)).length;
  const f = rows();
  const again = await createClient(gate.url, { fetch: f, storage });
  assert.equal(data(await again.auth.signIn({ email: mail, password: PW })).status, 'signed_in', 'the new account, no recovery');
  data(await again.auth.signOut());

  // The server names the old account's user id for this email: the old factors open it.
  const g = rows();
  g.intercept = async req => req.path === '/gate/v1/login' ? asGate({ ...req, body: { ...req.body, email: other } }) : null;
  const oldAgain = await createClient(gate.url, { fetch: g, storage });
  const r = data(await oldAgain.auth.signIn({ email: mail, password: PW }));
  assert.equal(r.status, 'signed_in', 'the old account, no recovery');
  assert.equal(oldAgain.auth.user.id, old.user_id);
  data(await oldAgain.auth.signOut());
  rec = JSON.parse(await storage.get(key));
  assert.ok(rec.kept?.[mail]?.some(k => same(k, fresh)), 'the new account\'s factors are kept aside in turn');
  assert.equal(data(await (await createClient(gate.url, { fetch: rows(), storage })).auth.signIn({ email: mail, password: PW })).status, 'signed_in');
  assert.equal(enrolments(f) + enrolments(g), 0, 'nothing was enrolled again');
});

// A forged sign-up answer (the person pressed "Sign up" with an email this device holds) that
// reuses the held device id, twice: the old factors stay kept and still sign in.
test('a forged sign-up reusing the device id leaves the old factors retrievable', async () => {
  const storage = memoryStorage();
  const key = `haystash-db/v1/${gate.url}/account`;
  const mail = email('forged');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  const { user } = data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const old = JSON.parse(await storage.get(key)).devices[mail];

  const b64 = Buffer.alloc(32, 3).toString('base64url');
  for (const [n, deviceId] of [[1, old.device_id], [2, 'd_FAKEFAKEFAKE']]) {
    const f = rows();
    f.intercept = async req => {
      if (req.path === '/gate/v1/signup') return { body: { user_id: `u_FAKE${n}`, device_id: deviceId, session: `fake-session-${n}`, device_gate_secret: b64, recovery_gate_secret: b64 } };
      if (req.path === '/gate/v1/signup/complete') return { body: {} };
      if (req.path === '/gate/v1/logout') return { body: {} };
      return null;
    };
    const db = await createClient(gate.url, { fetch: f, storage });
    await db.auth.signUp({ email: mail, password: PW });
    db.auth.signOut();
    const rec = JSON.parse(await storage.get(key));
    assert.ok(rec.kept?.[mail]?.some(k => same(k, old)), `after forged sign-up ${n}: the old factors are kept`);
  }
  const c = await createClient(gate.url, { fetch: rows(), storage });
  const r = data(await c.auth.signIn({ email: mail, password: PW }));
  assert.equal(r.status, 'signed_in', 'the honest server: the old factors sign in');
  assert.equal(c.auth.user.id, user.id);
});

// A forged sign-up answer that echoes a user id this device already holds factors for is
// refused before anything is stored; the genuine account still signs in.
test('a forged sign-up naming a held user id is refused and stores nothing', async () => {
  const storage = memoryStorage();
  const key = `haystash-db/v1/${gate.url}/account`;
  const mail = email('echo');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  const { user } = data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const before = await storage.get(key);

  const b64 = Buffer.alloc(32, 3).toString('base64url');
  const f = rows();
  f.intercept = async req => {
    if (req.path === '/gate/v1/signup') return { body: { user_id: user.id, device_id: 'd_FAKEFAKEFAKE', session: 'fake-session', device_gate_secret: b64, recovery_gate_secret: b64 } };
    if (req.path === '/gate/v1/signup/complete') return { body: {} };
    return null;
  };
  const b = await createClient(gate.url, { fetch: f, storage });
  const r = await b.auth.signUp({ email: mail, password: PW });
  assert.equal(r.error?.code, 'sign_up_refused');
  assert.equal(b.auth.user, null);
  assert.ok(!f.calls.some(c => c.path === '/gate/v1/signup/complete'), 'the sign-up was not finished');
  assert.ok((await storage.get(key)) === before, 'the stored records are byte-identical');

  const c = await createClient(gate.url, { fetch: rows(), storage });
  assert.equal(data(await c.auth.signIn({ email: mail, password: PW })).status, 'signed_in', 'no recovery needed');
});

// Two records kept for one user id: the gate refuses the first, so the second is tried, and the
// refused one is not deleted.
test('every record kept for the named user is tried until one unlocks', async () => {
  const storage = memoryStorage();
  const key = `haystash-db/v1/${gate.url}/account`;
  const mail = email('two');
  const a = await createClient(gate.url, { fetch: rows(), storage });
  const { recoveryCode } = data(await a.auth.signUp({ email: mail, password: PW }));
  data(await a.auth.signOut());
  const elsewhere = memoryStorage();
  const other = await createClient(gate.url, { fetch: rows(), storage: elsewhere });
  data(await data(await other.auth.signIn({ email: mail, password: PW })).recover(recoveryCode));
  const second = JSON.parse(await elsewhere.get(key)).devices[mail];
  const rec = JSON.parse(await storage.get(key));
  const first = rec.devices[mail];
  rec.kept = { [mail]: [second] };
  await storage.set(key, JSON.stringify(rec));

  const f = rows();
  let refused = 0;
  f.intercept = async req => {
    if (req.path === '/gate/v1/unlock' && refused++ === 0) return { status: 403, body: { error: 'unlock refused: device revoked', code: 'device_revoked' } };
    return null;
  };
  const b = await createClient(gate.url, { fetch: f, storage });
  assert.equal(data(await b.auth.signIn({ email: mail, password: PW })).status, 'signed_in');
  const unlocks = f.calls.filter(c => c.path === '/gate/v1/unlock').map(c => c.body.device_id);
  assert.deepEqual(unlocks, [first.device_id, second.device_id], 'current first, then the kept one');
  const after = JSON.parse(await storage.get(key));
  assert.ok(same(after.devices[mail], second), 'the one that unlocked is current');
  assert.ok(after.kept[mail].some(k => same(k, first)), 'the refused one is not deleted');
});
