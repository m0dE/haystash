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
