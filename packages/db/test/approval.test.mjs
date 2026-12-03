// C2 and H1 (SPEC §8, "The approval code is made on the new device and half of it is a
// secret"): the security review's two attacks on device approval, against the real client and
// a real Key Gate, with a malicious server rewriting what the new device sends and receives.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { createClient, memoryStorage } from '../db.js';
import { cannedFetch, startGate } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked']]);
});
after(() => gate?.stop());

/** A data server that stores rows as sent, shared by every device of a test. */
function rowServer() {
  const rows = [];
  return req => {
    const headers = { 'x-haystash-manifest': '1' };
    if (req.path === '/v1/rows/notes' && req.method === 'POST') { rows.push(req.body); return { status: 201, body: { rows: [req.body] }, headers }; }
    if (req.path === '/v1/rows/notes') return { body: { rows }, headers };
    return { status: 404, body: { error: 'not_found', message: 'no' }, headers };
  };
}

const device = (data, name, f = cannedFetch(data, gate.url)) =>
  createClient(gate.url, { fetch: f, storage: memoryStorage(), pinned: ['notes.body'], deviceName: name });

/** The Key Gate, called directly with `auth` (what a server holding a session can do). */
async function asGate(req, auth) {
  const r = await fetch(gate.url + req.path, {
    method: req.method,
    headers: { 'content-type': 'application/json', ...(auth ? { authorization: auth } : {}) },
    body: req.body === undefined ? undefined : JSON.stringify(req.body),
  });
  return { status: r.status, body: await r.json() };
}

test('c2_the_new_device_shows_its_own_code_and_the_attacker_device_is_not_approved', async () => {
  const data = rowServer();
  const email = 'victim-c2@x.test';
  const A = await device(data, 'Laptop');
  const up = await A.auth.signUp({ email, password: PW });
  await A.from('notes').insert({ owner: up.data.user.id, body: 'VICTIM-SECRET' });

  // The attacker's device C (the server saw the password) asks for approval.
  const C = await device(data, 'Chrome on Linux');
  const cReq = await (await C.auth.signIn({ email, password: PW })).data.requestApproval();
  const cPending = (await A.auth.pendingDevices()).data[0];

  // 1. The server answers the victim's new device B with C's request: id and code.
  const fB = cannedFetch(data, gate.url);
  let swap = 'both';
  fB.intercept = async req => {
    if (req.method !== 'POST' || req.path !== '/gate/v1/pending') return null;
    if (swap === 'both') return { body: { id: cPending.id, code: cReq.data.code.slice(0, 19) } };
    // 2. C's id, but B's own code as the gate computed it from B's keys.
    const real = await asGate(req, req.headers.authorization);
    return { body: { id: cPending.id, code: real.body.code } };
  };
  const B = await device(data, 'Chrome on Linux', fB);
  const bIn = await B.auth.signIn({ email, password: PW });
  const refused = await bIn.data.requestApproval();
  assert.equal(refused.data, null, 'a request whose code is not this device\'s is refused');
  assert.equal(refused.error.code, 'approval_failed');

  swap = 'id';
  const bReq = await bIn.data.requestApproval();
  assert.equal(bReq.error, null);
  assert.match(bReq.data.code, /^([0-9A-Z]{4}-){5}[0-9A-Z]{4}$/, 'six groups of four');
  assert.notEqual(bReq.data.code.slice(0, 19), cReq.data.code.slice(0, 19));

  // The person, on A, approves the request the server shows them (C's) with the code B shows:
  // refused.
  const r = await A.auth.approveDevice(cPending.id, bReq.data.code);
  assert.equal(r.error?.code, 'approval_failed', 'the codes do not match');
  C.auth.signOut();
  const cDone = await cReq.data.done;
  assert.equal(cDone.data, null, 'the attacker device was never enrolled');
  B.auth.signOut();
});

test('h1_a_root_the_server_routes_through_another_account_does_not_open', async () => {
  const data = rowServer();
  const V = await device(data, 'Laptop');
  const victim = (await V.auth.signUp({ email: 'victim-h1@x.test', password: PW })).data.user;
  // The attacker's own account M.
  let mSession = null;
  const fM = cannedFetch(data, gate.url);
  fM.intercept = async req => { if (req.headers.authorization) mSession = req.headers.authorization; return null; };
  const M = await device(data, 'Attacker', fM);
  await M.auth.signUp({ email: 'mallory-h1@x.test', password: PW });
  await M.auth.pendingDevices(); // the server now holds M's session

  // The server relays the victim's new device B's request under M's account, and fakes the
  // enrolment that follows.
  const fB = cannedFetch(data, gate.url);
  fB.intercept = async req => {
    if (req.path === '/gate/v1/pending' && req.method === 'POST') return asGate(req, mSession);
    if (req.path.startsWith('/gate/v1/pending/') && req.method === 'GET') return asGate(req, mSession);
    if (req.path === '/gate/v1/devices' && req.method === 'POST') return { body: { device_id: 'd_fake', gate_secret: randomBytes(32).toString('base64url') } };
    if (/^\/gate\/v1\/devices\/.*\/wrap$/.test(req.path)) return { body: {} };
    return null;
  };
  const B = await device(data, 'Chrome on Linux', fB);
  const bIn = await B.auth.signIn({ email: 'victim-h1@x.test', password: PW });
  const bReq = await bIn.data.requestApproval();
  assert.equal(bReq.error, null);

  // M approves. It knows only the first part of the code (from the keys); the secret part is on
  // the victim's screen. Here it is even handed the whole code: the user id is bound in too.
  const pend = (await M.auth.pendingDevices()).data;
  assert.equal(pend.length, 1);
  assert.equal((await M.auth.approveDevice(pend[0].id, bReq.data.code)).error, null);
  const done = await bReq.data.done;
  assert.equal(done.data, null, 'B is not enrolled with the attacker\'s root');
  assert.equal(done.error.code, 'approval_abandoned');
  assert.equal(B.auth.user, null);

  // Nothing B could write is readable by M: B cannot write at all.
  const w = await B.from('notes').insert({ owner: victim.id, body: 'WRITTEN-ON-NEW-DEVICE' });
  assert.equal(w.error.code, 'not_signed_in');
});
