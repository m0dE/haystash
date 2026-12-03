// The WebAssembly client in Node, against a real Key Gate (accounts and gate-signed manifests).
// The data API is canned by the injected fetch; full tests against the server come later.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, isLocked, memoryStorage } from '../db.js';
import { cannedFetch, startGate, until } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked'], ['notes', 'score', 'integer', 'locked']]);
});
after(() => gate?.stop());

/** A canned server that stores rows the way the real one would: id and owner added. */
function rowServer() {
  const s = { rows: [], owner: null, next: 1, version: () => '1', extra: () => null };
  s.fetch = cannedFetch(req => {
    const extra = s.extra(req);
    if (extra) return extra;
    const headers = { 'x-haystash-manifest': s.version() };
    if (req.path === '/v1/rows/notes' && req.method === 'POST') {
      const added = [].concat(req.body).map(r => ({ id: `r${s.next++}`, owner: s.owner, ...r }));
      s.rows.push(...added);
      return { status: 201, body: { rows: added }, headers };
    }
    if (req.path === '/v1/rows/notes' && req.method === 'GET') return { body: { rows: s.rows }, headers };
    return { status: 404, body: { error: 'not_found', message: 'no route' }, headers };
  }, gate.url);
  return s;
}

const email = (() => { let n = 0; return () => `user${++n}-${Date.now()}@x.test`; })();

test('lock then open rows with a gate-signed manifest', async () => {
  const s = rowServer();
  const db = await createClient(gate.url, { fetch: s.fetch, pinned: ['notes.body'] });
  const { user, recoveryCode } = await db.auth.signUp({ email: email(), password: PW, name: 'Ada' });
  assert.equal(typeof recoveryCode, 'string');
  s.owner = user.id;

  const ins = await db.from('notes').insert({ title: 'Monday', body: 'only I can read this', score: 7 });
  assert.equal(ins.error, null);
  assert.deepEqual(ins.data, [{ id: 'r1', owner: user.id, title: 'Monday', body: 'only I can read this', score: 7 }]);

  const sent = s.fetch.data().find(c => c.method === 'POST');
  assert.equal(sent.headers.authorization.startsWith('Bearer '), true);
  assert.equal(sent.headers['x-haystash-manifest'], '1');
  assert.equal(sent.body.title, 'Monday', 'unlocked columns go as they are');
  assert.ok(isLocked(sent.body.body) && sent.body.body.startsWith('hs1.k.1.'), 'body is a Device cell');
  assert.ok(isLocked(sent.body.score), 'score is a Device cell');
  assert.ok(!JSON.stringify(s.fetch.calls).includes('only I can read this'), 'the plaintext never left the device');

  const { data, error } = await db.from('notes').select('*').order('created_at', { ascending: false });
  assert.equal(error, null);
  assert.deepEqual(data, [{ id: 'r1', owner: user.id, title: 'Monday', body: 'only I can read this', score: 7 }]);

  // A value that is not a cell is an error for the read, never data.
  s.rows.push({ id: 'r9', owner: user.id, body: 'plaintext from somewhere' });
  const bad = await db.from('notes').select();
  assert.equal(bad.data, null);
  assert.equal(bad.error.code, 'bad_cell');
  assert.ok(!bad.error.message.includes('plaintext from somewhere'));
  s.rows.pop();

  // A value of the wrong type is refused before any request.
  const before = s.fetch.calls.length;
  assert.equal((await db.from('notes').insert({ score: 'seven' })).error.code, 'invalid_value');
  // Filters and ordering on a locked column fail here, before any request.
  for (const q of [db.from('notes').select().eq('body', 'x'), db.from('notes').select().order('score'), db.from('notes').update({ title: 't' }).eq('body', 'x')]) {
    const r = await q;
    assert.equal(r.data, null);
    assert.equal(r.error.code, 'locked_column');
  }
  assert.equal(s.fetch.calls.length, before);

  // Signed out, locked values cannot be written or read.
  await db.auth.signOut();
  assert.equal(db.auth.user, null);
  assert.equal((await db.from('notes').insert({ body: 'x' })).error.code, 'not_signed_in');
  assert.equal((await db.from('notes').select()).error.code, 'not_signed_in');
});

test('Waiting cells settle in the background; a failed settle does not fail the read', async () => {
  await gate.advance([['notes', 'mood', 'text', 'locking']]);
  const s = rowServer();
  s.version = () => '2';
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
  const db = await createClient(gate.url, { fetch: s.fetch });
  const { user } = await db.auth.signUp({ email: email(), password: PW });
  s.rows = [
    { id: 'w1', owner: user.id, title: 'a', mood: 'hs0."happy"' },
    { id: 'w2', owner: user.id, title: 'b', mood: null },
  ];
  const r = await db.from('notes').select();
  assert.equal(r.error, null);
  assert.deepEqual(r.data.map(x => x.mood), ['happy', null]);
  await until(() => settles.length === 1);
  const [req] = settles;
  assert.equal(req.method, 'POST');
  assert.equal(req.headers['x-haystash-manifest'], '2');
  assert.equal(req.headers.authorization.startsWith('Bearer '), true);
  assert.equal(req.body.length, 1);
  assert.equal(req.body[0].pk, 'w1');
  assert.ok(req.body[0].set.mood.startsWith('hs1.k.1.'), 'settled as a Device cell');
  assert.ok(!JSON.stringify(req.body).includes('happy'));

  // The settled cell reads back as the same value.
  s.rows = [{ id: 'w1', owner: user.id, mood: req.body[0].set.mood }];
  assert.deepEqual((await db.from('notes').select()).data, [{ id: 'w1', owner: user.id, mood: 'happy' }]);

  settleStatus = 500;
  s.rows = [{ id: 'w3', owner: user.id, mood: 'hs0."sad"' }];
  const again = await db.from('notes').select();
  assert.deepEqual(again, { data: [{ id: 'w3', owner: user.id, mood: 'sad' }], error: null });
  await until(() => settles.length === 2);
  assert.equal((await db.from('notes').select()).error, null, 'still fine after the failed settle');
  assert.equal(s.fetch.calls.filter(c => c.path === '/v1/schema').length, 1, 'the primary key is looked up once');
});

test('a newer manifest is fetched before a response is used; a stale write is re-locked and retried', async () => {
  const s = rowServer();
  let version = await gate.advance([['notes', 'tag', 'text', 'locked']]);
  s.version = () => String(version);
  const db = await createClient(gate.url, { fetch: s.fetch });
  const { user } = await db.auth.signUp({ email: email(), password: PW });
  s.owner = user.id;
  const manifests = () => s.fetch.calls.filter(c => c.path === '/v1/manifest').length;
  assert.equal(manifests(), 1);
  assert.equal((await db.from('notes').select().eq('title', 'x')).error, null);

  // The server locks notes.title. A response that says so makes the client catch up.
  version = await gate.advance([['notes', 'title', 'text', 'locked']]);
  assert.equal((await db.from('notes').select()).error, null);
  assert.equal(manifests(), 2);
  assert.equal((await db.from('notes').select().eq('title', 'x')).error.code, 'locked_column');

  // Locked again while this client is behind: the write goes out under the old manifest, the
  // server refuses it, and the client re-locks the row under the new one and retries once.
  version = await gate.advance([['notes', 'label', 'text', 'locked']]);
  const posts = () => s.fetch.data().filter(c => c.method === 'POST');
  const n = posts().length;
  let refused = false;
  s.extra = req => {
    if (req.method === 'POST' && req.body.label !== undefined && !isLocked(req.body.label) && !refused) {
      refused = true;
      return { status: 409, body: { error: 'manifest_stale', message: 'newer manifest' }, headers: { 'x-haystash-manifest': String(version) } };
    }
    return null;
  };
  s.version = () => String(version - 1); // the success response does not reveal it
  const r = await db.from('notes').insert({ label: 'private label' });
  assert.equal(r.error, null);
  assert.equal(r.data[0].label, 'private label');
  const [first, second] = posts().slice(n);
  assert.equal(first.body.label, 'private label', 'sent before the client knew');
  assert.equal(first.headers['x-haystash-manifest'], String(version - 1));
  assert.ok(isLocked(second.body.label), 're-locked before the retry');
  assert.equal(second.headers['x-haystash-manifest'], String(version));
});

test('new devices: recovery code, approval, imported users; storage survives a reload', async () => {
  const s = rowServer();
  const storageA = memoryStorage();
  const a = await createClient(gate.url, { fetch: s.fetch, storage: storageA });
  const seen = [];
  const off = a.auth.onChange(u => seen.push(u && u.email));
  const mail = email();
  const { user, recoveryCode } = await a.auth.signUp({ email: mail, password: PW, name: 'Ada' });
  assert.deepEqual(a.auth.user, user);
  assert.deepEqual(seen, [mail]);
  off();

  // The same storage after a reload: this device is still enrolled.
  const reloaded = await createClient(gate.url, { fetch: s.fetch, storage: storageA });
  const again = await reloaded.auth.signIn({ email: mail.toUpperCase(), password: PW });
  assert.equal(again.status, 'signed_in');
  assert.equal('recoveryCode' in again, false);
  assert.deepEqual(again.user, user);

  // Wrong password: a coded error that does not repeat the password.
  const wrong = await reloaded.auth.signIn({ email: mail, password: 'not the password' }).catch(e => e);
  assert.equal(wrong.name, 'HaystashError');
  assert.equal(wrong.code, 'invalid_credentials');
  assert.equal(wrong.status, 401);
  assert.ok(!String(wrong.message).includes('not the password'));

  // A new device with the recovery code.
  const b = await createClient(gate.url, { fetch: s.fetch });
  const nb = await b.auth.signIn({ email: mail, password: PW });
  assert.equal(nb.status, 'new_device');
  assert.equal(b.auth.user, null);
  const bad = await nb.recover('AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA').catch(e => e);
  assert.equal(bad.code, 'recovery_failed');
  assert.deepEqual(await nb.recover(recoveryCode), user);
  assert.deepEqual(b.auth.user, user);

  // A new device approved from a signed-in one.
  const c = await createClient(gate.url, { fetch: s.fetch });
  const nc = await c.auth.signIn({ email: mail, password: PW });
  const { code, done } = await nc.requestApproval();
  assert.equal(typeof code, 'string');
  const pending = await a.auth.pendingDevices();
  assert.equal(pending.length, 1);
  assert.deepEqual(Object.keys(pending[0]).sort(), ['created', 'id', 'name']);
  await a.auth.approveDevice(pending[0].id, code);
  assert.deepEqual(await done, user);
  assert.deepEqual(c.auth.user, user);

  // Both new devices read what the first one wrote.
  s.owner = user.id;
  await a.from('notes').insert({ body: 'shared across my devices' });
  for (const d of [b, c]) {
    assert.equal((await d.from('notes').select()).data[0].body, 'shared across my devices');
  }

  // A new recovery code needs the password.
  const refused = await a.auth.newRecoveryCode('wrong').catch(e => e);
  assert.equal(refused.code, 'invalid_credentials');
  const fresh = await a.auth.newRecoveryCode(PW);
  assert.ok(typeof fresh === 'string' && fresh !== recoveryCode, 'a different code');

  // The first sign-in of an imported user returns their recovery code.
  const oldMail = email();
  await gate.importUser(`u_old_${Date.now()}`, oldMail);
  const d = await createClient(gate.url, { fetch: s.fetch });
  const imported = await d.auth.signIn({ email: oldMail, password: 'an imported password' });
  assert.equal(imported.status, 'signed_in');
  assert.equal(typeof imported.recoveryCode, 'string');
});
