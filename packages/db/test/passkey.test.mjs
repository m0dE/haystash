// Passkeys (SPEC §7 item 18, §8) against a real haystash-db server (see server.mjs), with a fake
// authenticator in place of `navigator.credentials`: it makes discoverable credentials, honours
// `excludeCredentials` and `allowCredentials`, and answers the PRF extension with a value it
// derives from (credential id, salt), as a real one does.

import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { startServer } from './server.mjs';

const PW = 'a long enough password';

let srv;
before(async () => {
  srv = await startServer({ ratePerSec: 10000 });
  const r = await srv.admin('POST', '/admin/tables', {
    name: 'pk_notes',
    access: 'owner',
    columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }],
  });
  assert.equal(r.status, 201, r.text);
});
after(() => srv?.stop());

let n = 0;
const email = tag => `${tag}-${++n}-${Date.now()}@pk.test`;

function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

const b64url = bytes => Buffer.from(bytes).toString('base64url');

/**
 * A fake authenticator with (or without) PRF. `cancel` makes every prompt fail as a person
 * dismissing it would. `outputs` collects every PRF output it gave, as hex. `rotate()` makes it
 * answer differently from then on; `answer` is `'ok'`, `'missing'` (no PRF result) or
 * `'short'` (16 bytes). `watch()`, if set, is called at each prompt and its value recorded.
 */
function authenticator({ prf = true } = {}) {
  let secret = randomBytes(32);
  const held = new Set();
  const a = {
    cancel: false,
    calls: [],
    outputs: [],
    answer: 'ok',
    watch: undefined,
    rotate() { secret = randomBytes(32); },
    async create({ publicKey }) {
      a.calls.push({ op: 'create', publicKey, seen: a.watch?.() });
      if (a.cancel) throw new DOMException('the person cancelled', 'NotAllowedError');
      if ((publicKey.excludeCredentials ?? []).some(c => held.has(b64url(c.id)))) {
        throw new DOMException('already registered', 'InvalidStateError');
      }
      const id = b64url(randomBytes(16));
      held.add(id);
      return { id, type: 'public-key', getClientExtensionResults: () => (prf ? { prf: { enabled: true } } : {}) };
    },
    async get({ publicKey }) {
      a.calls.push({ op: 'get', publicKey, seen: a.watch?.() });
      if (a.cancel) throw new DOMException('the person cancelled', 'NotAllowedError');
      const id = (publicKey.allowCredentials ?? []).map(c => b64url(c.id)).find(i => held.has(i));
      if (!id) throw new DOMException('no such passkey here', 'NotAllowedError');
      const salt = publicKey.extensions?.prf?.eval?.first;
      if (!prf || !salt || a.answer === 'missing') return { id, type: 'public-key', getClientExtensionResults: () => ({}) };
      const full = createHmac('sha256', secret).update(id).update(Buffer.from(salt)).digest();
      const out = a.answer === 'short' ? full.subarray(0, 16) : full;
      a.outputs.push(out.toString('hex'));
      const first = out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
      return { id, type: 'public-key', getClientExtensionResults: () => ({ prf: { results: { first } } }) };
    },
  };
  return a;
}

/** A Map-backed storage whose every value can be searched. */
function openStorage() {
  const m = new Map();
  return {
    values: () => [...m.values()].join('\n'),
    async get(k) { return m.has(k) ? m.get(k) : null; },
    async set(k, v) { m.set(k, String(v)); },
    async delete(k) { m.delete(k); },
  };
}

/** A `fetch` that records every request's URL, headers and body. */
function recordingFetch() {
  const sent = [];
  const f = async (url, init = {}) => {
    const body = typeof init.body === 'string' ? init.body : init.body ? new TextDecoder().decode(init.body) : '';
    sent.push(`${url}\n${JSON.stringify(init.headers ?? {})}\n${body}`);
    return fetch(url, init);
  };
  f.text = () => sent.join('\n');
  f.count = () => sent.length;
  return f;
}

/** Every spelling of a PRF output (hex) a request or storage could hold it in. */
const spellings = hex => {
  const b = Buffer.from(hex, 'hex');
  return [hex, hex.toUpperCase(), b.toString('base64'), b.toString('base64url'), b.toString('base64').replace(/=+$/, '')];
};

test('first device adds a passkey; a second client recovers with usePasskey and reads a locked value', async () => {
  const auth = authenticator();
  const [fetchA, storageA] = [recordingFetch(), openStorage()];
  const a = await createClient(srv.url, { storage: storageA, fetch: fetchA, credentials: auth, passkeys: { rpId: 'app.example', rpName: 'Example' } });
  assert.equal(await a.auth.passkeys.supported(), true);
  const who = email('pk');
  const { user } = data(await a.auth.signUp({ email: who, password: PW }));
  const [row] = data(await a.from('pk_notes').insert({ title: 'Monday', body: 'only I can read this' }));

  // No request between the click and either prompt (§8).
  const before = fetchA.count();
  auth.watch = () => fetchA.count();
  const { id } = data(await a.auth.addPasskey({ name: 'Ada’s phone' }));
  const [create, check] = auth.calls;
  assert.deepEqual([create.seen, check.seen], [before, before]);
  assert.equal(create.op, 'create');
  assert.deepEqual(create.publicKey.rp, { id: 'app.example', name: 'Example' });
  assert.equal(new TextDecoder().decode(create.publicKey.user.id), user.id, 'WebAuthn user id = the user id');
  assert.equal(create.publicKey.user.name, who, 'the chooser tells accounts apart by email');
  assert.equal(create.publicKey.user.displayName, 'Ada’s phone');
  assert.equal(create.publicKey.authenticatorSelection.residentKey, 'required');
  assert.equal(create.publicKey.authenticatorSelection.userVerification, 'required');
  assert.deepEqual(create.publicKey.extensions, { prf: {} });
  assert.deepEqual(create.publicKey.excludeCredentials, []);
  assert.equal(create.publicKey.challenge.length, 32);
  // Asked once more, for that passkey only, at the fixed salt.
  assert.equal(check.op, 'get');
  assert.deepEqual(check.publicKey.allowCredentials.map(c => b64url(c.id)), [id]);
  assert.equal(check.publicKey.userVerification, 'required');
  assert.equal(check.publicKey.rpId, 'app.example');
  const salt = Buffer.from(check.publicKey.extensions.prf.eval.first);
  assert.equal(salt.length, 32);
  assert.notDeepEqual(Buffer.from(check.publicKey.challenge), Buffer.from(create.publicKey.challenge));

  const [fetchB, storageB] = [recordingFetch(), openStorage()];
  const b = await createClient(srv.url, { storage: storageB, fetch: fetchB, credentials: auth, passkeys: { rpId: 'app.example' } });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  assert.equal(r.status, 'new_device');
  assert.equal(r.hasPasskey, true);
  assert.equal(r.hasKeeper, false, 'no keeper option');
  const beforeUse = fetchB.count();
  auth.watch = () => fetchB.count();
  assert.deepEqual(data(await r.usePasskey()), { user });
  const use = auth.calls.at(-1);
  assert.equal(use.seen, beforeUse, 'no request before the prompt');
  assert.deepEqual(use.publicKey.allowCredentials.map(c => b64url(c.id)), [id]);
  assert.deepEqual(Buffer.from(use.publicKey.extensions.prf.eval.first), salt, 'the same fixed salt');
  assert.deepEqual(b.auth.user, user);
  const [read] = data(await b.from('pk_notes').select('*').eq('id', row.id));
  assert.equal(read.body, 'only I can read this');

  const [listed] = data(await b.auth.listPasskeys());
  assert.equal(listed.id, id);
  assert.equal(listed.name, 'Ada’s phone');
  assert.equal(typeof listed.created, 'number');
  assert.equal(typeof listed.lastUsed, 'number', 'the recovery used it');

  // The PRF output was never sent or stored, by either device.
  assert.equal(auth.outputs.length, 2);
  const seen = fetchA.text() + fetchB.text() + storageA.values() + storageB.values();
  for (const out of auth.outputs) {
    for (const s of spellings(out)) assert.ok(!seen.includes(s), 'a PRF output left the device');
  }
});

test('cancel → passkey_cancelled', async () => {
  const auth = authenticator();
  const a = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const who = email('cancel');
  data(await a.auth.signUp({ email: who, password: PW }));
  auth.cancel = true;
  assert.equal((await a.auth.addPasskey({ name: 'phone' })).error.code, 'passkey_cancelled');
  assert.deepEqual(data(await a.auth.listPasskeys()), []);
  auth.cancel = false;
  data(await a.auth.addPasskey({ name: 'phone' }));

  const b = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  auth.cancel = true;
  assert.equal((await r.usePasskey()).error.code, 'passkey_cancelled');
  assert.equal(b.auth.user, null);
  auth.cancel = false;
  data(await r.usePasskey());
});

test('no PRF → passkey_unsupported and nothing recorded', async () => {
  const auth = authenticator({ prf: false });
  const a = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  data(await a.auth.signUp({ email: email('noprf'), password: PW }));
  const r = await a.auth.addPasskey({ name: 'old key' });
  assert.equal(r.error.code, 'passkey_unsupported');
  assert.deepEqual(data(await a.auth.listPasskeys()), [], 'nothing recorded');
});

test('without credentials (plain Node) → passkey_unsupported', async () => {
  const a = await createClient(srv.url, { storage: memoryStorage() });
  assert.equal(await a.auth.passkeys.supported(), false);
  assert.equal((await a.auth.addPasskey({ name: 'phone' })).error.code, 'not_signed_in');
  assert.equal((await a.auth.listPasskeys()).error.code, 'not_signed_in');
  assert.equal((await a.auth.removePasskey('abc')).error.code, 'not_signed_in');
  data(await a.auth.signUp({ email: email('plain'), password: PW }));
  assert.equal((await a.auth.addPasskey({ name: 'phone' })).error.code, 'passkey_unsupported');
  await assert.rejects(a.auth.addPasskey({}), TypeError);

  // The account has a passkey (added on a device that can), but this device cannot use one.
  const withPasskey = await createClient(srv.url, { storage: memoryStorage(), credentials: authenticator() });
  const who = email('plain');
  data(await withPasskey.auth.signUp({ email: who, password: PW }));
  data(await withPasskey.auth.addPasskey({ name: 'phone' }));
  const b = await createClient(srv.url, { storage: memoryStorage() });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  assert.equal(r.status, 'new_device');
  assert.equal(r.hasPasskey, true);
  assert.equal((await r.usePasskey()).error.code, 'passkey_unsupported');
  assert.equal(b.auth.user, null);
});

test('listPasskeys / removePasskey', async () => {
  const auth = authenticator();
  const a = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const who = email('list');
  data(await a.auth.signUp({ email: who, password: PW }));
  assert.deepEqual(data(await a.auth.listPasskeys()), []);
  const { id } = data(await a.auth.addPasskey({ name: 'phone' }));
  // The same authenticator again: the existing passkey is excluded, so it refuses.
  assert.equal((await a.auth.addPasskey({ name: 'phone again' })).error.code, 'passkey_exists');
  const listed = data(await a.auth.listPasskeys());
  assert.deepEqual(listed.map(k => [k.id, k.name, k.lastUsed]), [[id, 'phone', null]]);
  assert.deepEqual(Object.keys(listed[0]).sort(), ['created', 'id', 'lastUsed', 'name']);

  // A new device of an account without passkeys: no_passkey, and no prompt is shown.
  const other = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const otherEmail = email('none');
  data(await other.auth.signUp({ email: otherEmail, password: PW }));
  const c = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const prompts = auth.calls.length;
  const r = data(await c.auth.signIn({ email: otherEmail, password: PW }));
  assert.equal(r.hasPasskey, false);
  assert.equal((await r.usePasskey()).error.code, 'no_passkey');
  assert.equal(auth.calls.length, prompts);

  assert.equal(data(await a.auth.removePasskey(id)), null);
  assert.deepEqual(data(await a.auth.listPasskeys()), []);
  assert.equal((await a.auth.removePasskey(id)).error.code, 'no_passkey');
  await assert.rejects(a.auth.removePasskey(), TypeError);
});

test('a passkey that answers differently → passkey_failed; the recovery code still works', async () => {
  const auth = authenticator();
  const a = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const who = email('rotated');
  const { recoveryCode } = data(await a.auth.signUp({ email: who, password: PW }));
  data(await a.auth.addPasskey({ name: 'phone' }));
  auth.rotate();
  const b = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  assert.equal((await r.usePasskey()).error.code, 'passkey_failed');
  assert.equal(b.auth.user, null, 'nothing enrolled');
  assert.equal(data(await r.recover(recoveryCode)).user.id, a.auth.user.id);
});

test('usePasskey with a missing or short PRF output → passkey_unsupported', async () => {
  const auth = authenticator();
  const a = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const who = email('short');
  data(await a.auth.signUp({ email: who, password: PW }));
  data(await a.auth.addPasskey({ name: 'phone' }));
  const b = await createClient(srv.url, { storage: memoryStorage(), credentials: auth });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  for (const answer of ['missing', 'short']) {
    auth.answer = answer;
    assert.equal((await r.usePasskey()).error.code, 'passkey_unsupported', answer);
    assert.equal(b.auth.user, null);
  }
  auth.answer = 'ok';
  data(await r.usePasskey());
});
