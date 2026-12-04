// The Keeper (SPEC §8, §13), as far as this package checks it: the `keeper` option and the
// calls without it. The Keeper flow itself (a real Keeper, id tokens, recovery) is covered in
// Rust (crates/sdk/tests/account.rs, crates/db-wasm/tests/client.rs).

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { startGate } from './support.mjs';

const PW = 'a long enough password';
let gate;
before(async () => { gate = await startGate(); });
after(() => gate?.stop());

const email = (() => { let n = 0; return () => `keeper${++n}-${Date.now()}@x.test`; })();

function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

test('a bad keeper url is refused at createClient', async () => {
  for (const url of ['http://keeper.example', 'ftp://keeper.example', 'not a url', 'https://keeper.example/?a=1',
    'https://keeper.example/#x', 'https://user:pw@keeper.example', 'http://192.168.1.2:7500', undefined, 7]) {
    await assert.rejects(createClient(gate.url, { storage: memoryStorage(), keeper: { url } }), TypeError, String(url));
  }
  await assert.rejects(createClient(gate.url, { storage: memoryStorage(), keeper: 'https://keeper.example' }), TypeError);
  await assert.rejects(createClient(gate.url, { storage: memoryStorage(), passkeys: { rpId: 5 } }), TypeError);
  for (const url of ['https://keeper.example', 'https://keeper.example/base/', 'http://localhost:7500', 'http://127.0.0.1:7500']) {
    await createClient(gate.url, { storage: memoryStorage(), keeper: { url } });
  }
});

test('without the keeper option, keeper calls are keeper_unconfigured', async () => {
  const db = await createClient(gate.url, { storage: memoryStorage() });
  await assert.rejects(db.auth.keeperNonce(), e => e.code === 'keeper_unconfigured');
  assert.equal((await db.auth.setKeeper({ idToken: 'a.b.c' })).error.code, 'not_signed_in');
  const who = email();
  data(await db.auth.signUp({ email: who, password: PW }));
  assert.equal((await db.auth.setKeeper({ idToken: 'a.b.c' })).error.code, 'keeper_unconfigured');

  const b = await createClient(gate.url, { storage: memoryStorage() });
  const r = data(await b.auth.signIn({ email: who, password: PW }));
  assert.equal(r.status, 'new_device');
  assert.equal(r.hasKeeper, false);
  assert.equal((await r.useKeeper({ idToken: 'a.b.c' })).error.code, 'keeper_unconfigured');
  await assert.rejects(r.useKeeper({}), TypeError);
  await assert.rejects(db.auth.setKeeper({}), TypeError);
});

test('keeperNonce gives a fresh nonce; a platform with the Keeper off answers keeper_off and no token is sent', async () => {
  const sent = [];
  const fetch = (url, init) => { sent.push(url); return globalThis.fetch(url, init); };
  const db = await createClient(gate.url, { storage: memoryStorage(), fetch, keeper: { url: 'http://127.0.0.1:9' } });
  const n1 = await db.auth.keeperNonce();
  assert.match(n1, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(await db.auth.keeperNonce(), n1);
  data(await db.auth.signUp({ email: email(), password: PW }));
  assert.equal((await db.auth.setKeeper({ idToken: 'a.b.c' })).error.code, 'keeper_off');
  assert.equal((await db.auth.removeKeeper()).error.code, 'keeper_off');
  assert.ok(!sent.some(u => u.startsWith('http://127.0.0.1:9/')), 'nothing went to the Keeper');
});

test('a new-device sign-in asks about the Keeper wrap only with the keeper option', async () => {
  const who = email();
  const first = await createClient(gate.url, { storage: memoryStorage() });
  data(await first.auth.signUp({ email: who, password: PW }));
  for (const keeper of [undefined, { url: 'http://127.0.0.1:9' }]) {
    const paths = [];
    const fetch = (url, init) => { paths.push(new URL(url).pathname); return globalThis.fetch(url, init); };
    const db = await createClient(gate.url, { storage: memoryStorage(), fetch, keeper });
    const r = data(await db.auth.signIn({ email: who, password: PW }));
    assert.equal(r.status, 'new_device');
    assert.equal(r.hasKeeper, false);
    assert.ok(paths.includes('/gate/v1/passkeys'));
    assert.equal(paths.includes('/gate/v1/keeper'), keeper !== undefined, String(keeper?.url));
  }
});
