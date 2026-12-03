// L5 (SPEC §3.1, §11): a device refuses a manifest with a bad signature, another project, a
// lower version, a missing column, a missing pin or a column moved back to an earlier (or an
// unknown) state, each with its own error code, and then refuses every further call. The manifests come from a real Key Gate; the bad ones are what a
// compromised server could send.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { cannedFetch, startGate } from './support.mjs';

let gate;
before(async () => {
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked'], ['notes', 'title', 'text', 'locked']]);
  await gate.advance([['notes', 'extra', 'text', 'locking']]);
});
after(() => gate?.stop());

/** Data requests are answered with no rows; once `ahead` is set, with a header naming a newer
 * manifest, so the client fetches the one the gate now serves. */
let ahead = false;
const server = () => cannedFetch(() => ({ body: { rows: [] }, headers: { 'x-haystash-manifest': ahead ? '99' : '0' } }), gate.url);
async function serve(mode) {
  await gate.serve(mode);
  ahead = mode !== 'good';
}

/** After a refusal: every call returns the same error, and nothing is sent. */
async function refusesEverything(db, f, code) {
  const sent = f.calls.length;
  for (const q of [
    db.from('notes').select(),
    db.from('other').select().eq('id', 1),
    db.from('notes').insert({ title: 'x' }),
    db.from('notes').update({ title: 'x' }).eq('id', 1),
    db.from('notes').delete().eq('id', 1),
  ]) {
    const r = await q;
    assert.equal(r.data, null);
    assert.equal(r.error.code, code);
  }
  for (const call of [
    () => db.auth.signIn({ email: 'a@x.test', password: 'a long enough password' }),
    () => db.auth.signUp({ email: 'a@x.test', password: 'a long enough password' }),
    () => db.auth.resume(),
  ]) {
    const r = await call();
    assert.equal(r.data, null);
    assert.equal(r.error.code, code);
  }
  assert.equal(f.calls.length, sent, 'nothing was sent after the refusal');
}

test('l5_client_refuses_bad_manifests', async () => {
  const codes = new Set();
  const modes = [
    ['bad_signature', 'manifest_bad_signature'],
    ['gate_key_changed', 'manifest_gate_key_changed'],
    ['wrong_project', 'manifest_wrong_project'],
    ['rollback', 'manifest_rollback'],
    ['downgrade', 'manifest_downgrade'],
    ['malformed', 'manifest_malformed'],
    ['backwards', 'manifest_state_backwards'],
    ['unknown_state', 'manifest_state_backwards'],
    ['garbage', 'manifest_malformed'],
  ];
  for (const [mode, code] of modes) {
    await serve('good');
    const storage = memoryStorage();
    const f = server();
    const db = await createClient(gate.url, { fetch: f, storage, persistSession: true });
    assert.equal((await db.from('notes').select()).error, null, `${mode}: works before`);

    await serve(mode);
    const r = await db.from('notes').select();
    assert.equal(r.data, null);
    assert.equal(r.error.code, code, `${mode}: ${r.error.message}`);
    assert.equal(r.error.status, 0);
    codes.add(code);
    await refusesEverything(db, f, code);

    // Still refused after the server goes back to a good manifest: the app must reload.
    await serve('good');
    assert.equal((await db.from('notes').select()).error.code, code);

    // A reload with this device's storage refuses the bad manifest at start.
    await serve(mode);
    await assert.rejects(createClient(gate.url, { fetch: server(), storage }), e => e.name === 'HaystashError' && e.code === code);
  }
  await serve('good');

  // Pins: refuse to start unless the pinned columns are listed and not dropped.
  const f = server();
  await assert.rejects(createClient(gate.url, { fetch: f, pinned: ['notes.body', 'notes.secret'] }), e => e.code === 'manifest_pin_missing');
  const pinned = await createClient(gate.url, { fetch: f, pinned: ['notes.body', 'notes.title'] });
  await gate.advance([['notes', 'title', 'text', 'dropped']]);
  ahead = true;
  const r = await pinned.from('notes').select();
  assert.equal(r.error.code, 'manifest_pin_missing');
  codes.add(r.error.code);
  await refusesEverything(pinned, f, 'manifest_pin_missing');

  // A pinned gate key is trusted over the one the server offers.
  await assert.rejects(createClient(gate.url, { fetch: server(), gateKey: 'a-key-the-app-pinned' }), e => e.code === 'manifest_gate_key_changed');

  assert.equal(codes.size, 8, 'a distinct code for each rule');
});
