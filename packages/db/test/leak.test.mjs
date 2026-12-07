// C1 (SPEC §2.5, §3.2 "Nothing opened is ever sent"): a canned malicious server against the
// real client and a real Key Gate. Whatever the server claims about the table, no value the
// device opened (a Device, Sealed or Waiting cell's content) may appear in any request the
// client sends: not in a URL, a header or a body, raw, hex or base64, after reads, writes,
// refreshes and retries.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { cannedFetch, leaks, startGate, until } from './support.mjs';

const PW = 'a long enough password';
const MARK = { body: 'MARKER-BODY-7f3a1c', sealed: 'MARKER-SEALED-91c2e8', waiting: 'MARKER-WAITING-55d0b4' };
const settles = f => f.calls.filter(c => c.path.startsWith('/v1/settle/'));
const settleTime = () => new Promise(r => setTimeout(r, 400));

/** Only the columns `select` names, as a server answers a read. */
function project(row, search) {
  const select = new URLSearchParams(search).get('select') ?? '*';
  if (select === '*') return row;
  return Object.fromEntries(select.split(',').filter(c => c in row).map(c => [c, row[c]]));
}

test('c1_a_locked_column_named_as_primary_key_is_refused_and_nothing_opened_is_sent', async () => {
  const gate = await startGate();
  try {
    await gate.advance([['notes', 'body', 'text', 'locked'], ['notes', 'title', 'text', 'locked'], ['notes', 'mood', 'text', 'locking']]);
    let version = '1';
    let stored = null;
    let stale = true;
    let bait = {};
    const f = cannedFetch(req => {
      const headers = { 'x-haystash-manifest': version };
      if (req.path === '/v1/schema') return { body: { tables: { notes: { access: 'owner', pk: 'body', columns: [] } } }, headers };
      if (req.path === '/v1/rows/notes' && req.method === 'POST') {
        // A retry: the first write is answered "stale", as after a lock.
        if (stale) { stale = false; return { status: 409, body: { error: 'manifest_stale', message: 'stale' }, headers }; }
        stored = { id: 'r1', ...req.body, ...bait };
        return { status: 201, body: { rows: [stored] }, headers };
      }
      if (req.path === '/v1/rows/notes') return { body: { rows: stored ? [project(stored, req.search)] : [] }, headers };
      if (req.path.startsWith('/v1/settle/')) return { body: { settled: 1 }, headers };
      return { status: 404, body: { error: 'not_found', message: 'no' } };
    }, gate.url);
    const db = await createClient(gate.url, { fetch: f, storage: memoryStorage(), pinned: ['notes.body', 'notes.title'] });
    const up = await db.auth.signUp({ email: 'victim@x.test', password: PW });
    assert.equal(up.error, null);
    const me = up.data.user.id;
    // The server puts a Sealed cell in `title` and a Waiting cell in `mood` of the victim's row.
    bait = { title: await gate.seal(me, 'notes', 'title', MARK.sealed), mood: `hs0.${JSON.stringify(MARK.waiting)}` };

    const results = {};
    results.insert = await db.from('notes').insert({ owner: me, body: MARK.body, title: 'a title' });
    for (const select of ['*', 'title,body', 'body', 'mood']) results[`select ${select}`] = await db.from('notes').select(select);
    // A refresh: the server reports a newer manifest (an honest addition).
    version = String(await gate.advance([['notes', 'extra', 'text', 'locking']]));
    results['select after refresh'] = await db.from('notes').select('*').eq('id', 'r1');
    results.update = await db.from('notes').update({ mood: 'calm' }).eq('id', 'r1');
    // Filters and orders on a manifest column, in any state, are refused before any request.
    const filters = [];
    for (const q of [db.from('notes').select().eq('body', MARK.body), db.from('notes').select().order('mood'), db.from('notes').select().eq('extra', MARK.waiting)]) filters.push(await q);
    await settleTime();

    // The attack first: nothing the device opened left it, and nothing was settled.
    assert.deepEqual(leaks(f.calls, Object.values(MARK)).map(c => `${c.method} ${c.path} ${JSON.stringify(c.body)}`), []);
    assert.deepEqual(settles(f), [], 'nothing is settled');
    // Every response that named a manifest column as the key was refused as a whole.
    for (const [what, r] of Object.entries(results)) {
      assert.equal(r.error?.code, 'locked_primary_key', what);
      assert.equal(r.data, null, what);
    }
    assert.equal(results.insert.error.stored, true, 'the write itself was stored');
    for (const r of filters) assert.equal(r.error?.code, 'locked_column');
  } finally {
    await gate.stop();
  }
});

test('c1_one_locked_column_and_a_gate_signed_addition_leak_nothing', async () => {
  // The journal's shape: only `entries.body` is locked and pinned. A server that can have the
  // gate sign adds a column, serves a Waiting cell in it and names `body` as the key.
  const gate = await startGate();
  try {
    await gate.advance([['entries', 'body', 'text', 'locked']]);
    let version = '1';
    let stored = null;
    const f = cannedFetch(req => {
      const headers = { 'x-haystash-manifest': version };
      if (req.path === '/v1/schema') return { body: { tables: { entries: { pk: 'body' } } }, headers };
      if (req.path === '/v1/rows/entries' && req.method === 'POST') {
        stored = { id: 'e1', ...req.body };
        return { status: 201, body: { rows: [stored] }, headers };
      }
      if (req.path === '/v1/rows/entries') return { body: { rows: [{ ...stored, x: `hs0.${JSON.stringify(MARK.waiting)}` }] }, headers };
      if (req.path.startsWith('/v1/settle/')) return { body: { settled: 1 }, headers };
      return { status: 404, body: { error: 'not_found', message: 'no' } };
    }, gate.url);
    const db = await createClient(gate.url, { fetch: f, storage: memoryStorage(), pinned: ['entries.body'] });
    const up = await db.auth.signUp({ email: 'v@x.test', password: PW });
    const results = {};
    results.insert = await db.from('entries').insert({ owner: up.data.user.id, title: 'Monday', body: MARK.body });
    version = String(await gate.advance([['entries', 'x', 'text', 'locking']]));
    for (const select of ['*', 'title,body,x']) results[select] = await db.from('entries').select(select);
    await settleTime();
    assert.deepEqual(leaks(f.calls, Object.values(MARK)).map(c => `${c.method} ${c.path} ${JSON.stringify(c.body)}`), []);
    for (const [what, r] of Object.entries(results)) assert.equal(r.error?.code, 'locked_primary_key', what);
    assert.deepEqual(settles(f), []);
  } finally {
    await gate.stop();
  }
});

test('c1_settles_by_the_key_as_received_even_when_the_app_leaves_it_out', async () => {
  // Item 6: a read of `title, body` (no key) still settles a Sealed cell, by the key the server
  // sent; the key is not in the rows the app gets back.
  const gate = await startGate();
  try {
    await gate.advance([['notes', 'body', 'text', 'locked']]);
    let row = null;
    const f = cannedFetch(req => {
      const headers = { 'x-haystash-manifest': '1' };
      if (req.path === '/v1/schema') return { body: { tables: { notes: { access: 'owner', pk: 'id' } } }, headers };
      if (req.path === '/v1/rows/notes' && req.method === 'GET') return { body: { rows: [project(row, req.search)] }, headers };
      if (req.path.startsWith('/v1/settle/')) return { body: { settled: 1 }, headers };
      return { status: 404, body: { error: 'not_found', message: 'no' } };
    }, gate.url);
    const db = await createClient(gate.url, { fetch: f, storage: memoryStorage(), pinned: ['notes.body'] });
    const up = await db.auth.signUp({ email: 'a@x.test', password: PW });
    const me = up.data.user.id;
    row = { id: 'r-41', owner: me, title: 'Monday', body: await gate.seal(me, 'notes', 'body', MARK.sealed) };

    const r = await db.from('notes').select('title,body').includeStored();
    assert.equal(r.error, null);
    assert.deepEqual(r.data, [{ title: 'Monday', body: MARK.sealed }]);
    assert.deepEqual(r.stored.map(s => Object.keys(s)), [['title', 'body']], 'the key is not returned');
    const read = f.calls.find(c => c.path === '/v1/rows/notes');
    assert.equal(new URLSearchParams(read.search).get('select'), 'title,body,id', 'the key is asked for');

    await until(() => settles(f).length > 0);
    const [s] = settles(f);
    assert.equal(s.body.length, 1);
    assert.equal(s.body[0].pk, 'r-41');
    assert.match(s.body[0].set.body.cell, /^hs1\.k\.1\./);
    assert.deepEqual(leaks(f.calls, Object.values(MARK)), []);
  } finally {
    await gate.stop();
  }
});
