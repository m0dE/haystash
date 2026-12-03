// H2 (SPEC §3.1, "Tabs MUST NOT overwrite each other's knowledge"): two clients on one storage
// are two tabs of one browser profile. A tab that was opened before a column was locked must
// learn of the lock from the tab that saw it, before it sends anything; and it must never store
// an older state over a newer one. Run without Web Locks (Node 22 has none: read, merge, write
// and verify) and with them (a stand-in for `navigator.locks`).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClient, memoryStorage } from '../db.js';
import { cannedFetch, leaks, startGate } from './support.mjs';

const PW = 'a long enough password';

/** A stand-in for the Web Locks API: one exclusive lock per name, granted in order. */
function webLocks() {
  const queues = new Map();
  const locks = {
    requests: 0,
    request(name, fn) {
      locks.requests++;
      const run = (queues.get(name) ?? Promise.resolve()).then(() => fn({ name, mode: 'exclusive' }));
      queues.set(name, run.catch(() => {}));
      return run;
    },
  };
  return locks;
}

function useLocks(locks) {
  if (locks) Object.defineProperty(globalThis.navigator, 'locks', { value: locks, configurable: true });
  else delete globalThis.navigator.locks;
}

/** A data server answering with `header()` as its manifest version; it keeps what is posted. */
function dataServer(header) {
  const posted = [];
  const handler = req => {
    const headers = { 'x-haystash-manifest': header() };
    if (req.path === '/v1/rows/notes' && req.method === 'POST') { posted.push(req.body); return { status: 201, body: { rows: [] }, headers }; }
    if (req.path === '/v1/rows/notes') return { body: { rows: [] }, headers };
    return { status: 404, body: { error: 'not_found', message: 'no' }, headers };
  };
  return { handler, posted };
}

const stateOf = async (storage, gate) => JSON.parse(await storage.get(`haystash-db/v1/${gate.url}/manifest`));
const seenColumns = st => st.seen.map(s => s.slice(0, 2).join('.')).sort();

for (const [variant, makeLocks] of [['without Web Locks', null], ['with Web Locks', webLocks]]) {
  test(`h2 (${variant}): a stale tab shown the old manifest cannot store it over the newer state`, async () => {
    const locks = makeLocks?.();
    useLocks(locks);
    const gate = await startGate();
    try {
      await gate.advance([['notes', 'title', 'text', 'locked']]); // v1
      const storage = memoryStorage(); // one browser profile
      let header = '1';
      const { handler } = dataServer(() => header);
      const tabB = await createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage });
      await gate.advance([['notes', 'body', 'text', 'locked']]); // v2: body locked
      await createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage }); // tab A
      assert.equal((await stateOf(storage, gate)).version, 2);

      // The server serves the old v1 claim from now on, and nudges tab B to refresh.
      await gate.serve('rollback');
      header = '2';
      const r = await tabB.from('notes').select('*');
      assert.equal(r.error?.code, 'manifest_rollback', 'tab B learns of v2 from the stored state and refuses v1');
      const stored = await stateOf(storage, gate);
      assert.equal(stored.version, 2, 'the stored state is still v2');
      assert.deepEqual(seenColumns(stored), ['notes.body', 'notes.title']);

      // A tab opened later on this profile refuses v1 too.
      header = '1';
      await assert.rejects(createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage }), e => e.code === 'manifest_rollback');
      if (locks) assert.ok(locks.requests > 0, 'the Web Lock was used');
    } finally {
      await gate.stop();
      useLocks(null);
    }
  });

  test(`h2 (${variant}): a stale tab's write of a since-locked column never leaves the device readable`, async () => {
    const locks = makeLocks?.();
    useLocks(locks);
    const gate = await startGate();
    try {
      await gate.advance([['notes', 'title', 'text', 'locked']]); // v1
      const storage = memoryStorage();
      const { handler, posted } = dataServer(() => '1'); // the server never tells a tab of v2
      // Two tabs opened at v1, each signed in.
      const tabs = [];
      for (const email of ['b@x.test', 'c@x.test']) {
        const f = cannedFetch(handler, gate.url);
        const db = await createClient(gate.url, { fetch: f, storage });
        const me = (await db.auth.signUp({ email, password: PW })).data.user.id;
        tabs.push({ db, f, me });
      }
      await gate.advance([['notes', 'body', 'text', 'locked']]); // v2
      await createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage }); // tab A sees v2

      // An honest manifest: the stale tab fetches v2 before it sends, and encrypts body.
      const [b, c] = tabs;
      const w = await b.db.from('notes').insert({ owner: b.me, title: 't', body: 'PLAINTEXT-BODY-1' });
      assert.equal(w.error, null);
      assert.match(posted.at(-1).body, /^hs1\.k\.1\./, 'body went as a Device cell');

      // A server that serves the old v1 to the other stale tab: the write is refused, unsent.
      await gate.serve('rollback');
      const n = posted.length;
      const w2 = await c.db.from('notes').insert({ owner: c.me, title: 't', body: 'PLAINTEXT-BODY-2' });
      assert.equal(w2.error?.code, 'manifest_rollback');
      assert.equal(posted.length, n, 'nothing was sent');
      const all = tabs.flatMap(t => t.f.calls);
      assert.deepEqual(leaks(all, ['PLAINTEXT-BODY-1', 'PLAINTEXT-BODY-2']).map(x => `${x.method} ${x.path}`), []);
    } finally {
      await gate.stop();
      useLocks(null);
    }
  });

  test(`i1 / rule 7 (${variant}): two signed lists at one version: no readable body leaves the device, and no lasting mark`, async () => {
    const locks = makeLocks?.();
    useLocks(locks);
    const gate = await startGate();
    try {
      await gate.advance([['notes', 'a', 'text', 'locked']]); // v1
      const storage = memoryStorage();
      const { handler, posted } = dataServer(() => '2');
      // Tab B, with no history, is shown a gate-signed v2 that lists `a` as locking only.
      await gate.serve('backwards');
      const fB = cannedFetch(handler, gate.url);
      const tabB = await createClient(gate.url, { fetch: fB, storage });
      // The real v2 locks `body` too; tab A on the same profile is shown it.
      await gate.advance([['notes', 'body', 'text', 'locked']]);
      await gate.serve('good');
      const fA = cannedFetch(handler, gate.url);
      await assert.rejects(createClient(gate.url, { fetch: fA, storage }), e => e.code === 'manifest_equivocation');

      // Tab B learns of `body` from what tab A stored; shown its short list again, it refuses.
      await gate.serve('backwards');
      const r = await tabB.from('notes').insert({ title: 't', body: 'PLAINTEXT-BODY-EQUIV' });
      assert.match(r.error?.code ?? '', /^manifest_/, 'tab B stops');
      assert.equal(posted.length, 0, 'nothing was sent');
      assert.deepEqual(leaks([...fA.calls, ...fB.calls], ['PLAINTEXT-BODY-EQUIV']).map(x => `${x.method} ${x.path}`), []);

      // Rule 7 leaves no lasting mark: a fresh tab on this profile accepts the next version that
      // covers everything seen, and writes `body` locked.
      await gate.serve('good');
      await gate.advance([['notes', 'mood', 'text', 'locking']]); // v3
      const fC = cannedFetch(dataServer(() => '3').handler, gate.url);
      const tabC = await createClient(gate.url, { fetch: fC, storage });
      assert.equal(tabC.auth.user, null);
      assert.equal((await stateOf(storage, gate)).version, 3);
      assert.equal((await stateOf(storage, gate)).equivocated, undefined);
    } finally {
      await gate.stop();
      useLocks(null);
    }
  });
}

test('h2 (without Web Locks): a tab whose write is overwritten by another tab writes the merge again', async () => {
  useLocks(null);
  const gate = await startGate();
  try {
    await gate.advance([['notes', 'title', 'text', 'locked']]); // v1
    const { handler } = dataServer(() => '1');
    const key = `haystash-db/v1/${gate.url}/manifest`;
    // Another tab's view at v2, as it would write it.
    await gate.advance([['notes', 'body', 'text', 'locked']]); // v2
    const elsewhere = memoryStorage();
    await createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage: elsewhere });
    const v2 = await elsewhere.get(key);
    await gate.advance([['notes', 'mood', 'text', 'locking']]); // v3

    // This tab stores v3; right after its write, the other tab (which read before it) writes v2.
    const inner = memoryStorage();
    let interleaved = false;
    const storage = {
      get: k => inner.get(k),
      delete: k => inner.delete(k),
      async set(k, v) {
        await inner.set(k, v);
        if (k === key && !interleaved && JSON.parse(v).version === 3) {
          interleaved = true;
          await inner.set(k, v2);
        }
      },
    };
    await createClient(gate.url, { fetch: cannedFetch(handler, gate.url), storage });
    assert.ok(interleaved);
    const stored = JSON.parse(await inner.get(key));
    assert.equal(stored.version, 3, 'the merge was written again after the check');
    assert.deepEqual(seenColumns(stored), ['notes.body', 'notes.mood', 'notes.title']);
  } finally {
    await gate.stop();
  }
});
