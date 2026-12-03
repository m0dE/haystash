// @haystash/db against a real haystash-db server (its own database, data directory and port;
// see server.mjs). Every test checks what the database actually holds through the admin API
// (`GET /admin/tables/{t}/rows`), not only what the client returns.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, createServiceClient, isLocked, memoryStorage } from '../db.js';
import { startServer } from './server.mjs';

const PW = 'a long enough password';
/** bcrypt (cost 4) of IMPORTED_PW, as another system would have stored it. */
const IMPORTED_HASH = '$2b$04$vZtATkZEmxM6xJEuqJMz0.SFZ9L1rzM4ezPZZONDfWdQNVlTNlcu2';
const IMPORTED_PW = 'the imported password';

let srv;
before(async () => {
  // Every request here comes from one address, faster than the default per-address limits
  // allow (§6): this server's limit is raised so that no test ever sees a 429. The limits as
  // shipped are tested on a server of their own, at the end.
  srv = await startServer({ ratePerSec: 10000 });
  await table('entries', [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }]);
});
after(() => srv?.stop());

let n = 0;
const email = tag => `${tag}-${++n}-${Date.now()}@it.test`;
const marker = tag => `${tag} marker ${Math.random().toString(36).slice(2)}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));

function data(r) {
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  return r.data;
}

async function admin(method, path, body, status) {
  const r = await srv.admin(method, path, body);
  if (status !== undefined) assert.equal(r.status, status, `${method} ${path}: ${r.text}`);
  return r.body;
}

const table = (name, columns) => admin('POST', '/admin/tables', { name, access: 'owner', columns }, 201);

/** What the database holds for `name`, as the admin API reads it, and the raw response text. */
async function stored(name) {
  const r = await srv.admin('GET', `/admin/tables/${name}/rows?limit=200`);
  assert.equal(r.status, 200, r.text);
  return { rows: r.body.rows, text: r.text };
}

const storedRow = async (name, id) => (await stored(name)).rows.find(r => r.id === id);

/** Wait until `check()` resolves truthy, or fail with `what` after `ms`. */
async function until(check, what, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) assert.fail(`timed out waiting: ${what}`);
    await sleep(100);
  }
}

const client = (opts = {}) => createClient(srv.url, { storage: memoryStorage(), ...opts });

async function signedUp(opts) {
  const db = await client(opts);
  const up = data(await db.auth.signUp({ email: email('user'), password: PW }));
  assert.equal(typeof up.recoveryCode, 'string');
  return { db, ...up };
}

test('a locked value reads back as plaintext and is stored as a Device cell', async () => {
  const { db, user } = await signedUp({ pinned: ['entries.body'] });
  const secret = marker('first');
  const [row] = data(await db.from('entries').insert({ title: 'Monday', body: secret }));
  assert.equal(row.body, secret);
  assert.equal(row.owner, user.id);

  const [read] = data(await db.from('entries').select('*').eq('id', row.id));
  assert.equal(read.body, secret);
  assert.equal(read.title, 'Monday');

  const { rows, text } = await stored('entries');
  const held = rows.find(r => r.id === row.id);
  assert.match(held.body, /^hs1\.k\.1\.[A-Za-z0-9_-]+$/);
  assert.equal(held.title, 'Monday', 'an open column is stored as it is');
  assert.ok(!text.includes(secret), 'the plaintext appears nowhere in what the database holds');
});

test('a second device needs approval; approved by code it reads the same rows', async () => {
  const { db: a, user } = await signedUp();
  const secret = marker('approval');
  const [row] = data(await a.from('entries').insert({ title: 'Two devices', body: secret }));

  const b = await client();
  const nd = data(await b.auth.signIn({ email: user.email, password: PW }));
  assert.equal(nd.status, 'new_device');
  assert.equal(b.auth.user, null, 'not signed in before approval');
  const { code, done } = data(await nd.requestApproval());
  assert.equal(typeof code, 'string');

  const pending = data(await a.auth.pendingDevices());
  assert.equal(pending.length, 1);
  assert.equal((await a.auth.approveDevice(pending[0].id, wrongCode(code))).error?.code, 'approval_failed', 'a wrong code is refused');
  data(await a.auth.approveDevice(pending[0].id, code));
  assert.deepEqual(data(await done), { user });
  assert.deepEqual(b.auth.user, user);

  const [read] = data(await b.from('entries').select().eq('id', row.id));
  assert.equal(read.body, secret);
  assert.ok(!(await stored('entries')).text.includes(secret));
});

/** A code of the same shape that is not `code`. */
const wrongCode = code => code.replace(/^./, c => (c === 'A' ? 'B' : 'A'));

test('a new device enrolled with the recovery code reads the same rows', async () => {
  const { db: a, user, recoveryCode } = await signedUp();
  const secret = marker('recovery');
  const [row] = data(await a.from('entries').insert({ title: 'Lost phone', body: secret }));

  const c = await client();
  const nd = data(await c.auth.signIn({ email: user.email, password: PW }));
  assert.equal(nd.status, 'new_device');
  assert.deepEqual(data(await nd.recover(recoveryCode)), { user });
  assert.deepEqual(c.auth.user, user);
  const [read] = data(await c.from('entries').select().eq('id', row.id));
  assert.equal(read.body, secret);
  assert.match((await storedRow('entries', row.id)).body, /^hs1\.k\./);
});

test('a user cannot read or change another user\'s rows through the client', async () => {
  const { db: a, user: ua } = await signedUp();
  const secret = marker('mine');
  const [row] = data(await a.from('entries').insert({ title: 'Private', body: secret }));
  const before = await storedRow('entries', row.id);
  const { db: b } = await signedUp();

  assert.deepEqual(data(await b.from('entries').select().eq('id', row.id)), [], 'invisible');
  assert.ok(!data(await b.from('entries').select()).some(r => r.id === row.id));
  assert.deepEqual(data(await b.from('entries').update({ title: 'Changed', body: 'overwritten' }).eq('id', row.id)), []);
  assert.deepEqual(data(await b.from('entries').delete().eq('id', row.id)), []);
  const planted = await b.from('entries').insert({ owner: ua.id, title: 'Planted', body: 'planted' });
  assert.notEqual(planted.error, null, 'a row for another owner is refused');

  assert.deepEqual(await storedRow('entries', row.id), before, 'the row is unchanged');
  assert.ok(!(await stored('entries')).rows.some(r => r.title === 'Planted'));
  assert.equal(data(await a.from('entries').select().eq('id', row.id))[0].body, secret);
});

test('filtering or ordering on a locked column is refused, by the client and by the server', async () => {
  const { db } = await signedUp();
  let requests = 0;
  const counting = await client({ fetch: (u, i) => { requests += 1; return fetch(u, i); } });
  data(await counting.auth.signUp({ email: email('filter'), password: PW }));
  const sent = requests;
  for (const q of [counting.from('entries').select().eq('body', 'x'), counting.from('entries').select().order('body')]) {
    const r = await q;
    assert.equal(r.error?.code, 'locked_column');
    assert.equal(r.error.status, 0, 'refused on the device');
  }
  assert.equal(requests, sent, 'no request was made');
  assert.equal((await db.from('entries').update({ title: 'x' }).eq('body', 'x')).error?.code, 'locked_column');

  const svc = createServiceClient(srv.url, srv.serviceKey);
  for (const q of [svc.from('entries').select().eq('body', 'x'), svc.from('entries').select().order('body')]) {
    const r = await q;
    assert.equal(r.error?.code, 'locked_column');
    assert.equal(r.error.status, 400, 'refused by the server');
  }
});

test('the service client sees cells and can write only null to a locked column', async () => {
  const { db, user } = await signedUp();
  const secret = marker('service');
  const [row] = data(await db.from('entries').insert({ title: 'Backend', body: secret }));
  const svc = createServiceClient(srv.url, srv.serviceKey);

  const [seen] = data(await svc.from('entries').select().eq('id', row.id));
  assert.ok(isLocked(seen.body));
  assert.equal(seen.body, (await storedRow('entries', row.id)).body, 'exactly the stored cell');
  assert.equal(seen.title, 'Backend');

  const refused = await svc.from('entries').insert({ owner: user.id, title: 'From backend', body: 'readable' });
  assert.equal(refused.error?.code, 'locked_column');
  assert.equal(refused.error.status, 403);
  const changed = await svc.from('entries').update({ body: 'readable' }).eq('id', row.id);
  assert.equal(changed.error?.code, 'locked_column');
  assert.ok(!(await stored('entries')).text.includes('readable'));

  data(await svc.from('entries').update({ body: null }).eq('id', row.id));
  assert.equal((await storedRow('entries', row.id)).body, null);
  const [inserted] = data(await svc.from('entries').insert({ owner: user.id, title: 'From backend', body: null }));
  assert.equal((await storedRow('entries', inserted.id)).body, null);
  assert.equal(data(await db.from('entries').select().eq('id', row.id))[0].body, null, 'the owner reads null');
});

test('persistSession: a new client on the same storage resumes against the real server', async () => {
  const storage = memoryStorage();
  const first = await client({ storage, persistSession: true });
  const { user } = data(await first.auth.signUp({ email: email('resume'), password: PW }));
  const secret = marker('resume');
  const [row] = data(await first.from('entries').insert({ title: 'Reload', body: secret }));

  const again = await client({ storage, persistSession: true });
  assert.deepEqual(again.auth.user, user, 'signed in with no password');
  assert.equal(data(await again.from('entries').select().eq('id', row.id))[0].body, secret);

  data(await again.auth.signOut());
  const third = await client({ storage, persistSession: true });
  assert.equal(third.auth.user, null, 'signOut deleted the stored session');
  assert.match((await storedRow('entries', row.id)).body, /^hs1\.k\./);
});

test('revoked_session_surfaces_signed_out', async t => {
  await t.test('a user signed out or suspended by the admin gets 401 at once, and a reload is signed out', async () => {
    for (const action of ['signout', 'suspend']) {
      const storage = memoryStorage();
      const db = await client({ storage, persistSession: true });
      const { user } = data(await db.auth.signUp({ email: email(action), password: PW }));
      data(await db.from('entries').insert({ title: 'Before', body: marker(action) }));
      await admin('POST', `/gate/admin/users/${user.id}/${action}`, undefined, 200);

      // A write discovers the first, a read the second; either way the client signs out.
      const started = Date.now();
      const r = action === 'signout'
        ? await db.from('entries').insert({ title: 'After', body: 'after' })
        : await db.from('entries').select();
      assert.equal(r.error?.code, 'unauthorized', action);
      assert.equal(r.error.status, 401);
      assert.ok(Date.now() - started < 5000, 'no hang');
      assert.equal(db.auth.user, null, `${action}: signed out`);
      const write = await db.from('entries').insert({ title: 'After', body: 'after' });
      assert.equal(write.error?.code, 'not_signed_in', 'a locked value is not sent once signed out');
      assert.ok(!(await stored('entries')).rows.some(r => r.owner === user.id && r.title === 'After'));

      const reloaded = await client({ storage, persistSession: true });
      assert.equal(reloaded.auth.user, null, `${action}: the stored session was refused`);
      assert.equal(data(await reloaded.auth.resume()), null, `${action}: and deleted`);
    }
  });

  await t.test('after a 401 the client itself reports signed out, from /v1 or the Key Gate', async () => {
    for (const via of ['read', 'pendingDevices']) {
      const storage = memoryStorage();
      const db = await client({ storage, persistSession: true });
      const seen = [];
      db.auth.onChange(u => seen.push(u?.id ?? null));
      const { user } = data(await db.auth.signUp({ email: email('live'), password: PW }));
      await admin('POST', `/gate/admin/users/${user.id}/signout`, undefined, 200);
      const r = via === 'read' ? await db.from('entries').select() : await db.auth.pendingDevices();
      assert.deepEqual(r.error && { code: r.error.code, status: r.error.status }, { code: 'unauthorized', status: 401 }, via);
      assert.equal(db.auth.user, null, via);
      assert.deepEqual(seen, [user.id, null], `${via}: onChange(null) once`);
      assert.equal((await db.from('entries').insert({ body: 'after' })).error?.code, 'not_signed_in', `${via}: nothing more is sent as the user`);
      assert.deepEqual(seen, [user.id, null]);
      const reloaded = await client({ storage, persistSession: true });
      assert.equal(data(await reloaded.auth.resume()), null, `${via}: the stored session was deleted`);
    }
  });

  await t.test('revoking the device ends its live session; other devices stay signed in', async () => {
    const db = await client();
    const { user, recoveryCode } = data(await db.auth.signUp({ email: email('revoke'), password: PW }));
    const other = await client();
    data(await data(await other.auth.signIn({ email: user.email, password: PW })).recover(recoveryCode));
    const { devices } = await admin('GET', `/gate/admin/users/${user.id}`, undefined, 200);
    assert.equal(devices.length, 2);
    await admin('POST', `/gate/admin/devices/${devices[0].id}/revoke`, undefined, 200);
    const r = await db.from('entries').select();
    assert.equal(r.error?.status, 401);
    assert.equal(r.error.code, 'unauthorized');
    assert.equal(db.auth.user, null);
    assert.deepEqual(other.auth.user, user, 'the other device is untouched');
    data(await other.from('entries').select());
  });

  await t.test('a revoked device cannot resume', async () => {
    const storage = memoryStorage();
    const db = await client({ storage, persistSession: true });
    const { user } = data(await db.auth.signUp({ email: email('revoked'), password: PW }));
    const { devices } = await admin('GET', `/gate/admin/users/${user.id}`, undefined, 200);
    await admin('POST', `/gate/admin/devices/${devices[0].id}/revoke`, undefined, 200);
    const reloaded = await client({ storage, persistSession: true });
    assert.equal(reloaded.auth.user, null);
    assert.equal(data(await reloaded.auth.resume()), null, 'the stored session was deleted');
  });

  await t.test('a revoked device can be enrolled again', async () => {
    const storage = memoryStorage();
    const db = await client({ storage });
    const { user, recoveryCode } = data(await db.auth.signUp({ email: email('again'), password: PW }));
    const { devices } = await admin('GET', `/gate/admin/users/${user.id}`, undefined, 200);
    await admin('POST', `/gate/admin/devices/${devices[0].id}/revoke`, undefined, 200);
    const fresh = await client({ storage });
    const nd = data(await fresh.auth.signIn({ email: user.email, password: PW }));
    assert.equal(nd.status, 'new_device');
    assert.deepEqual(data(await nd.recover(recoveryCode)), { user });
    assert.equal(data(await fresh.from('entries').select()).length, 0);
    const again = await client({ storage });
    assert.equal(data(await again.auth.signIn({ email: user.email, password: PW })).status, 'signed_in', 'the new factors were kept');
  });
});

test('sign-up with a taken email says so', async () => {
  const { user } = await signedUp();
  const r = await (await client()).auth.signUp({ email: user.email, password: PW });
  assert.deepEqual(r.error && { code: r.error.code, status: r.error.status }, { code: 'email_taken', status: 409 });
  assert.equal(r.data, null);
});

test('includeStored: the rows exactly as the server sent them, from the same response', async () => {
  let requests = 0;
  const db = await client({ fetch: (u, i) => { requests += 1; return fetch(u, i); } });
  const { user } = data(await db.auth.signUp({ email: email('stored'), password: PW }));
  const secrets = [marker('one'), marker('two')];
  for (const [i, body] of secrets.entries()) data(await db.from('entries').insert({ title: `T${i}`, body }));

  const before = requests;
  const r = await db.from('entries').select('*').eq('owner', user.id).order('title', { ascending: false }).includeStored();
  assert.equal(requests, before + 1, 'one request');
  assert.equal(r.error, null);
  assert.deepEqual(r.data.map(x => x.body), [...secrets].reverse());
  assert.deepEqual(r.stored.map(x => x.id), r.data.map(x => x.id), 'same order');
  const held = (await stored('entries')).rows;
  for (const row of r.stored) {
    assert.deepEqual(row, held.find(h => h.id === row.id), 'exactly what the database holds');
    assert.ok(isLocked(row.body));
  }
  assert.ok(!JSON.stringify(r.stored).includes(secrets[0]));

  const one = await db.from('entries').select().eq('id', r.data[0].id).single().includeStored();
  assert.equal(one.data.body, secrets[1]);
  assert.deepEqual(one.stored, r.stored[0]);
  const none = await db.from('entries').select().eq('id', crypto.randomUUID()).maybeSingle().includeStored();
  assert.deepEqual(none, { data: null, error: null, stored: null });
  assert.equal((await db.from('entries').select()).stored, undefined, 'only when asked');

  const svc = createServiceClient(srv.url, srv.serviceKey);
  const s = await svc.from('entries').select().eq('owner', user.id).includeStored();
  assert.deepEqual(s.stored, s.data);
});

test('a column locked while a client runs: its next write refreshes the manifest and encrypts it', async () => {
  await table('moods', [{ name: 'title', type: 'text' }]);
  const { db } = await signedUp();
  data(await db.from('moods').insert({ title: 'before' })); // the client has seen the old manifest
  const was = (await admin('GET', '/admin/manifest', undefined, 200)).version;

  await admin('POST', '/admin/tables/moods/columns', { name: 'feeling', type: 'text', locked: true }, 201);
  assert.equal((await admin('GET', '/admin/manifest', undefined, 200)).version, was + 1);

  const secret = marker('mood');
  const [row] = data(await db.from('moods').insert({ title: 'after', feeling: secret }));
  assert.equal(row.feeling, secret);
  const { rows, text } = await stored('moods');
  assert.match(rows.find(r => r.id === row.id).feeling, /^hs1\.k\./);
  assert.ok(!text.includes(secret));
  assert.equal(data(await db.from('moods').select().eq('id', row.id))[0].feeling, secret);
});

test('locking a populated column: a signed-up user reads at once, an imported user after the first sign-in; both settle', async t => {
  await table('diary', [{ name: 'title', type: 'text' }, { name: 'body', type: 'text' }]);
  const { db: a, user: ua } = await signedUp();
  const mine = marker('signed-up');
  const [rowA] = data(await a.from('diary').insert({ title: 'Signed up', body: mine }));

  const oldMail = email('imported');
  const importedId = `u_it_${Date.now()}`;
  const imported = await admin('POST', '/admin/import/users', [{ id: importedId, email: oldMail, password_hash: IMPORTED_HASH }], 200);
  assert.equal(imported.imported, 1, JSON.stringify(imported));
  const theirs = marker('imported');
  await admin('POST', '/admin/tables/diary/rows', [{ owner: importedId, title: 'Imported', body: theirs }], 201);

  const report = await admin('POST', '/admin/tables/diary/columns/body/lock', { dry_run: true }, 200);
  assert.deepEqual(report.blockers, []);
  assert.equal(report.rows_sealable_now, 1);
  assert.equal(report.rows_waiting, 1);
  const lock = await admin('POST', '/admin/tables/diary/columns/body/lock', {}, 200);
  assert.equal(lock.state, 'locking');

  // The sealer seals the signed-up user's value; the imported user's waits for their keys.
  const held = await until(async () => {
    const { rows } = await stored('diary');
    const r = rows.find(x => x.id === rowA.id);
    return r.body.startsWith('hs1.s.') && rows;
  }, 'the signed-up user\'s value is sealed');
  const waiting = held.find(r => r.owner === importedId);
  assert.ok(waiting.body.startsWith('hs0.'), 'Waiting until the imported user has keys');
  assert.ok(!JSON.stringify(held.find(r => r.id === rowA.id)).includes(mine));

  // The signed-up user reads plaintext at once (the client learns of the lock from the
  // response), and the read settles the Sealed cell into a Device cell.
  const [readA] = data(await a.from('diary').select().eq('id', rowA.id));
  assert.equal(readA.body, mine);
  await until(async () => (await storedRow('diary', rowA.id)).body.startsWith('hs1.k.'), 'A\'s cell is settled');

  // The imported user's first sign-in claims the account and shows a new recovery code.
  const b = await client();
  const claim = data(await b.auth.signIn({ email: oldMail, password: IMPORTED_PW }));
  assert.equal(claim.status, 'signed_in');
  assert.equal(typeof claim.recoveryCode, 'string');
  assert.equal(claim.user.id, importedId, 'the imported id is kept');
  const readImported = () => b.from('diary').select().eq('owner', importedId);
  const [readB] = data(await readImported());
  assert.equal(readB.body, theirs);
  assert.equal(readB.title, 'Imported');
  const importedCell = async () => (await stored('diary')).rows.find(x => x.owner === importedId).body;
  assert.ok(!(await importedCell()).startsWith('hs0.'), 'sealed at the start of the user\'s first request');

  // That first request sealed the last Waiting cell, which completed the lock (manifest
  // version + 1). A settle sent under the older version is refused as manifest_stale and
  // retried once after a refresh, like any write (§3.2): the first read settles the cell.
  await t.test('the first read settles the cell', async () => {
    await until(async () => (await importedCell()).startsWith('hs1.k.'), 'settled after one read', 3000);
  });

  // No Waiting cells left: the lock completes (the sealer's next pass, at most a minute).
  const { text } = await stored('diary');
  assert.ok(!text.includes(mine) && !text.includes(theirs), 'no plaintext left in the table');
  const done = await until(async () => {
    const t = await admin('GET', '/admin/tables/diary', undefined, 200);
    const body = t.columns.find(c => c.name === 'body');
    return body.lock?.state === 'locked' && body.lock;
  }, 'the column is locked', 75000);
  assert.equal(done.waiting_rows, 0);
  assert.equal(data(await a.from('diary').select().eq('id', rowA.id))[0].body, mine);
  assert.ok(ua.id !== importedId);
});

test('the per-address limits as shipped: a burst beyond them is refused with 429, not served', async () => {
  const shipped = await startServer(); // no HAYSTASH_RATE_PER_SEC: the defaults
  try {
    const burst = async (path, n) => {
      const answers = await Promise.all(Array.from({ length: n }, () => fetch(`${shipped.url}${path}`)));
      const refused = answers.filter(r => r.status === 429);
      const bodies = await Promise.all(refused.map(r => r.json()));
      return { served: answers.length - refused.length, refused: refused.length, bodies };
    };
    // The Key Gate: 20 a second, bursts of 40.
    const gate = await burst('/gate/v1/me', 80);
    assert.ok(gate.refused > 0 && gate.served >= 40 && gate.served < 80, JSON.stringify(gate));
    assert.ok(gate.bodies.every(b => /slow down/.test(b.error)), JSON.stringify(gate.bodies[0]));
    // `/v1`: 50 a second, bursts of 100.
    const v1 = await burst('/v1/manifest', 200);
    assert.ok(v1.refused > 0 && v1.served >= 100 && v1.served < 200, JSON.stringify(v1));
    assert.ok(v1.bodies.every(b => b.error === 'rate_limited'), JSON.stringify(v1.bodies[0]));
  } finally {
    await shipped.stop();
  }
});
