// Sign-in by the app (SPEC §7 item 17, §8): an app with its own sign-in gets a one-time ticket
// from its backend (`service.auth.createTicket`) and the device redeems it with
// `db.auth.signInWithTicket`, against a real haystash-db server (see server.mjs).

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createClient, createServiceClient, memoryStorage } from '../db.js';
import { startServer } from './server.mjs';
import { spyStorage } from './support.mjs';

/** bcrypt (cost 4) of IMPORTED_PW, as another system would have stored it. */
const IMPORTED_HASH = '$2b$04$vZtATkZEmxM6xJEuqJMz0.SFZ9L1rzM4ezPZZONDfWdQNVlTNlcu2';
const IMPORTED_PW = 'the imported password';

let srv, service;
before(async () => {
  srv = await startServer({ ratePerSec: 10000 });
  service = createServiceClient(srv.url, srv.serviceKey);
  await table('tnotes', [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }]);
});
after(() => srv?.stop());

let n = 0;
const userId = tag => `${tag}_${++n}_${Date.now()}`;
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

async function stored(name) {
  const r = await srv.admin('GET', `/admin/tables/${name}/rows?limit=200`);
  assert.equal(r.status, 200, r.text);
  return { rows: r.body.rows, text: r.text };
}

async function until(check, what, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) assert.fail(`timed out waiting: ${what}`);
    await sleep(100);
  }
}

/** What the app's backend does once it has signed `id` in with its own sign-in. */
async function ticketFor(id, extra = {}) {
  const t = data(await service.auth.createTicket({ id, ...extra }));
  assert.equal(typeof t.ticket, 'string');
  return t.ticket;
}

const client = (opts = {}) => createClient(srv.url, { storage: memoryStorage(), ...opts });

test('a user of an app with its own sign-in writes and reads a locked value', async () => {
  const id = userId('app');
  const db = await client({ pinned: ['tnotes.body'] });
  const r = data(await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id, { email: 'Shown@It.test', name: 'Shown' }) }));
  assert.equal(r.status, 'signed_in');
  assert.equal(typeof r.recoveryCode, 'string', 'the first device shows a recovery code');
  assert.deepEqual(r.user, { id, email: null });
  assert.deepEqual(db.auth.user, { id, email: null });

  const secret = marker('ticket');
  const [row] = data(await db.from('tnotes').insert({ title: 'Mine', body: secret }));
  assert.equal(row.body, secret);
  assert.equal(row.owner, id);
  const { rows, text } = await stored('tnotes');
  assert.match(rows.find(x => x.id === row.id).body, /^hs1\.k\./);
  assert.ok(!text.includes(secret));
  assert.equal(data(await db.from('tnotes').select().eq('id', row.id))[0].body, secret);

  // Missing or malformed arguments are programming mistakes.
  await assert.rejects(db.auth.signInWithTicket({ userId: id }), TypeError);
  await assert.rejects(db.auth.signInWithTicket({ userId: 'not an id', ticket: 'x' }), TypeError);
  await assert.rejects(db.auth.signInWithTicket({ userId: 'a'.repeat(65), ticket: 'x' }), TypeError);
  await assert.rejects(db.auth.signIn({ email: ' ID:x', password: 'a long enough password' }), TypeError);
  await assert.rejects(db.auth.signUp({ email: 'id:x', password: 'a long enough password' }), TypeError);
  await assert.rejects(db.auth.newRecoveryCode({}), TypeError);
  assert.deepEqual(db.auth.user, { id, email: null }, 'a refused argument changes nothing');
});

test('the second visit resumes the stored session; after signOut a new ticket signs in without a recovery code', async () => {
  const id = userId('visit');
  const storage = spyStorage(memoryStorage());
  const opts = { storage, persistSession: true };
  const first = await client(opts);
  const up = data(await first.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(typeof up.recoveryCode, 'string');
  const secret = marker('visit');
  const [row] = data(await first.from('tnotes').insert({ title: 'Kept', body: secret }));

  // The factors and the session are kept under id:<userId>, never under an email.
  const key = [...storage.keys].find(k => k.endsWith('/account'));
  const record = JSON.parse(await storage.get(key));
  assert.deepEqual(Object.keys(record.devices), [`id:${id}`]);
  assert.equal(record.devices[`id:${id}`].user_id, id);
  assert.equal(record.session.email, `id:${id}`);

  // A reload: the stored session resumes, no ticket needed.
  const second = await client(opts);
  assert.deepEqual(second.auth.user, { id, email: null });
  assert.equal(data(await second.from('tnotes').select().eq('id', row.id))[0].body, secret);

  data(await second.auth.signOut());
  const third = await client(opts);
  assert.equal(third.auth.user, null);
  const again = data(await third.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(again.status, 'signed_in');
  assert.equal(again.recoveryCode, undefined, 'this device was enrolled already');
  assert.deepEqual(again.user, { id, email: null });
  assert.equal(data(await third.from('tnotes').select().eq('id', row.id))[0].body, secret);

  // A new recovery code with a fresh ticket in place of a password.
  const fresh = data(await third.auth.newRecoveryCode({ ticket: await ticketFor(id) }));
  assert.equal(typeof fresh.recoveryCode, 'string');
  assert.ok(fresh.recoveryCode !== up.recoveryCode, 'a different code'); // never print codes
});

test('rows imported for an external user are locked after their first sign-in', async () => {
  await table('xdiary', [{ name: 'title', type: 'text' }, { name: 'body', type: 'text' }]);
  const id = userId('ext');
  const imported = await admin('POST', '/admin/import/users', [{ id, external: true }], 200);
  assert.equal(imported.imported, 1, JSON.stringify(imported));
  const theirs = marker('external');
  await admin('POST', '/admin/tables/xdiary/rows', [{ owner: id, title: 'Before', body: theirs }], 201);
  const lock = await admin('POST', '/admin/tables/xdiary/columns/body/lock', {}, 200);
  assert.equal(lock.state, 'locking');
  const cell = async () => (await stored('xdiary')).rows.find(x => x.owner === id).body;
  await until(async () => (await cell()).startsWith('hs0.'), 'Waiting until the user has keys');

  const db = await client();
  const r = data(await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(r.status, 'signed_in');
  assert.equal(typeof r.recoveryCode, 'string');
  assert.equal(r.user.id, id, 'the imported id is kept');
  const [read] = data(await db.from('xdiary').select().eq('owner', id));
  assert.equal(read.body, theirs);
  assert.equal(read.title, 'Before');
  // Sealed at the start of the user's first request, then settled by the read.
  await until(async () => (await cell()).startsWith('hs1.k.'), 'the cell is settled');
  assert.ok(!(await stored('xdiary')).text.includes(theirs), 'no plaintext left');
});

test('wrong userId is refused', async () => {
  const id = userId('right');
  const db = await client();
  const r = await db.auth.signInWithTicket({ userId: userId('someone-else'), ticket: await ticketFor(id) });
  assert.equal(r.data, null);
  assert.equal(r.error.code, 'wrong_user');
  assert.equal(db.auth.user, null);
  // The account the ticket was for was not set up: its own sign-in still enrols.
  const own = data(await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(typeof own.recoveryCode, 'string');
});

test('a user who claimed by password signs in with a ticket on the same device, no new device', async () => {
  const id = userId('both');
  const email = `${id.toLowerCase()}@it.test`;
  const imported = await admin('POST', '/admin/import/users', [{ id, email, password_hash: IMPORTED_HASH }], 200);
  assert.equal(imported.imported, 1, JSON.stringify(imported));
  const storage = spyStorage(memoryStorage());
  const db = await client({ storage });
  const claim = data(await db.auth.signIn({ email, password: IMPORTED_PW }));
  assert.equal(typeof claim.recoveryCode, 'string');
  data(await db.auth.signOut());

  const r = data(await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(r.status, 'signed_in');
  assert.equal(r.recoveryCode, undefined);
  assert.deepEqual(r.user, { id, email: null });
  // The same device's factors, now also kept under id:<userId>; the email's record is left alone.
  const key = [...storage.keys].find(k => k.endsWith('/account'));
  const record = JSON.parse(await storage.get(key));
  assert.equal(record.devices[`id:${id}`].device_id, record.devices[email].device_id);
});

test('an enrolment the device could not confirm is enrolled again by the next ticket', async () => {
  const id = userId('lost');
  const storage = spyStorage(memoryStorage());
  // Every /signup/complete is lost before it reaches the server.
  const lossy = (url, init) => (String(url).endsWith('/gate/v1/signup/complete') ? Promise.reject(new TypeError('fetch failed')) : fetch(url, init));
  const first = await client({ storage, fetch: lossy });
  const r = await first.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) });
  assert.equal(r.error.code, 'unconfirmed');
  assert.equal(typeof r.data.recoveryCode, 'string');
  const key = [...storage.keys].find(k => k.endsWith('/account'));
  const marked = JSON.parse(await storage.get(key)).devices[`id:${id}`];
  assert.equal(marked.unconfirmed, true, 'the device marked the factors it could not confirm');

  const second = await client({ storage });
  const again = data(await second.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(again.status, 'signed_in');
  assert.equal(typeof again.recoveryCode, 'string', 'enrolled again');
  const record = JSON.parse(await storage.get(key));
  const current = record.devices[`id:${id}`];
  assert.notEqual(current.device_id, marked.device_id, 'the new factors are stored');
  assert.equal(current.unconfirmed, undefined);
  assert.equal(record.kept[`id:${id}`][0].device_id, marked.device_id, 'the old ones are set aside');

  // The stored factors work on the next visit.
  const third = await client({ storage });
  const back = data(await third.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) }));
  assert.equal(back.recoveryCode, undefined);
});

test('repeated enrolments that are never confirmed stop at three, and the first record is kept', async () => {
  const id = userId('again');
  const storage = spyStorage(memoryStorage());
  const lossy = (url, init) => (String(url).endsWith('/gate/v1/signup/complete') ? Promise.reject(new TypeError('fetch failed')) : fetch(url, init));
  const db = await client({ storage, fetch: lossy });
  const records = async () => {
    const key = [...storage.keys].find(k => k.endsWith('/account'));
    const a = JSON.parse(await storage.get(key));
    return [a.devices[`id:${id}`], ...(a.kept[`id:${id}`] ?? [])].filter(Boolean);
  };
  let original;
  for (let i = 0; i < 3; i++) {
    const r = await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) });
    assert.equal(r.error.code, 'unconfirmed');
    original ??= (await records())[0].device_id;
  }
  const r = await db.auth.signInWithTicket({ userId: id, ticket: await ticketFor(id) });
  assert.equal(r.error.code, 'sign_up_refused');
  const kept = await records();
  assert.equal(kept.length, 3);
  assert.ok(kept.every(c => c.unconfirmed === true));
  assert.ok(kept.some(c => c.device_id === original), 'the first record is still stored');
});
