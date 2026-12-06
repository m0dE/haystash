// A migration pilot on synthetic data shaped like two single-owner collections of a real game
// platform on MongoDB (test/fixtures/mongo-pilot.json): import the users and both collections, lock
// user_mutes.muted, and check that a player who signs in reads their own mutes and nobody's
// values stay readable in the database once their owner has signed in.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import mongodb from 'mongodb';
import { createClient } from '../../db/db.js';
import { startServer, startMongo, mongoDbName, cli, secrets, allRows } from './helpers.mjs';

const { EJSON } = mongodb.BSON;
const fixture = JSON.parse(readFileSync(new URL('./fixtures/mongo-pilot.json', import.meta.url), 'utf8'));

test('MongoDB pilot: users, user_mutes and push_subscriptions, then lock user_mutes.muted', async () => {
  const server = await startServer();
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  const db = client.db(dbName);
  // The source app keeps no plaintext password; the fixture has it only so this test can sign in.
  await db.collection('users').insertMany(fixture.users.map(({ password, ...u }) => u));
  for (const u of fixture.users) secrets.add(u.passwordHash);
  for (const [name, c] of Object.entries(fixture.collections)) {
    await db.collection(name).insertMany(c.docs.map(d => EJSON.deserialize(d)));
  }
  const env = server.env;

  // 1. The users, with their bcrypt hashes.
  const users = await cli(['import', 'users', '--from', uri, '--db', dbName, '--source', 'users',
    '--id', '_id', '--email', 'email', '--hash', 'passwordHash', '--name', 'username', '--json'], { env });
  assert.equal(users.json.imported, 5);

  // 2. Both collections, owned by userId, readable by their owners only.
  const rows = await cli(['import', 'mongodb', uri, '--db', dbName, '--collections', 'user_mutes,push_subscriptions',
    '--owner', 'user_mutes=userId', '--owner', 'push_subscriptions=userId', '--skip-unknown-owners', '--access', 'owner', '--json'], { env });
  const t = Object.fromEntries(rows.json.tables.map(x => [x.target, x]));
  assert.equal(t.user_mutes.written, 9);
  assert.equal(t.push_subscriptions.written, 8);
  const subs = await server.get('/admin/tables/push_subscriptions');
  assert.equal(subs.access, 'owner');
  assert.deepEqual(Object.fromEntries(subs.columns.map(c => [c.name, c.type])), {
    id: 'text', createdAt: 'timestamptz', endpoint: 'text', failures: 'bigint', keys: 'jsonb',
    lastOkAt: 'timestamptz', ua: 'text', userId: 'text', owner: 'text',
  });

  // 3. Both pilot columns can be locked; all their owners are imported and not signed in yet.
  const uaReport = await cli(['lock', 'push_subscriptions.ua', '--dry-run', '--json'], { env });
  assert.deepEqual(uaReport.json.report.blockers, []);
  const report = await cli(['lock', 'user_mutes.muted', '--dry-run', '--json'], { env });
  assert.deepEqual(report.json.report.blockers, []);
  assert.equal(report.json.report.rows_waiting, 9);
  assert.equal(report.json.report.owners_waiting, 5);

  // 4. Lock muted: it waits for the players' first sign-in.
  const lock = await cli(['lock', 'user_mutes.muted', '--yes', '--json'], { env });
  assert.equal(lock.json.state, 'locking');
  assert.equal(lock.json.waiting_for_users, true);

  // 5. mossfern signs in with their old password and reads their own mutes, in plain text.
  const moss = fixture.users[0];
  const app = await createClient(server.url, { persistSession: false });
  const signIn = await app.auth.signIn({ email: moss.email, password: moss.password });
  assert.equal(signIn.error, null, JSON.stringify(signIn.error));
  assert.equal(signIn.data.status, 'signed_in');
  assert.ok(signIn.data.recoveryCode);
  assert.equal(app.auth.user.id, moss._id);
  const mine = await app.from('user_mutes').select('*').order('id');
  assert.equal(mine.error, null, JSON.stringify(mine.error));
  const expected = fixture.collections.user_mutes.docs.filter(d => d.userId === moss._id).map(d => d.muted);
  assert.deepEqual(mine.data.map(r => r.muted), expected);
  assert.ok(mine.data.every(r => r.owner === moss._id), 'only their own rows');

  // 6. In the database: mossfern's values are sealed; the others still wait for their owners.
  const stored = await allRows(server, 'user_mutes');
  for (const r of stored) {
    if (r.owner === moss._id) assert.match(r.muted, /^hs1\./);
    else assert.match(r.muted, /^hs0\./);
  }
  const state = (await server.get('/admin/tables/user_mutes')).columns.find(c => c.name === 'muted').lock;
  assert.equal(state.state, 'locking');
  assert.equal(state.waiting_rows, 7);
  await app.auth.signOut();
});
