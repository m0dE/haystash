// haystash import users, and an imported user's first sign-in.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import mongodb from 'mongodb';
import bcrypt from 'bcryptjs';
import { createClient } from '../../db/db.js';
import { startServer, startMongo, mongoDbName, createDatabase, sql, cli, secrets } from './helpers.mjs';

const { ObjectId } = mongodb;

const hashOf = pw => {
  const h = bcrypt.hashSync(pw, 4);
  secrets.add(h);
  return h;
};

test('users_import_then_claim', async () => {
  const server = await startServer();
  const src = await createDatabase();
  const ada = hashOf('ada password 1');
  const bob = hashOf('bob password 2');
  const eve = hashOf('eve password 3');
  await sql(src.url, 'CREATE TABLE accounts (id text PRIMARY KEY, email text, pw text, display text, erased boolean NOT NULL DEFAULT false)');
  for (const row of [
    ['u-ada', 'Ada@Example.com', ada, 'Ada', false],
    ['u-bob', 'bob@example.com', bob, null, false],
    ['u-oauth', 'oauth@example.com', '', 'Discord only', false],
    ['u-null', 'null@example.com', null, null, false],
    ['u-weird', 'weird@example.com', 'not-a-hash', null, false],
    ['u-dup', 'ADA@example.com', ada, null, false],
    ['u-eve', 'eve@example.com', eve, null, true],
  ]) await sql(src.url, 'INSERT INTO accounts VALUES ($1, $2, $3, $4, $5)', row);

  const args = ['import', 'users', '--from', src.url, '--source', 'accounts', '--id', 'id', '--email', 'email', '--hash', 'pw', '--name', 'display', '--where', 'NOT erased'];
  const dry = await cli([...args, '--dry-run', '--json'], { env: server.env });
  assert.equal(dry.json.sent, 4);
  assert.equal((await server.get('/gate/admin/imports')).count, 0, 'a dry run imports nobody');

  const r = await cli([...args, '--json'], { env: server.env });
  assert.equal(r.json.read, 6, '--where left out the erased account');
  assert.equal(r.json.sent, 4);
  assert.equal(r.json.imported, 2);
  const reasons = Object.fromEntries(r.json.skipped.map(s => [s.reason, s.count]));
  assert.equal(reasons['empty password hash: the account signs in another way and cannot be claimed with a password (use --external if your app signs users in itself)'], 2);
  assert.equal(reasons['unrecognised password hash'], 1);
  assert.equal(reasons['email already imported'], 1);
  const human = await cli([...args], { env: server.env });
  assert.match(human.stdout, /Imported: 0/);
  assert.match(human.stdout, /2\s+id already imported/, 'a second run replaces nothing');

  // What the Key Gate holds.
  const imports = await server.get('/gate/admin/imports');
  assert.equal(imports.count, 2);
  assert.deepEqual(imports.imports.map(i => [i.id, i.email, i.name]).sort(), [['u-ada', 'ada@example.com', 'Ada'], ['u-bob', 'bob@example.com', null]]);

  // Ada signs in with her old password: her account is claimed, with her old id.
  const db = await createClient(server.url, { persistSession: false });
  const wrong = await db.auth.signIn({ email: 'ada@example.com', password: 'not her password' });
  assert.ok(wrong.error);
  const ok = await db.auth.signIn({ email: 'ada@example.com', password: 'ada password 1' });
  assert.equal(ok.error, null, JSON.stringify(ok.error));
  assert.equal(ok.data.status, 'signed_in');
  assert.ok(ok.data.recoveryCode);
  assert.equal(db.auth.user.id, 'u-ada');
  await db.auth.signOut();
  assert.equal((await server.get('/gate/admin/imports')).count, 1);
  const users = await server.get('/gate/admin/users');
  assert.deepEqual(users.users.map(u => [u.id, u.status]), [['u-ada', 'active']]);

  // A MongoDB source: ObjectIds become lowercase hex ids; --filter limits the accounts.
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  const carol = hashOf('carol password 4');
  await client.db(dbName).collection('usersensitiveinfo').insertMany([
    { _id: new ObjectId('66d2e4a8f1b07c3e5a9d4004'), email: 'carol@example.com', password: carol, deleted: false },
    { _id: new ObjectId(), email: 'gone@example.com', password: carol, deleted: true },
    { _id: new ObjectId(), email: 'nopw@example.com', password: '' },
  ]);
  const m = await cli(['import', 'users', '--from', uri, '--db', dbName, '--source', 'usersensitiveinfo', '--id', '_id', '--email', 'email', '--hash', 'password',
    '--filter', '{"deleted": {"$ne": true}}', '--json'], { env: server.env });
  assert.equal(m.json.read, 2);
  assert.equal(m.json.imported, 1);
  assert.ok((await server.get('/gate/admin/imports')).imports.some(i => i.id === '66d2e4a8f1b07c3e5a9d4004' && i.email === 'carol@example.com'));
});
