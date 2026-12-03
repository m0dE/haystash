// haystash import users --external (SPEC §9, §7 item 17): accounts of an app that signs its users
// in itself. Unit tests with a fake source and a fake client; no server, no database.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { importUsers } from '../src/users.js';

const bin = fileURLToPath(new URL('../bin/haystash.js', import.meta.url));
const io = { progress() {}, warn() {} };

const ROWS = [
  { id: 'u-ada', email: 'ada@example.com', hash: null, name: 'Ada' },
  { id: 'u-bob', email: null, hash: null, name: null },
  { id: 'u-cat', email: '  cat@example.com ', hash: '$2b$04$abcdefghijklmnopqrstuv', name: null },
  { id: null, email: 'noid@example.com', hash: null, name: null },
];

const source = rows => ({ async *users() { yield* rows; } });

function fakeClient() {
  const calls = [];
  return {
    calls,
    async importUsers(users) {
      calls.push(users);
      return { imported: users.length, skipped: [] };
    },
  };
}

test('users_external_rows_carry_no_hash_and_need_no_email', async () => {
  const client = fakeClient();
  const r = await importUsers({ client, source: source(ROWS), opts: { table: 'accounts', id: 'id', external: true }, io });
  assert.equal(client.calls.length, 1);
  assert.deepEqual(client.calls[0], [
    { id: 'u-ada', email: 'ada@example.com', name: 'Ada', external: true },
    { id: 'u-bob', external: true },
    { id: 'u-cat', email: 'cat@example.com', external: true },
  ]);
  assert.equal(r.external, true);
  assert.equal(r.read, 4);
  assert.equal(r.sent, 3);
  assert.equal(r.imported, 3);
  assert.deepEqual(r.skipped.map(s => [s.count, s.reason]), [[1, 'no id in id']]);
});

test('users_external_dry_run_sends_nothing', async () => {
  const client = fakeClient();
  const r = await importUsers({ client, source: source(ROWS), opts: { table: 'accounts', id: 'id', external: true, dryRun: true }, io });
  assert.equal(client.calls.length, 0);
  assert.equal(r.dry_run, true);
  assert.equal(r.sent, 3);
  assert.equal(r.imported, 0);
});

test('users_without_external_point_to_it_for_an_empty_hash', async () => {
  const client = fakeClient();
  const r = await importUsers({ client, source: source(ROWS), opts: { table: 'accounts', id: 'id', email: 'email', hash: 'pw' }, io });
  assert.deepEqual(client.calls, [[{ id: 'u-cat', email: 'cat@example.com', password_hash: '$2b$04$abcdefghijklmnopqrstuv' }]]);
  const empty = r.skipped.find(s => s.reason.startsWith('empty password hash'));
  assert.equal(empty.count, 3);
  assert.ok(empty.reason.endsWith('(use --external if your app signs users in itself)'), empty.reason);
});

const run = args => spawnSync(process.execPath, [bin, ...args], {
  encoding: 'utf8',
  env: { PATH: process.env.PATH, HAYSTASH_URL: 'http://127.0.0.1:9', HAYSTASH_ADMIN_TOKEN: 'x' },
});

test('users_external_refuses_a_hash_column', () => {
  const r = run(['import', 'users', '--from', 'postgres://localhost/none', '--source', 'accounts', '--id', 'id', '--hash', 'pw', '--external']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /--external and --hash cannot be used together: choose one/);
});

test('users_without_external_still_need_hash_and_email', () => {
  const r = run(['import', 'users', '--from', 'postgres://localhost/none', '--source', 'accounts', '--id', 'id', '--email', 'email']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /needs --hash \(or --external, if your app signs users in itself\)/);
});

test('users_help_names_external', () => {
  const r = run(['--help']);
  assert.match(r.stdout, /--external/);
});
