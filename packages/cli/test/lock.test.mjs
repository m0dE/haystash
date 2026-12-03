// haystash lock: the dry-run report in plain words, the typed confirmation, the lock and its
// progress.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import { createClient } from '../../db/db.js';
import { startServer, createDatabase, sql, cli, runCli, secrets } from './helpers.mjs';

test('lock_dry_run_prints_report', async () => {
  const server = await startServer();
  const src = await createDatabase();
  const hash = bcrypt.hashSync('a password', 4);
  secrets.add(hash);
  await sql(src.url, `
    CREATE TABLE accounts (id text PRIMARY KEY, email text, pw text);
    INSERT INTO accounts VALUES ('u1', 'one@example.com', '${hash}'), ('u2', 'two@example.com', '${hash}');
    CREATE TABLE notes (id int PRIMARY KEY, author text, body text, score double precision);
    INSERT INTO notes VALUES (1, 'u1', 'a', 1), (2, 'u1', 'b', 2), (3, 'u2', NULL, 3), (4, 'u2', 'd', 'NaN'), (5, 'nobody', 'e', 5);
  `);
  await cli(['import', 'users', '--from', src.url, '--source', 'accounts', '--id', 'id', '--email', 'email', '--hash', 'pw'], { env: server.env });
  await cli(['import', 'postgres', src.url, '--tables', 'notes', '--owner', 'notes=author', '--access', 'owner', '--allow-unknown-owners'], { env: server.env });

  // Blockers: exit code 2, each blocker in words with what to do, and nothing changes.
  const blocked = await cli(['lock', 'notes.score', '--dry-run'], { env: server.env }, 2);
  assert.match(blocked.stdout, /Locking notes\.score \(double precision\)/);
  assert.match(blocked.stdout, /The lock cannot start: 2 blockers\./);
  assert.match(blocked.stdout, /What to do: Import the missing users .*--skip-unknown-owners.* \[rows_without_owner\]/);
  assert.match(blocked.stdout, /What to do: Set those values \(NaN.*\[unrepresentable_values\]/);
  const json = await cli(['lock', 'notes.score', '--dry-run', '--json'], { env: server.env }, 2);
  assert.deepEqual(json.json.report.blockers.map(b => b.code).sort(), ['rows_without_owner', 'unrepresentable_values']);
  // A lock without --dry-run is refused the same way, before any question is asked.
  await cli(['lock', 'notes.score', '--yes'], { env: server.env }, 2);
  const score = (await server.get('/admin/tables/notes')).columns.find(c => c.name === 'score');
  assert.deepEqual([score.type, score.lock], ['double precision', null]);

  // Without the stranger's row the report says who waits.
  await server.sql("DELETE FROM notes WHERE author = 'nobody'");
  const report = await cli(['lock', 'notes.body', '--dry-run'], { env: server.env });
  assert.match(report.stdout, /4 rows; 1 is empty \(NULL\) and will stay empty\./);
  assert.match(report.stdout, /0 values will be sealed right away/);
  assert.match(report.stdout, /3 values will wait for a first sign-in by 2 users \(imported, not signed in yet\)\./);
  assert.match(report.stdout, /No blockers\./);
  assert.match(report.stdout, /To lock it: haystash lock notes\.body/);
  assert.equal((await server.get('/admin/tables/notes')).columns.find(c => c.name === 'body').lock, null, 'a dry run changes nothing');

  // The lock asks for the column's name typed out; a wrong answer changes nothing.
  const no = await runCli(['lock', 'notes.body'], { env: server.env, input: 'yes\n' });
  assert.equal(no.code, 1);
  assert.match(no.stderr, /Type notes\.body to lock it/);
  assert.match(no.stdout, /Not locked/);
  assert.equal((await server.get('/admin/tables/notes')).columns.find(c => c.name === 'body').lock, null);

  // The right answer locks it; with only imported users' values left, it says what happens next.
  const yes = await cli(['lock', 'notes.body', '--json'], { env: server.env, input: 'notes.body\n' });
  assert.equal(yes.json.state, 'locking');
  assert.equal(yes.json.waiting_for_users, true);
  assert.deepEqual(yes.json.progress && [yes.json.progress.waiting_rows, yes.json.progress.sealed_rows], [3, 0]);
  const body = (await server.get('/admin/tables/notes')).columns.find(c => c.name === 'body');
  assert.equal(body.lock.state, 'locking');
  assert.equal(body.lock.waiting_rows, 3);
  const stored = await server.sql('SELECT body FROM notes ORDER BY id');
  assert.deepEqual(stored.map(r => r.body && r.body.slice(0, 4)), ['hs0.', 'hs0.', null, 'hs0.']);
  // Asking again while it is still locking: in progress, with the counts, not "locked already".
  const still = await cli(['lock', 'notes.body', '--dry-run'], { env: server.env }, 2);
  assert.doesNotMatch(still.stdout, /locked already/);
  assert.match(still.stdout, /notes\.body is still locking \(0 sealed, 3 waiting\): it becomes locked when the last waiting owner signs in\./);

  // Human output of a lock that waits for users.
  await server.sql("UPDATE notes SET author = 'u1' WHERE id = 4");
  const human = await cli(['lock', 'notes.author', '--yes'], { env: server.env });
  assert.match(human.stdout, /notes\.author is locking: 0 values sealed, 4 waiting for their owners' first sign-in\./);
  assert.match(human.stdout, /becomes locked when the last of those users signs in/);
  assert.match(human.stdout, /The waiting values stay readable in the database until each owner next signs in; see progress with haystash status\./);

  // An empty column locks at once.
  await server.api('POST', '/admin/tables/notes/columns', { name: 'empty', type: 'text' });
  const empty = await cli(['lock', 'notes.empty', '--yes', '--json'], { env: server.env });
  assert.equal(empty.json.state, 'locked');
  // Locking it again: the server reports it as a blocker.
  const again = await cli(['lock', 'notes.empty', '--dry-run'], { env: server.env }, 2);
  assert.match(again.stdout, /Nothing to do: it is locked already\. \[already_locked\]/);
  // An unknown column is an error, exit 1.
  const missing = await runCli(['lock', 'notes.nope', '--dry-run'], { env: server.env });
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /not_found/);
});

test('lock follows the sealer until the column is locked when every owner has keys', async () => {
  const server = await startServer();
  const app = await createClient(server.url, { persistSession: false });
  const up = await app.auth.signUp({ email: 'kay@example.com', password: 'a long enough password' });
  assert.equal(up.error, null, JSON.stringify(up.error));
  const kay = app.auth.user.id;
  const src = await createDatabase();
  await sql(src.url, 'CREATE TABLE diary (id int PRIMARY KEY, who text, entry text)');
  await sql(src.url, "INSERT INTO diary SELECT i, $1, 'entry ' || i FROM generate_series(1, 1200) i", [kay]);
  await cli(['import', 'postgres', src.url, '--owner', 'diary=who', '--access', 'owner'], { env: server.env });

  const r = await cli(['lock', 'diary.entry', '--yes'], { env: server.env });
  assert.match(r.stdout, /1200 values will be sealed right away: their owners have keys\./);
  assert.match(r.stdout, /diary\.entry is locked: every value in it is now sealed\./);
  const entry = (await server.get('/admin/tables/diary')).columns.find(c => c.name === 'entry');
  assert.equal(entry.lock.state, 'locked');
  assert.equal(entry.lock.sealed_rows, 1200);
  assert.deepEqual(await server.sql("SELECT count(*)::int AS n FROM diary WHERE entry NOT LIKE 'hs1.%'"), [{ n: 0 }]);
  // The owner reads them back.
  const mine = await app.from('diary').select('*').eq('id', 7).single();
  assert.equal(mine.error, null, JSON.stringify(mine.error));
  assert.equal(mine.data.entry, 'entry 7');
  await app.auth.signOut();
});
