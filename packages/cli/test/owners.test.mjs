// --owner, --access owner and --skip-unknown-owners.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import mongodb from 'mongodb';
import bcrypt from 'bcryptjs';
import { startServer, startMongo, mongoDbName, createDatabase, sql, cli, runCli, secrets } from './helpers.mjs';

const { ObjectId } = mongodb;

test('owner_mapping_fills_owner', async () => {
  const server = await startServer();
  const src = await createDatabase();
  await sql(src.url, `
    CREATE TABLE posts (id uuid PRIMARY KEY, author_id integer, body text);
    INSERT INTO posts VALUES
      ('00000000-0000-0000-0000-000000000001', 17, 'one'),
      ('00000000-0000-0000-0000-000000000002', 42, 'two');
    CREATE TABLE drafts (id int PRIMARY KEY, writer text NOT NULL, body text);
    INSERT INTO drafts VALUES (1, 'u1', 'x');
  `);
  // Nobody here is a user: --allow-unknown-owners imports the rows anyway, with a warning.
  const r = await cli(['import', 'postgres', src.url, '--owner', 'posts=author_id', '--allow-unknown-owners', '--json'], { env: server.env });
  assert.match(r.stderr, /warning: --allow-unknown-owners: .*block locking/);
  const posts = r.json.tables.find(t => t.target === 'posts');
  assert.equal(posts.status, 'created');
  const owner = posts.columns.find(c => c.name === 'owner');
  assert.deepEqual({ type: owner.type, nullable: owner.nullable }, { type: 'text', nullable: false });
  assert.deepEqual(await server.sql('SELECT id::text, author_id, owner FROM posts ORDER BY id'), [
    { id: '00000000-0000-0000-0000-000000000001', author_id: 17, owner: '17' },
    { id: '00000000-0000-0000-0000-000000000002', author_id: 42, owner: '42' },
  ]);
  // The mapped column stays; access stays private and the next step is printed.
  const t = await server.get('/admin/tables/posts');
  assert.equal(t.access, 'private');
  assert.deepEqual(t.columns.map(c => c.name), ['id', 'author_id', 'body', 'owner']);
  assert.ok(r.json.next.includes('haystash access posts owner'));
  // drafts had no mapping: no owner column.
  assert.ok(!(await server.get('/admin/tables/drafts')).columns.some(c => c.name === 'owner'));

  // The access command, and --access owner on import.
  const a = await cli(['access', 'posts', 'owner'], { env: server.env });
  assert.match(a.stdout, /posts: access is now owner/);
  assert.equal((await server.get('/admin/tables/posts')).access, 'owner');

  // MongoDB: an ObjectId owner becomes lowercase hex, like a 24-hex string does.
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  const u1 = new ObjectId('6571c0a2e4b19f3d2a8c1001');
  await client.db(dbName).collection('notes').insertMany([
    { _id: new ObjectId(), userId: u1, text: 'a' },
    { _id: new ObjectId(), userId: '6571C0A2E4B19F3D2A8C1001', text: 'b' },
    { _id: new ObjectId(), userId: 'not-an-object-id', text: 'c' },
  ]);
  const m = await cli(['import', 'mongodb', uri, '--db', dbName, '--owner', 'notes=userId', '--allow-unknown-owners', '--access', 'owner', '--json'], { env: server.env });
  assert.equal(m.json.tables[0].access, 'owner');
  assert.deepEqual((await server.sql('SELECT text, owner FROM notes ORDER BY text')).map(x => x.owner), [
    '6571c0a2e4b19f3d2a8c1001', '6571c0a2e4b19f3d2a8c1001', 'not-an-object-id',
  ]);
  assert.equal((await server.get('/admin/tables/notes')).access, 'owner');

  // Appending to a table that already has access owner does not suggest setting it again.
  await client.db(dbName).collection('notes').insertOne({ _id: new ObjectId(), userId: u1, text: 'd' });
  const more = await cli(['import', 'mongodb', uri, '--db', dbName, '--owner', 'notes=userId', '--allow-unknown-owners', '--append'], { env: server.env });
  assert.doesNotMatch(more.stdout, /haystash access notes owner/);
  assert.match(more.stdout, /haystash lock notes\.<column> --dry-run/);
});

test('--skip-unknown-owners leaves out rows of people the Key Gate does not know', async () => {
  const server = await startServer();
  const src = await createDatabase();
  const hash = bcrypt.hashSync('a password', 4);
  secrets.add(hash);
  await sql(src.url, `
    CREATE TABLE accounts (id text PRIMARY KEY, email text, pw text);
    INSERT INTO accounts VALUES ('u1', 'one@example.com', '${hash}'), ('u2', 'two@example.com', '${hash}');
    CREATE TABLE posts (id int PRIMARY KEY, author text, body text);
    INSERT INTO posts VALUES (1, 'u1', 'a'), (2, 'u2', 'b'), (3, 'stranger', 'c'), (4, NULL, 'd'), (5, 'u1', 'e');
    CREATE TABLE zettel (id int PRIMARY KEY, author text, body text);
    INSERT INTO zettel VALUES (1, 'u1', 'z');
  `);
  await cli(['import', 'users', '--from', src.url, '--source', 'accounts', '--id', 'id', '--email', 'email', '--hash', 'pw'], { env: server.env });

  // Without a flag the server refuses the batch: the tool stops there and says what to do.
  const args = ['import', 'postgres', src.url, '--tables', 'posts,zettel', '--owner', 'posts=author', '--owner', 'zettel=author', '--access', 'owner'];
  const stopped = await runCli(args, { env: server.env });
  assert.equal(stopped.code, 1);
  assert.match(stopped.stdout, /Stopped at posts: rows 1–5 \(in read order\) include 2 whose owner is not a user or imported user in the Key Gate, for example "stranger", \(no owner\)\./);
  assert.match(stopped.stdout, /import those users first \(haystash import users …\), then run the same command with --append/);
  assert.match(stopped.stdout, /or leave such rows out: run the same command with --skip-unknown-owners --append/);
  assert.deepEqual((await server.get('/admin/tables/posts')).row_count, 0);
  assert.equal((await server.get('/admin/tables/posts')).access, 'private', 'access was not set');
  assert.equal((await server.api('GET', '/admin/tables/zettel')).status, 404, 'the next table was not started');
  const json = await runCli([...args, '--append', '--json'], { env: server.env });
  assert.deepEqual(json.json.stopped, { table: 'posts', count: 2, examples: ['stranger', null], rows: [1, 5], last_batch: true });
  assert.deepEqual(json.json.tables.map(t => [t.target, t.status]), [['posts', 'failed']]);

  // --allow-unknown-owners imports every row, the owner column is nullable (one row has none),
  // and the lock dry run counts the rows nobody can hold keys for.
  const allowed = await cli(['import', 'postgres', src.url, '--tables', 'posts', '--owner', 'posts=author', '--allow-unknown-owners', '--append'], { env: server.env });
  assert.match(allowed.stderr, /warning: --allow-unknown-owners/);
  assert.match(allowed.stdout, /2 rows have owners the Key Gate does not know \(--allow-unknown-owners\): no column of posts can be locked/);
  assert.equal((await server.get('/admin/tables/posts')).row_count, 5);
  // The two flags together make no sense.
  const both = await runCli(['import', 'postgres', src.url, '--owner', 'posts=author', '--allow-unknown-owners', '--skip-unknown-owners'], { env: server.env });
  assert.equal(both.code, 1);
  assert.match(both.stderr, /--allow-unknown-owners and --skip-unknown-owners/);
  const report = await server.api('POST', '/admin/tables/posts/columns/body/lock', { dry_run: true });
  assert.ok(report.body.blockers.some(b => b.code === 'rows_without_owner' && b.count === 2));
  await server.api('DELETE', '/admin/tables/posts', { confirm: 'posts' });

  const r = await cli(['import', 'postgres', src.url, '--tables', 'posts', '--owner', 'posts=author', '--skip-unknown-owners', '--access', 'owner', '--json'], { env: server.env });
  const t = r.json.tables[0];
  assert.equal(t.read, 5);
  assert.equal(t.written, 3);
  assert.deepEqual(t.skipped, {
    'owner is not a user or imported user in the Key Gate (--skip-unknown-owners)': 1,
    'no owner in author (--skip-unknown-owners)': 1,
  });
  assert.equal(t.access, 'owner');
  assert.deepEqual(await server.sql('SELECT id, owner FROM posts ORDER BY id'), [
    { id: 1, owner: 'u1' }, { id: 2, owner: 'u2' }, { id: 5, owner: 'u1' },
  ]);
  const after = await server.api('POST', '/admin/tables/posts/columns/body/lock', { dry_run: true });
  assert.deepEqual(after.body.blockers, []);
  assert.equal(after.body.rows_waiting, 3);
  assert.equal(after.body.owners_waiting, 2);
});

test('--skip-unknown-owners works with more than 200 imported users', async () => {
  const server = await startServer();
  const src = await createDatabase();
  const hash = bcrypt.hashSync('a password', 4);
  secrets.add(hash);
  await sql(src.url, 'CREATE TABLE accounts (id text PRIMARY KEY, email text, pw text)');
  await sql(src.url, "INSERT INTO accounts SELECT 'u' || i, 'user' || i || '@example.com', $1 FROM generate_series(1, 260) i", [hash]);
  await sql(src.url, `CREATE TABLE posts (id int PRIMARY KEY, author text, body text);
    INSERT INTO posts SELECT i, 'u' || i, 'post ' || i FROM generate_series(1, 260) i;
    INSERT INTO posts VALUES (1001, 'stranger', 'x'), (1002, 'u999', 'y');`);
  const users = await cli(['import', 'users', '--from', src.url, '--source', 'accounts', '--id', 'id', '--email', 'email', '--hash', 'pw', '--json'], { env: server.env });
  assert.equal(users.json.imported, 260);
  assert.equal((await server.get('/gate/admin/imports')).count, 260);

  const r = await cli(['import', 'postgres', src.url, '--tables', 'posts', '--owner', 'posts=author', '--skip-unknown-owners', '--json'], { env: server.env });
  const t = r.json.tables[0];
  assert.equal(t.status, 'created');
  assert.equal(t.read, 262);
  assert.equal(t.written, 260, 'the rows of imported users 201 to 260 are kept too');
  assert.deepEqual(t.skipped, { 'owner is not a user or imported user in the Key Gate (--skip-unknown-owners)': 2 });
  assert.deepEqual(await server.sql("SELECT count(*)::int AS n, count(*) FILTER (WHERE owner IN ('u250', 'u260'))::int AS late FROM posts"), [{ n: 260, late: 2 }]);
  // Running it again with --append: everything is already there; the unknown owners are still left out.
  const again = await cli(['import', 'postgres', src.url, '--tables', 'posts', '--owner', 'posts=author', '--skip-unknown-owners', '--append', '--json'], { env: server.env });
  assert.equal(again.json.tables[0].written, 0);
  assert.equal(again.json.tables[0].already_present, 260);
  assert.equal(again.json.tables[0].skipped['owner is not a user or imported user in the Key Gate (--skip-unknown-owners)'], 2);
});
