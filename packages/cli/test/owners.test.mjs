// --owner, --access owner and --skip-unknown-owners.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import mongodb from 'mongodb';
import bcrypt from 'bcryptjs';
import { startServer, startMongo, mongoDbName, createDatabase, sql, cli, secrets } from './helpers.mjs';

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
  const r = await cli(['import', 'postgres', src.url, '--owner', 'posts=author_id', '--json'], { env: server.env });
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
  const m = await cli(['import', 'mongodb', uri, '--db', dbName, '--owner', 'notes=userId', '--access', 'owner', '--json'], { env: server.env });
  assert.equal(m.json.tables[0].access, 'owner');
  assert.deepEqual((await server.sql('SELECT text, owner FROM notes ORDER BY text')).map(x => x.owner), [
    '6571c0a2e4b19f3d2a8c1001', '6571c0a2e4b19f3d2a8c1001', 'not-an-object-id',
  ]);
  assert.equal((await server.get('/admin/tables/notes')).access, 'owner');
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
  `);
  await cli(['import', 'users', '--from', src.url, '--source', 'accounts', '--id', 'id', '--email', 'email', '--hash', 'pw'], { env: server.env });

  // Without the flag every row is imported, the owner column is nullable (one row has none),
  // and the lock dry run counts the rows nobody can hold keys for.
  await cli(['import', 'postgres', src.url, '--tables', 'posts', '--owner', 'posts=author'], { env: server.env });
  assert.equal((await server.get('/admin/tables/posts')).row_count, 5);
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
