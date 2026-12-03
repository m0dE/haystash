// haystash import postgres: schema and rows, refusals, dry run, re-runs, batching by size.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, createDatabase, sql, cli, runCli, secrets, allRows } from './helpers.mjs';

// The pg-dev cluster trusts local connections, so this password is never checked, but it is in
// the source URL the tool is given: it must never be printed.
const SOURCE_PW = 'Src-Secret-pw-7731';
secrets.add(SOURCE_PW);
const withPassword = url => url.replace('postgres://haystash@', `postgres://haystash:${SOURCE_PW}@`);

async function sourceWith(schemaSql) {
  const db = await createDatabase();
  await sql(db.url, schemaSql);
  return { ...db, cliUrl: withPassword(db.url) };
}

const NOTES = `
  CREATE TYPE mood AS ENUM ('happy', 'sad');
  CREATE DOMAIN short_text AS varchar(20);
  CREATE TABLE notes (
    id bigserial PRIMARY KEY,
    title varchar(200) NOT NULL,
    body text,
    stars smallint,
    big bigint,
    price numeric(14,2),
    ratio real,
    score double precision,
    done boolean,
    at timestamptz,
    local_at timestamp,
    day date,
    meta jsonb,
    raw json,
    uid uuid,
    tags text[],
    feeling mood,
    label short_text,
    "Weird Name" text,
    "weird_name" text
  );
  INSERT INTO notes (title, body, stars, big, price, ratio, score, done, at, local_at, day, meta, raw, uid, tags, feeling, label, "Weird Name", weird_name) VALUES
    ('first', 'hello', 3, 9007199254740993, 123456789012.34, 1.5, 0.1, true,
     '2026-01-02 03:04:05.123456+00', '2026-01-02 03:04:05.5', '2026-01-02',
     '{"n": 12345678901234567890, "nested": {"a": [1, 2.5, null]}}', '{"x": 1}',
     'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', '{a,"b c"}', 'happy', 'short', 'w1', 'w2'),
    ('second', NULL, NULL, -1, NULL, NULL, 'NaN', false, NULL, NULL, NULL, 'null', NULL, NULL, '{}', 'sad', NULL, NULL, NULL),
    ('third ☃ "quoted"', E'line\\nbreak', 32767, NULL, -0.5, 'Infinity', -1e300, NULL, '-infinity', NULL, 'infinity', '[]', '[1,"two"]', NULL, NULL, NULL, NULL, NULL, NULL);
  CREATE TABLE "tags list" (code text PRIMARY KEY, n integer NOT NULL);
  INSERT INTO "tags list" VALUES ('a', 1), ('b', 2);
`;

test('postgres_import_copies_schema_and_rows', async () => {
  const server = await startServer();
  const src = await sourceWith(NOTES);
  const r = await cli(['import', 'postgres', src.cliUrl, '--json'], { env: server.env });
  const byTarget = Object.fromEntries(r.json.tables.map(t => [t.target, t]));
  assert.equal(byTarget.notes.status, 'created');
  assert.equal(byTarget.notes.read, 3);
  assert.equal(byTarget.notes.written, 3);
  assert.equal(byTarget.tags_list.status, 'created', 'a table name with a space is renamed');
  assert.match(byTarget.tags_list.notes.join(' '), /renamed to tags_list/);

  // What Haystash DB now holds, through the admin API.
  const notes = await server.get('/admin/tables/notes');
  assert.equal(notes.pk, 'id');
  assert.equal(notes.row_count, 3);
  assert.equal(notes.access, 'private');
  const types = Object.fromEntries(notes.columns.map(c => [c.name, c.type]));
  assert.deepEqual(types, {
    id: 'bigint', title: 'text', body: 'text', stars: 'integer', big: 'bigint', price: 'numeric',
    ratio: 'double precision', score: 'double precision', done: 'boolean', at: 'timestamptz',
    local_at: 'timestamptz', day: 'date', meta: 'jsonb', raw: 'jsonb', uid: 'uuid', tags: 'jsonb',
    feeling: 'text', label: 'text', Weird_Name_2: 'text', weird_name: 'text',
  });
  const nullable = Object.fromEntries(notes.columns.map(c => [c.name, c.nullable]));
  assert.equal(nullable.title, false);
  assert.equal(nullable.body, true);
  const mapping = Object.fromEntries(byTarget.notes.columns.map(c => [c.source, c.name]));
  assert.equal(mapping.weird_name, 'weird_name', 'a valid name keeps its spelling');
  assert.equal(mapping['Weird Name'], 'Weird_Name_2', 'a name that would clash ignoring case is renamed, not merged');

  // Every value, compared as Postgres prints it, straight from the target database.
  const cols = `id::text, title, body, stars::text, big::text, price::text, ratio::text, score::text, done::text,
                at::text, day::text, meta::text, uid::text, feeling::text, label`;
  const before = await sql(src.url, `SET TimeZone = 'UTC'; SELECT ${cols}, raw::jsonb::text AS raw, (local_at AT TIME ZONE 'UTC')::text AS local_at, to_jsonb(tags)::text AS tags,
     "Weird Name" AS w1, weird_name AS w2 FROM notes ORDER BY id`);
  const after = await server.sql(`SET TimeZone = 'UTC'; SELECT ${cols}, raw::text AS raw, local_at::text AS local_at, tags::text AS tags,
     "Weird_Name_2" AS w1, weird_name AS w2 FROM notes ORDER BY id`);
  // The one difference: Haystash stores a JSON null as SQL NULL, also in a jsonb column
  // (SPEC §6.3). The summary counts it.
  assert.equal(before[1].meta, 'null');
  assert.equal(after[1].meta, null);
  before[1].meta = null;
  assert.match(byTarget.notes.notes.join(' '), /1 JSON null value in jsonb columns is stored as SQL NULL, as Haystash stores every JSON null/);
  assert.deepEqual(after, before);
  assert.equal(after[0].big, '9007199254740993', 'a bigint beyond 2^53 is exact');
  assert.equal(after[0].meta, '{"n": 12345678901234567890, "nested": {"a": [1, 2.5, null]}}', 'a JSON number beyond 2^64 is exact');
  assert.equal(after[0].at, '2026-01-02 03:04:05.123456+00', 'microseconds are kept');
  assert.equal(after[0].local_at, '2026-01-02 03:04:05.5+00', 'a timestamp without time zone is read as UTC');
  assert.equal(after[1].score, 'NaN');
  assert.equal(after[2].ratio, 'Infinity');

  const tags = await server.sql('SELECT code, n FROM tags_list ORDER BY code');
  assert.deepEqual(tags, [{ code: 'a', n: 1 }, { code: 'b', n: 2 }]);

  // The summary names the source without its password.
  const human = await cli(['import', 'postgres', src.cliUrl, '--dry-run'], { env: server.env });
  assert.match(human.stdout, new RegExp(`postgres://127.0.0.1:54329/${src.name}`));
});

test('postgres import refuses what it cannot copy faithfully, and says so', async () => {
  const server = await startServer();
  const src = await sourceWith(`
    CREATE TABLE pairs (a int, b int, note text, PRIMARY KEY (a, b));
    INSERT INTO pairs VALUES (1, 2, 'x');
    CREATE TABLE keyless (note text);
    CREATE TABLE blobs (id int PRIMARY KEY, data bytea, span interval, name text);
    INSERT INTO blobs VALUES (1, '\\xdeadbeef', '1 day', 'one'), (2, NULL, NULL, 'two');
    CREATE TABLE owned (id int PRIMARY KEY, owner text, author text);
  `);
  const r = await cli(['import', 'postgres', src.cliUrl, '--owner', 'owned=author', '--json'], { env: server.env }, 1);
  const t = Object.fromEntries(r.json.tables.map(x => [x.target, x]));
  assert.equal(t.pairs.status, 'refused');
  assert.match(t.pairs.error, /composite primary key \(a, b\)/);
  assert.match(t.pairs.error, /single-column key/);
  assert.equal(t.keyless.status, 'refused');
  assert.match(t.keyless.error, /no primary key/);
  assert.equal(t.blobs.status, 'refused');
  assert.match(t.blobs.error, /blobs\.data \(bytea\)/);
  assert.match(t.blobs.error, /blobs\.span \(interval\)/);
  assert.match(t.blobs.error, /--skip-columns blobs\.data,blobs\.span/);
  assert.equal(t.owned.status, 'refused');
  assert.match(t.owned.error, /already has a column named "owner"/);
  const human = await runCli(['import', 'postgres', src.cliUrl, '--owner', 'owned=author'], { env: server.env });
  assert.match(human.stdout, /Refused: .*composite primary key/);

  // Nothing was created for the refused tables.
  assert.deepEqual(await server.sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"), []);

  // Leaving the columns out imports the rest, and says which were left out.
  const ok = await cli(['import', 'postgres', src.cliUrl, '--tables', 'blobs', '--skip-columns', 'blobs.data,blobs.span', '--json'], { env: server.env });
  assert.equal(ok.json.tables[0].status, 'created');
  assert.match(ok.json.tables[0].notes.join('\n'), /data: skipped \(--skip-columns\)/);
  assert.deepEqual(await server.sql('SELECT * FROM blobs ORDER BY id'), [{ id: 1, name: 'one' }, { id: 2, name: 'two' }]);
});

test('postgres --dry-run changes nothing', async () => {
  const server = await startServer();
  const src = await sourceWith(NOTES);
  const r = await cli(['import', 'postgres', src.cliUrl, '--dry-run'], { env: server.env });
  assert.match(r.stdout, /Dry run/);
  assert.match(r.stdout, /local_at\s+local_at\s+timestamptz\s+yes\s+timestamp without time zone: values read as UTC/);
  assert.match(r.stdout, /Weird Name\s+Weird_Name_2/);
  assert.match(r.stdout, /notes\s+planned/);
  assert.deepEqual(await server.sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"), []);
  assert.equal((await server.get('/admin/overview')).tables, 0);
});

test('rerun_skips_existing', async () => {
  const server = await startServer();
  const src = await sourceWith(NOTES);
  await cli(['import', 'postgres', src.cliUrl, '--tables', 'notes'], { env: server.env });
  await server.sql("UPDATE notes SET body = 'changed in Haystash' WHERE id = 1");

  // A second run reports the table and leaves it alone.
  const again = await cli(['import', 'postgres', src.cliUrl, '--tables', 'notes', '--json'], { env: server.env });
  assert.equal(again.json.tables[0].status, 'exists');
  assert.equal(again.json.tables[0].written, 0);
  assert.match(again.json.tables[0].notes.join(' '), /already exists.*--append/);
  assert.equal((await server.get('/admin/tables/notes')).row_count, 3);

  // New source rows, then --append: only they are added; rows already there are not replaced.
  await sql(src.url, "INSERT INTO notes (title) VALUES ('fourth'), ('fifth')");
  const appended = await cli(['import', 'postgres', src.cliUrl, '--tables', 'notes', '--append', '--json', '--batch-rows', '2'], { env: server.env });
  const t = appended.json.tables[0];
  assert.equal(t.status, 'appended');
  assert.equal(t.read, 5);
  assert.equal(t.written, 2);
  assert.equal(t.already_present, 3);
  assert.equal(t.batches, 3, 'five rows in batches of two: three requests, none sent again');
  assert.match(t.notes.join(' '), /3 rows were already there and were left as they are/);
  assert.equal((await server.get('/admin/tables/notes')).row_count, 5);
  assert.deepEqual(await server.sql('SELECT title FROM notes WHERE id > 3 ORDER BY id'), [{ title: 'fourth' }, { title: 'fifth' }]);
  assert.deepEqual(await server.sql('SELECT body FROM notes WHERE id = 1'), [{ body: 'changed in Haystash' }]);

  // And once more: everything is there.
  const third = await cli(['import', 'postgres', src.cliUrl, '--tables', 'notes', '--append', '--json'], { env: server.env });
  assert.equal(third.json.tables[0].written, 0);
  assert.equal(third.json.tables[0].already_present, 5);
});

test('rows are sent in batches small enough for the server', async () => {
  const server = await startServer();
  const src = await sourceWith(`
    CREATE TABLE wide (id int PRIMARY KEY, blob text NOT NULL);
    INSERT INTO wide SELECT i, repeat(md5(i::text), 6400) FROM generate_series(1, 60) i;  -- 200 KB a row, 12 MB in all
  `);
  const r = await cli(['import', 'postgres', src.cliUrl, '--json'], { env: server.env });
  const t = r.json.tables[0];
  assert.equal(t.written, 60);
  assert.ok(t.batches >= 3, `12 MB needs at least 3 requests under the 8 MiB limit, got ${t.batches}`);
  const [a] = await sql(src.url, 'SELECT md5(string_agg(blob, \'\' ORDER BY id)) AS h FROM wide');
  const [b] = await server.sql('SELECT md5(string_agg(blob, \'\' ORDER BY id)) AS h FROM wide');
  assert.equal(b.h, a.h);
  assert.equal((await allRows(server, 'wide')).length, 60);
});

test('no secret is printed, whatever goes wrong', async () => {
  const server = await startServer();
  // A wrong admin token given as a flag: warned about, refused, never echoed.
  const wrong = 'wrong-admin-token-5531';
  secrets.add(wrong);
  const r = await runCli(['status', '--admin-token', wrong, '--url', server.url]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /shell history/);
  assert.match(r.stderr, /admin token was refused/);
  // A source that cannot be reached, with a password in its URL.
  const bad = await runCli(['import', 'postgres', `postgres://someone:${SOURCE_PW}@127.0.0.1:1/nothing`], { env: server.env });
  assert.equal(bad.code, 1);
  assert.match(bad.stderr, /could not connect to the Postgres source postgres:\/\/127\.0\.0\.1:1\/nothing/);
  // Importing a table that holds password hashes: warned about, and no hash is printed.
  const src = await createDatabase();
  const hash = '$2b$04$abcdefghijklmnopqrstuuJ2Yw0d3p8mQm1f5o3lHq8nGx8m7mQ2a';
  secrets.add(hash);
  await sql(src.url, 'CREATE TABLE accounts (id int PRIMARY KEY, email text, "passwordHash" text)');
  await sql(src.url, 'INSERT INTO accounts VALUES (1, $1, $2)', ['a@example.com', hash]);
  const accounts = await cli(['import', 'postgres', withPassword(src.url)], { env: server.env });
  assert.match(accounts.stdout, /passwordHash looks like a column of password hashes: .*--skip-columns/);
  // status works and prints the overview.
  const ok = await cli(['status'], { env: server.env });
  assert.match(ok.stdout, /Tables:\s+1/);
  assert.match(ok.stdout, /Connection:\s+http to this machine/);
  // http to a host other than localhost is warned about (nothing listens there).
  const remote = await runCli(['status', '--url', 'http://0.0.0.0:1'], { env: { HAYSTASH_ADMIN_TOKEN: server.token } });
  assert.match(remote.stderr, /plain http/);
});
