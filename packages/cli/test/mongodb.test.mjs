// haystash import mongodb: type mapping by a full scan, names, refusals, dry run.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import mongodb from 'mongodb';
import { startServer, startMongo, mongoDbName, cli, runCli } from './helpers.mjs';

const { ObjectId, Long, Decimal128, Binary, UUID, Timestamp } = mongodb;

test('mongodb_import_maps_types', async () => {
  const server = await startServer();
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  const db = client.db(dbName);
  const ref = new ObjectId('6571c0a2e4b19f3d2a8c1001');
  const ids = [new ObjectId('65a3f7d1b2c84e0f9d6a2002'), new ObjectId('66010b9e7c3d5a4f8e1b3003'), new ObjectId('66d2e4a8f1b07c3e5a9d4004')];
  const uuid = new UUID('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11');
  await db.collection('things').insertMany([
    {
      _id: ids[0], name: 'a', count: 1, ratio: 1.5, big: Long.fromString('9007199254740993'),
      dec: Decimal128.fromString('12345678901234567890.123'), when: new Date('2026-01-02T03:04:05.678Z'), flag: true,
      nested: { a: 1, ref, at: new Date('2026-05-06T07:08:09.010Z'), deep: { x: [1, 2] }, huge: Long.fromString('9223372036854775807') },
      list: [1, 'two', ref], who: ref, mixed: 'str', token: uuid,
    },
    { _id: ids[1], name: 'b', count: 2, ratio: 2, big: Long.fromNumber(5), when: new Date('2026-03-04T00:00:00Z'), flag: false, mixed: 42, who: '6571C0A2E4B19F3D2A8C1001' },
    { _id: ids[2], name: null, count: 3, ratio: -0.25, mixed: true },
  ]);
  // _id kinds: strings of 24 hex characters are lowercased like ObjectIds; numbers become digits.
  await db.collection('codes').insertMany([{ _id: 'ABCDEF0123456789ABCDEF01', v: 1 }, { _id: 7, v: 2 }, { _id: 'plain', v: 3 }]);

  const r = await cli(['import', 'mongodb', uri, '--db', dbName, '--json'], { env: server.env });
  const t = Object.fromEntries(r.json.tables.map(x => [x.target, x]));
  assert.equal(t.things.status, 'created');
  assert.equal(t.things.written, 3);
  assert.match(t.things.notes.join('\n'), /mixed: mixed types \(bool, int, string\): stored as JSON/);

  const table = await server.get('/admin/tables/things');
  assert.equal(table.pk, 'id');
  assert.deepEqual(Object.fromEntries(table.columns.map(c => [c.name, c.type])), {
    id: 'text', big: 'bigint', count: 'bigint', dec: 'numeric', flag: 'boolean', list: 'jsonb', mixed: 'jsonb',
    name: 'text', nested: 'jsonb', ratio: 'double precision', token: 'uuid', when: 'timestamptz', who: 'text',
  });

  const rows = await server.sql(`SET TimeZone = 'UTC'; SELECT id, name, count::text, ratio::text, big::text, dec::text, "when"::text, flag,
      nested::text, list::text, who, mixed::text, token::text FROM things ORDER BY id`);
  assert.deepEqual(rows, [
    {
      id: '65a3f7d1b2c84e0f9d6a2002', name: 'a', count: '1', ratio: '1.5', big: '9007199254740993',
      dec: '12345678901234567890.123', when: '2026-01-02 03:04:05.678+00', flag: true,
      nested: '{"a": 1, "at": "2026-05-06T07:08:09.010Z", "ref": "6571c0a2e4b19f3d2a8c1001", "deep": {"x": [1, 2]}, "huge": 9223372036854775807}',
      list: '[1, "two", "6571c0a2e4b19f3d2a8c1001"]', who: '6571c0a2e4b19f3d2a8c1001', mixed: '"str"',
      token: 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    },
    {
      id: '66010b9e7c3d5a4f8e1b3003', name: 'b', count: '2', ratio: '2', big: '5', dec: null,
      when: '2026-03-04 00:00:00+00', flag: false, nested: null, list: null,
      // A string that is not an id field keeps its spelling; only ids are lowercased.
      who: '6571C0A2E4B19F3D2A8C1001', mixed: '42', token: null,
    },
    {
      id: '66d2e4a8f1b07c3e5a9d4004', name: null, count: '3', ratio: '-0.25', big: null, dec: null, when: null,
      flag: null, nested: null, list: null, who: null, mixed: 'true', token: null,
    },
  ]);
  assert.deepEqual(await server.sql('SELECT id, v FROM codes ORDER BY v'), [
    { id: 'abcdef0123456789abcdef01', v: '1' },
    { id: '7', v: '2' },
    { id: 'plain', v: '3' },
  ]);
});

test('mongodb field names that are not column names are renamed by the rule, never merged', async () => {
  const server = await startServer();
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  const long = 'x'.repeat(70);
  await client.db(dbName).collection('odd.names').insertOne({
    _id: new ObjectId(), id: 'mine', userName: 'A', username: 'b', 'a.b': 1, a_b: 2, '2fa': true, [long]: 'long', 'émoji ok': 'e',
  });
  const r = await cli(['import', 'mongodb', uri, '--db', dbName, '--json'], { env: server.env });
  const t = r.json.tables[0];
  assert.equal(t.target, 'odd_names');
  const map = Object.fromEntries(t.columns.map(c => [c.source, c.name]));
  assert.deepEqual(map, {
    _id: 'id', id: 'id_2', userName: 'userName', username: 'username_2', a_b: 'a_b', 'a.b': 'a_b_2',
    '2fa': '_2fa', [long]: 'x'.repeat(55), 'émoji ok': '_moji_ok',
  });
  for (const c of t.columns.filter(c => c.source !== c.name && c.source !== '_id')) assert.match(c.note, /renamed to/);
  const [row] = await server.sql('SELECT * FROM odd_names');
  assert.equal(row.id_2, 'mine');
  assert.equal(row.userName, 'A');
  assert.equal(row.username_2, 'b');
  assert.equal(row.a_b, '2');
  assert.equal(row.a_b_2, '1');
  // The dry run shows the same mapping.
  const dry = await cli(['import', 'mongodb', uri, '--db', dbName, '--dry-run', '--append'], { env: server.env });
  assert.match(dry.stdout, /a\.b\s+a_b_2\s+bigint/);
});

test('mongodb values with no column type are refused unless skipped; --dry-run changes nothing', async () => {
  const server = await startServer();
  const { uri, client } = await startMongo();
  const dbName = mongoDbName();
  await client.db(dbName).collection('files').insertMany([
    { _id: 1, name: 'a', data: new Binary(Buffer.from('hello')), stamp: new Timestamp({ t: 1, i: 1 }) },
    { _id: 2, name: 'b' },
  ]);
  const dry = await cli(['import', 'mongodb', uri, '--db', dbName, '--dry-run', '--json'], { env: server.env }, 1);
  assert.equal(dry.json.tables[0].status, 'refused');
  assert.match(dry.json.tables[0].error, /data holds Binary data; stamp holds BSON Timestamps/);
  assert.match(dry.json.tables[0].error, /--skip-columns files\.data,files\.stamp/);
  const planned = await cli(['import', 'mongodb', uri, '--db', dbName, '--dry-run', '--skip-columns', 'files.data,files.stamp'], { env: server.env });
  assert.match(planned.stdout, /files\s+files\s+planned/);
  assert.equal((await server.get('/admin/overview')).tables, 0);
  assert.deepEqual(await server.sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"), []);

  // A wrong password in the URI: refused, and the password is not printed.
  const bad = await runCli(['import', 'mongodb', uri.replace('mongodb://', 'mongodb://someone:Mongo-Secret-pw-99@'), '--db', dbName], { env: server.env });
  assert.equal(bad.code, 1);
  assert.doesNotMatch(bad.stdout + bad.stderr, /Mongo-Secret-pw-99/);
  assert.match(bad.stderr, /could not connect to the MongoDB source/);
});
