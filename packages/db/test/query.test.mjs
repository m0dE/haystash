// The query builder: the exact request every method makes, and the { data, error } shape.
// No server: an injected fetch records each request and answers with canned responses.

import assert from 'node:assert/strict';
import test from 'node:test';
import { createClient, createServiceClient, isLocked } from '../db.js';
import { cannedFetch, emptyManifest } from './support.mjs';

const URL_ = 'https://db.test';

/** A device client whose server has nothing locked yet; `rows` answers every data request. */
async function client(answer = () => ({ body: { rows: [] } })) {
  const f = cannedFetch(req => (req.path === '/v1/manifest' ? emptyManifest : answer(req)));
  const db = await createClient(URL_ + '/', { fetch: f });
  return { db, f, data: () => f.data().filter(c => c.path !== '/v1/manifest') };
}

test('select builds the documented query string', async () => {
  const { db, data } = await client();
  const r = await db.from('notes').select('*').eq('archived', false).order('created_at', { ascending: false }).limit(20);
  assert.deepEqual(r, { data: [], error: null });
  const [req] = data();
  assert.equal(req.method, 'GET');
  assert.equal(req.url, `${URL_}/v1/rows/notes?select=*&archived=eq.false&order=created_at.desc&limit=20`);
  assert.equal(req.body, undefined);
  assert.equal(req.headers.authorization, undefined, 'signed out: no credentials');
  assert.equal(req.headers['x-haystash-manifest'], undefined, 'reads carry no precondition');
});

test('every filter, ordering and range', async () => {
  const { db, data } = await client();
  await db.from('notes').select('id, title')
    .eq('a', 1).neq('b', 'x').gt('c', 2).gte('d', 3).lt('e', 4).lte('f', 5)
    .like('g', 'Mon%').ilike('h', '%day').in('i', ['x', 'y', 3]).is('j', null).is('k', 'not null')
    .order('title').order('created_at', { ascending: false })
    .range(10, 19);
  assert.equal(
    data()[0].url,
    `${URL_}/v1/rows/notes?select=id,title&a=eq.1&b=neq.x&c=gt.2&d=gte.3&e=lt.4&f=lte.5` +
      '&g=like.Mon%25&h=ilike.%25day&i=in.(x,y,3)&j=is.null&k=not.is.null' +
      '&order=title.asc,created_at.desc&limit=10&offset=10',
  );
  await db.from('notes').select(['id', 'body']).eq('title', 'a&b c/d').limit(1);
  assert.equal(data()[1].url, `${URL_}/v1/rows/notes?select=id,body&title=eq.a%26b%20c%2Fd&limit=1`);
  const when = new Date('2026-12-03T10:00:00Z');
  await db.from('my table').gte('created_at', when);
  assert.equal(data()[2].url, `${URL_}/v1/rows/my%20table?select=*&created_at=gte.2026-12-03T10%3A00%3A00.000Z`);
});

test('insert, update and delete', async () => {
  const { db, data } = await client(req => ({ status: req.method === 'POST' ? 201 : 200, body: { rows: [{ id: 'r1', ...req.body }] } }));

  const one = await db.from('notes').insert({ title: 'Monday', body: 'hello' });
  assert.deepEqual(one, { data: [{ id: 'r1', title: 'Monday', body: 'hello' }], error: null });
  let req = data()[0];
  assert.equal(req.method, 'POST');
  assert.equal(req.url, `${URL_}/v1/rows/notes`);
  assert.deepEqual(req.body, { title: 'Monday', body: 'hello' }, 'an object stays an object');
  assert.equal(req.headers['content-type'], 'application/json');
  assert.equal(req.headers['x-haystash-manifest'], '0', 'every write carries the manifest version');

  await db.from('notes').insert([{ title: 'a' }, { title: 'b' }]);
  assert.deepEqual(data()[1].body, [{ title: 'a' }, { title: 'b' }]);

  await db.from('notes').update({ title: 'Tuesday' }).eq('id', 'r1');
  req = data()[2];
  assert.equal(req.method, 'PATCH');
  assert.equal(req.url, `${URL_}/v1/rows/notes?id=eq.r1`);
  assert.deepEqual(req.body, { title: 'Tuesday' });
  assert.equal(req.headers['x-haystash-manifest'], '0');

  await db.from('notes').delete().eq('id', 'r1').eq('owner', 'u1');
  req = data()[3];
  assert.equal(req.method, 'DELETE');
  assert.equal(req.url, `${URL_}/v1/rows/notes?id=eq.r1&owner=eq.u1`);
  assert.equal(req.body, undefined);
  assert.equal(req.headers['x-haystash-manifest'], '0');
});

test('mistakes are errors before any request', async () => {
  const { db, data } = await client();
  const cases = [
    [db.from('notes').update({ title: 'x' }), 'filter_required'],
    [db.from('notes').delete(), 'filter_required'],
    [db.from('notes').in('id', ['a,b']), 'bad_filter'],
    [db.from('notes').is('id', false), 'bad_filter'],
    [db.from('notes').insert({}).delete(), 'bad_query'],
  ];
  for (const [q, code] of cases) {
    const r = await q;
    assert.deepEqual(Object.keys(r).sort(), ['data', 'error']);
    assert.equal(r.data, null);
    assert.equal(r.error.code, code);
    assert.equal(r.error.status, 0);
    assert.equal(typeof r.error.message, 'string');
  }
  assert.equal(data().length, 0);
});

test('single and maybeSingle', async () => {
  let rows = [];
  const { db } = await client(() => ({ body: { rows } }));
  rows = [{ id: 1 }];
  assert.deepEqual(await db.from('t').select().single(), { data: { id: 1 }, error: null });
  assert.deepEqual(await db.from('t').select().maybeSingle(), { data: { id: 1 }, error: null });
  rows = [];
  assert.equal((await db.from('t').select().single()).error.code, 'not_one_row');
  assert.deepEqual(await db.from('t').select().maybeSingle(), { data: null, error: null });
  rows = [{ id: 1 }, { id: 2 }];
  for (const q of [db.from('t').select().single(), db.from('t').select().maybeSingle()]) {
    const r = await q;
    assert.equal(r.data, null);
    assert.equal(r.error.code, 'not_one_row');
  }
});

test('API and network errors come back as { data: null, error }', async () => {
  let answer = { status: 400, body: { error: 'locked_column', message: 'notes.body is locked' } };
  const { db } = await client(() => answer);
  assert.deepEqual(await db.from('notes').select().eq('body', 'x'), {
    data: null,
    error: { code: 'locked_column', message: 'notes.body is locked', status: 400 },
  });
  answer = { status: 502, body: 'not json' };
  assert.deepEqual((await db.from('notes').select()).error, { code: 'http_502', message: 'the server answered 502', status: 502 });
  answer = { throw: true };
  assert.deepEqual((await db.from('notes').select()).error, { code: 'network', message: 'could not reach the server', status: 0 });
  answer = { body: { nope: 1 } };
  assert.equal((await db.from('notes').select()).error.code, 'bad_response');
});

test('a write refused as manifest_stale is retried once after a refresh', async () => {
  let stale = 1;
  const { db, f, data } = await client(req => {
    if (stale-- > 0) return { status: 409, body: { error: 'manifest_stale', message: 'stale' } };
    return { status: 201, body: { rows: [req.body] } };
  });
  const manifests = () => f.calls.filter(c => c.path === '/v1/manifest').length;
  assert.equal(manifests(), 1);
  assert.deepEqual(await db.from('notes').insert({ title: 'x' }), { data: [{ title: 'x' }], error: null });
  assert.equal(manifests(), 2, 'refreshed before the retry');
  assert.equal(data().length, 2);

  stale = 5;
  const r = await db.from('notes').insert({ title: 'y' });
  assert.equal(r.error.code, 'manifest_stale');
  assert.equal(r.error.status, 409);
  assert.equal(data().length, 4, 'only once');

  stale = 5;
  await db.from('notes').select();
  assert.equal(data().length, 5, 'reads are not retried');
});

test('createClient fails plainly when the server cannot be reached', async () => {
  const f = cannedFetch(() => ({ throw: true }));
  await assert.rejects(createClient(URL_, { fetch: f }), e => e.code === 'network' && e.name === 'HaystashError');
});

test('service client: same builder, apikey, no WebAssembly', async () => {
  let n = 0;
  const f = cannedFetch(req => {
    n++;
    if (req.method === 'POST' && req.headers['x-haystash-manifest'] !== '4') {
      return { status: 409, body: { error: 'manifest_stale' }, headers: { 'x-haystash-manifest': '4' } };
    }
    return { status: 200, body: { rows: [{ id: 1, body: 'hs1.k.1.AAAA' }] }, headers: { 'x-haystash-manifest': '4' } };
  });
  const db = createServiceClient(URL_, 'hsk_test', { fetch: f });
  const r = await db.from('notes').select('id,body').eq('id', 1);
  assert.deepEqual(r, { data: [{ id: 1, body: 'hs1.k.1.AAAA' }], error: null });
  assert.equal(f.calls[0].url, `${URL_}/v1/rows/notes?select=id,body&id=eq.1`);
  assert.equal(f.calls[0].headers.apikey, 'hsk_test');
  assert.equal(f.calls[0].headers.authorization, undefined);
  // Writes carry the latest version the server reported, and a stale one is retried once.
  const w = await db.from('notes').insert({ body: null });
  assert.equal(w.error, null);
  assert.equal(n, 2);
  const stale = createServiceClient(URL_, 'hsk_test', { fetch: f });
  await stale.from('notes').insert({ body: null });
  assert.deepEqual(f.calls.slice(2).map(c => c.headers['x-haystash-manifest']), ['0', '4']);
});

test('isLocked recognises cells only', () => {
  for (const v of ['hs1.k.1.AbC-_9', 'hs1.s.12.xyz', 'hs0."waiting"', 'hs0.{"a":1}']) assert.equal(isLocked(v), true, v);
  for (const v of ['hello', 'hs1.x.1.aa', 'hs1.k.1.', 'hs1.k.01a.aa', 'hs1.k.1.a b', null, 3, { a: 1 }, undefined]) {
    assert.equal(isLocked(v), false, String(v));
  }
});
