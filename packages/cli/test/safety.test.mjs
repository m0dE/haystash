// What the security review asked of the tool (task-12b L5 to L8): no redirects with the token,
// no second statement through --where, source URLs outside argv, no raw control characters from
// a source on the terminal.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createIo } from '../src/output.js';
import { startServer, createDatabase, sql, cli, runCli, secrets, fakeServer } from './helpers.mjs';

const SOURCE_PW = 'Src-Secret-pw-5520';
secrets.add(SOURCE_PW);
const withPassword = url => url.replace('postgres://haystash@', `postgres://haystash:${SOURCE_PW}@`);
// For commands that never reach the server (import users --dry-run).
const NO_SERVER = { HAYSTASH_URL: 'http://127.0.0.1:9', HAYSTASH_ADMIN_TOKEN: 'not-used-token-0000' };

test('L8: a redirect is an error and the admin token is not sent on', async () => {
  const token = `redirect-test-${randomBytes(12).toString('hex')}`;
  secrets.add(token);
  const elsewhere = await fakeServer(() => ({ status: 200, body: { project: 'p', postgres: '17', tables: 0 } }));
  const redirector = await fakeServer(r => ({ status: 307, headers: { location: elsewhere.url + r.path } }));
  const r = await runCli(['status'], { env: { HAYSTASH_URL: redirector.url, HAYSTASH_ADMIN_TOKEN: token } });
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stderr, /answered with a redirect/);
  assert.equal(redirector.requests.length, 1, 'a redirect is not retried');
  assert.equal(elsewhere.requests.length, 0, 'the redirect was not followed');
});

test('L6: import users --where cannot run a second statement against the source', async () => {
  const src = await createDatabase();
  await sql(src.url, `CREATE TABLE users (id text PRIMARY KEY, email text, pw text);
    INSERT INTO users VALUES ('u1', 'one@example.com', 'x'), ('u2', 'two@example.com', 'y')`);
  const r = await runCli(['import', 'users', '--from', src.url, '--source', 'users', '--id', 'id', '--email', 'email', '--hash', 'pw',
    '--where', 'true); COMMIT; DELETE FROM users; --', '--dry-run'], { env: NO_SERVER });
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stderr, /the source refused the query \(check --where\)/);
  assert.deepEqual(await sql(src.url, 'SELECT count(*)::int AS n FROM users'), [{ n: 2 }], 'the source is unchanged');
  // An ordinary condition still works.
  const ok = await cli(['import', 'users', '--from', src.url, '--source', 'users', '--id', 'id', '--email', 'email', '--hash', 'pw',
    '--where', "id <> 'u2'", '--dry-run', '--json'], { env: NO_SERVER });
  assert.equal(ok.json.read, 1);
});

test('L5: the source URL can come from HAYSTASH_SOURCE_URL or a file; a password in argv is warned about', async () => {
  const src = await createDatabase();
  await sql(src.url, "CREATE TABLE users (id text PRIMARY KEY, email text, pw text); INSERT INTO users VALUES ('u1', 'one@example.com', 'x')");
  const url = withPassword(src.url);
  const users = ['import', 'users', '--source', 'users', '--id', 'id', '--email', 'email', '--hash', 'pw', '--dry-run', '--json'];
  const WARNING = /warning: the source URL on the command line puts its password in your shell history and the process list; prefer HAYSTASH_SOURCE_URL or --source-url-file/g;

  const fromEnv = await cli(users, { env: { ...NO_SERVER, HAYSTASH_SOURCE_URL: url } });
  assert.equal(fromEnv.json.read, 1);
  assert.doesNotMatch(fromEnv.stderr, WARNING);

  const dir = mkdtempSync(join(tmpdir(), 'hs-cli-url-'));
  try {
    const file = join(dir, 'source-url');
    writeFileSync(file, `${url}\n`, { mode: 0o600 });
    const fromFile = await cli([...users, '--source-url-file', file], { env: NO_SERVER });
    assert.equal(fromFile.json.read, 1);
    assert.doesNotMatch(fromFile.stderr, WARNING);
    // Two sources at once is a usage error.
    const both = await runCli([...users, '--source-url-file', file, '--from', url], { env: NO_SERVER });
    assert.equal(both.code, 1);
    assert.match(both.stderr, /give the source once/);
    const missing = await runCli([...users, '--source-url-file', join(dir, 'nope')], { env: NO_SERVER });
    assert.equal(missing.code, 1);
    assert.match(missing.stderr, /could not read --source-url-file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const inArgv = await cli([...users, '--from', url], { env: NO_SERVER });
  assert.equal(inArgv.json.read, 1);
  assert.equal(inArgv.stderr.match(WARNING)?.length, 1, `one warning:\n${inArgv.stderr}`);
  const noPassword = await cli([...users, '--from', src.url], { env: NO_SERVER });
  assert.doesNotMatch(noPassword.stderr, WARNING);

  // import postgres takes the URL from the environment as well.
  const server = await startServer();
  const rows = await cli(['import', 'postgres', '--json'], { env: { ...server.env, HAYSTASH_SOURCE_URL: url } });
  assert.equal(rows.json.tables[0].status, 'created');
  assert.equal(rows.json.tables[0].written, 1);
});

test('L7: control characters from a source are escaped in everything the tool prints', async () => {
  // The one function: every stream, every kind of line.
  let out = '';
  let err = '';
  const io = createIo({ stdout: { write: s => { out += s; } }, stderr: { write: s => { err += s; } } });
  const evil = 'a\x1b[2Jb\rc\x07d\x9be‮f\x7fg';
  io.print(`name: ${evil}\nnext line`);
  io.warn(evil);
  io.error(evil);
  io.progress(evil);
  // eslint-disable-next-line no-control-regex
  const raw = /[\x00-\x09\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]/;
  assert.doesNotMatch(out + err, raw);
  assert.equal(out, 'name: a\\u001b[2Jb\\u000dc\\u0007d\\u009be\\u202ef\\u007fg\nnext line\n');
  assert.equal(err.split('\n').filter(Boolean).length, 3);
  // --json output stays valid JSON with the same value (JSON.stringify leaves DEL and C1 raw).
  out = '';
  io.print(JSON.stringify({ name: evil }));
  assert.equal(JSON.parse(out).name, evil);

  // From a real source: a table name with an escape sequence in a refusal.
  const server = await startServer();
  const src = await createDatabase();
  await sql(src.url, 'CREATE TABLE "evil\x1b[31mred" (x int)');
  const r = await runCli(['import', 'postgres', src.url], { env: server.env });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /public\.evil\\u001b\[31mred has no primary key/);
  assert.doesNotMatch(r.stdout + r.stderr, raw);
});
