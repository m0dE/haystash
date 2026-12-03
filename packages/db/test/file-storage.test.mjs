// fileStorage (Node): values survive between runs of a script, in a file only its owner can
// read, replaced atomically; and two runs of one script are one device.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { fileStorage } from '../db.js';
import { startGate } from './support.mjs';

const run = promisify(execFile);
let dir;
let gate;
before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'haystash-file-storage-'));
  gate = await startGate();
  await gate.advance([['notes', 'body', 'text', 'locked']]);
});
after(async () => {
  await gate?.stop();
  if (dir) await rm(dir, { recursive: true, force: true });
});

test('file storage round-trips, in a file only its owner can read, with no temporary file left', async () => {
  const path = join(dir, 'rt.json');
  const s = fileStorage(path);
  assert.equal(await s.get('k'), null, 'no file yet');
  await Promise.all([s.set('a', '1'), s.set('b', '{"x":2}'), s.set('c', '3')]);
  await s.delete('c');
  await s.delete('never set');
  const again = fileStorage(path); // as a later run would
  assert.equal(await again.get('a'), '1');
  assert.equal(await again.get('b'), '{"x":2}');
  assert.equal(await again.get('c'), null);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual((await readdir(dir)).filter(n => n.startsWith('rt.json')), ['rt.json']);
});

test('a file that is there but cannot be read is storage_unreadable', async () => {
  const path = join(dir, 'bad.json');
  await writeFile(path, '{"half');
  await assert.rejects(fileStorage(path).get('k'), e => e.code === 'storage_unreadable');
  await writeFile(path, '{"k":1}');
  await assert.rejects(fileStorage(path).get('k'), e => e.code === 'storage_unreadable');
});

// One run of a script: a client on `fileStorage(file)` with persistSession. Step 1 signs up;
// step 2 reports whether it resumed, then signs out and in again with the password.
const SCRIPT = `
const { createClient, fileStorage } = await import(process.env.DB);
const { cannedFetch } = await import(process.env.SUPPORT);
const f = cannedFetch(() => ({ body: { rows: [] } }), process.env.GATE);
const db = await createClient(process.env.GATE, { fetch: f, storage: fileStorage(process.env.FILE), persistSession: true });
const out = { resumed: db.auth.user?.email ?? null };
const creds = { email: process.env.EMAIL, password: process.env.PW };
if (process.env.STEP === '1') {
  out.error = (await db.auth.signUp(creds)).error?.code ?? null;
} else {
  await db.auth.signOut();
  const r = await db.auth.signIn(creds);
  out.error = r.error?.code ?? null;
  out.status = r.data?.status ?? null;
}
out.enrolments = f.calls.filter(c => c.method === 'POST' && ['/gate/v1/signup', '/gate/v1/devices'].includes(c.path)).length;
console.log(JSON.stringify(out));
process.exit(0);
`;

async function script(step, file, email) {
  const env = {
    ...process.env,
    STEP: String(step),
    FILE: file,
    EMAIL: email,
    PW: 'a long enough password',
    GATE: gate.url,
    DB: new URL('../db.js', import.meta.url).href,
    SUPPORT: new URL('./support.mjs', import.meta.url).href,
  };
  const { stdout } = await run(process.execPath, ['--input-type=module', '-e', SCRIPT], { env, timeout: 60_000 });
  return JSON.parse(stdout.trim().split('\n').at(-1));
}

test('two runs of a script share one device', async () => {
  const file = join(dir, 'device.json');
  const email = `file-${Date.now()}@x.test`;
  const first = await script(1, file, email);
  assert.deepEqual(first, { resumed: null, error: null, enrolments: 1 });
  assert.equal((await stat(file)).mode & 0o777, 0o600);

  const second = await script(2, file, email);
  assert.equal(second.resumed, email, 'the second run resumed the stored session');
  assert.equal(second.error, null);
  assert.equal(second.status, 'signed_in', 'the same device: not new_device');
  assert.equal(second.enrolments, 0, 'nothing was enrolled again');
});
