// The whole walkthrough against a real mongod and a real Haystash DB server: seed, before,
// migrate, after (twice for one player, once for another), then a second migrate.
//
// Needs: the server built (cargo build -p haystash-db), the pg-dev cluster (scripts/pg-dev.sh),
// mongod on the PATH, and npm ci in packages/cli and in apps/migrate-demo. The server, its
// database, mongod and the device files are private to this test and removed afterwards
// (packages/cli/test/helpers.mjs).

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServer, startMongo, mongoDbName } from '../../../packages/cli/test/helpers.mjs';
import { createClient } from '@haystash/db';
import { USERS, PROFILES } from '../data.mjs';

const dir = fileURLToPath(new URL('..', import.meta.url));
const PRIVATE = ['realName', 'birthDate', 'privateNotes'];

function run(script, args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [join(dir, script), ...args], {
      cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { out += d; });
    child.on('error', reject);
    child.on('exit', code => resolve({ code, out }));
  });
}

async function ok(script, args, env) {
  const r = await run(script, args, env);
  assert.equal(r.code, 0, `node ${script} ${args.join(' ')} exited ${r.code}:\n${r.out}`);
  return r.out;
}

/** The private values of one seeded player, as text. */
const textsOf = key => {
  const p = PROFILES[key];
  return [p.realName, p.birthDate.toISOString().slice(0, 10), p.privateNotes].filter(Boolean);
};

test('migrate-demo: seed, before, migrate, after; old passwords work and no private plaintext is left', async () => {
  const server = await startServer();
  const { uri } = await startMongo();
  const state = mkdtempSync(join(tmpdir(), 'hs-migrate-demo-'));
  after(() => rmSync(state, { recursive: true, force: true }));
  const env = {
    MONGO_URL: `${uri}${mongoDbName()}`,
    HAYSTASH_URL: server.url,
    HAYSTASH_ADMIN_TOKEN: server.token,
    HAYSTASH_PG_URL: server.db.url,
    MIGRATE_DEMO_STATE: state,
  };
  const stored = () => server.sql('SELECT owner, "displayName", "realName", "birthDate", "privateNotes" FROM profiles ORDER BY owner');
  const asText = () => server.sql('SELECT p::text AS t FROM profiles p').then(rows => rows.map(r => r.t).join('\n'));

  // Before: the old app works, and MongoDB holds the private fields as plain text.
  await ok('seed.mjs', [], env);
  const before = await ok('before.mjs', [], env);
  assert.match(before, /login\(ada@lanternfall\.example\): ok/);
  assert.ok(before.includes(PROFILES.cy.realName), 'the old database shows real names');

  // Migrate: 3 users imported (Dee has no hash), 3 profiles, 3 columns locking, 8 values waiting.
  const migrate = await ok('migrate.mjs', [], env);
  assert.match(migrate, /Dry run: users that would be sent/);
  assert.match(migrate, /Read: 4 {3}Sent to the Key Gate: 3 {3}Imported: 3/);
  assert.match(migrate, /Dry run: reading mongodb:/);
  assert.match(migrate, /profiles +profiles +created +4 +3 +0 +1/);
  assert.match(migrate, /access is now owner/);
  assert.match(migrate, /3 still locking \(8 values waiting\)/);
  const table = await server.get('/admin/tables/profiles');
  assert.equal(table.access, 'owner');
  for (const c of PRIVATE) assert.equal(table.columns.find(x => x.name === c).lock.state, 'locking');

  // Right after the lock: every private value is a Waiting cell (or empty); Dee's row is not there.
  const ids = Object.fromEntries(USERS.map(u => [u.key, null]));
  let rows = await stored();
  assert.equal(rows.length, 3);
  for (const r of rows) {
    ids[Object.keys(PROFILES).find(k => PROFILES[k].displayName === r.displayName)] = r.owner;
    for (const c of PRIVATE) if (r[c] !== null) assert.match(r[c], /^hs0\./, `${r.displayName}.${c}`);
  }
  assert.equal(ids.dee, null, 'Dee (no password hash) was left in the old database');
  for (const t of textsOf('dee')) assert.ok(!(await asText()).includes(t));

  // After: Ada and Bo sign in with their old passwords and read their own profile, opened.
  for (const key of ['ada', 'bo']) {
    const out = await ok('after.mjs', [key], env);
    assert.match(out, /status: signed_in/);
    assert.match(out, /First sign-in since the move: the account was claimed/);
    assert.match(out, /sign in again with the same password: signed_in/);
    const seen = JSON.parse(out.split('What the app sees (opened on this device):\n')[1].split('\n')[0]);
    const p = PROFILES[key];
    assert.equal(seen.realName, p.realName);
    assert.equal(seen.privateNotes, p.privateNotes);
    assert.equal(Date.parse(seen.birthDate), p.birthDate.getTime());
    assert.equal(seen.displayName, p.displayName);
  }
  const again = await ok('after.mjs', ['ada'], env);
  assert.match(again, /Signed in again on the same device/);

  // The client, directly: a wrong password is refused; Cy's old password works, and owner access
  // gives each player only their own row.
  const app = await createClient(server.url, { persistSession: false });
  const wrong = await app.auth.signIn({ email: 'cy@lanternfall.example', password: 'not-the-old-password' });
  assert.equal(wrong.error?.code, 'invalid_credentials');

  // In Postgres: Ada's and Bo's private cells are Device cells (or empty), and none of their
  // private values is anywhere in the table. Only Cy's, who has not signed in, still wait.
  rows = await stored();
  const text = await asText();
  for (const r of rows) {
    for (const c of PRIVATE) {
      if (r[c] === null) continue;
      if (r.owner === ids.cy) assert.match(r[c], /^hs0\./, `Cy's ${c} waits`);
      else assert.match(r[c], /^hs1\.k\./, `${r.displayName}.${c} is a Device cell`);
    }
  }
  for (const key of ['ada', 'bo', 'dee']) for (const t of textsOf(key)) assert.ok(!text.includes(t), `no plaintext "${t}"`);
  const counts = Object.fromEntries((await server.get('/admin/tables/profiles')).columns.filter(c => c.lock).map(c => [c.name, c.lock]));
  assert.equal(counts.realName.waiting_rows, 1);
  assert.equal(counts.realName.device_rows, 2);
  assert.equal(counts.privateNotes.waiting_rows, 1);
  assert.equal(counts.privateNotes.device_rows, 1);

  // Cy signs in (in the test, as the app would): her values settle too, and nothing waits.
  const cy = await app.auth.signIn({ email: 'cy@lanternfall.example', password: USERS.find(u => u.key === 'cy').password });
  assert.equal(cy.error, null, JSON.stringify(cy.error));
  // Only the cells a read returns are settled, so the app reads every private column here.
  const mine = await app.from('profiles').select('displayName, realName, privateNotes, birthDate').order('displayName');
  assert.equal(mine.error, null, JSON.stringify(mine.error));
  assert.equal(mine.data.length, 1, 'owner access: only her own row');
  assert.equal(mine.data[0].realName, PROFILES.cy.realName);
  assert.equal(mine.data[0].privateNotes, PROFILES.cy.privateNotes);
  let left;
  for (let i = 0; i < 50; i++) {
    left = (await stored()).find(r => r.owner === ids.cy);
    if (PRIVATE.every(c => left[c] === null || left[c].startsWith('hs1.k.'))) break;
    await new Promise(res => setTimeout(res, 200));
  }
  for (const c of PRIVATE) assert.match(left[c], /^hs1\.k\./, `Cy's ${c} settled`);
  const all = await asText();
  for (const key of Object.keys(PROFILES)) for (const t of textsOf(key)) assert.ok(!all.includes(t), `no plaintext "${t}"`);
  await app.auth.signOut();

  // A second migrate is refused before anything is sent, and changes nothing.
  const snapshot = await stored();
  const imports = await server.get('/gate/admin/imports');
  const second = await run('migrate.mjs', [], env);
  assert.equal(second.code, 3, second.out);
  assert.match(second.out, /Refused: Haystash DB already has a table "profiles"/);
  assert.deepEqual(await stored(), snapshot);
  assert.deepEqual(await server.get('/gate/admin/imports'), imports);
});
