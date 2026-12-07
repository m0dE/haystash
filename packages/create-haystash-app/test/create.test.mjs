// The generator, without npm: scaffold into a temp folder and check what it wrote.
//   node --test packages/create-haystash-app/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const bin = fileURLToPath(new URL('../index.js', import.meta.url));
const run = (cwd, ...args) => spawnSync(process.execPath, [bin, ...args], { cwd, encoding: 'utf8' });

function tmp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'create-haystash-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('scaffolds the starter, names the package after the folder, and vendors the client', t => {
  const dir = tmp(t);
  const r = run(dir, 'My Notes App');
  assert.equal(r.status, 0, r.stderr);
  const app = join(dir, 'My Notes App');
  for (const f of ['package.json', '.gitignore', '.env.example', 'README.md', 'index.html', 'vite.config.js',
    'src/main.jsx', 'src/App.jsx', 'src/Notes.jsx', 'src/haystash.js', 'server/index.js', 'scripts/setup.mjs', 'scripts/dev.mjs',
    'vendor/haystash-db/package.json', 'vendor/haystash-db/db.js', 'vendor/haystash-db/pkg/haystash_db_wasm_bg.wasm']) {
    assert.ok(existsSync(join(app, f)), `${f} is missing`);
  }
  assert.ok(!existsSync(join(app, '_gitignore')), '_gitignore was not renamed');
  assert.ok(!existsSync(join(app, '.env')), 'a .env was written');
  const pkg = JSON.parse(readFileSync(join(app, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'my-notes-app');
  assert.equal(pkg.dependencies['@haystash/db'], 'file:vendor/haystash-db');
  assert.match(r.stdout, /npm run setup/);
  // The backend key is read only on the server side, never in frontend code.
  for (const f of ['src/App.jsx', 'src/Notes.jsx', 'src/haystash.js']) {
    assert.doesNotMatch(readFileSync(join(app, f), 'utf8'), /SERVICE_KEY|hsk_/, f);
  }
});

test('--client copies the client from the given folder', t => {
  const dir = tmp(t);
  const fake = join(dir, 'db');
  mkdirSync(fake);
  writeFileSync(join(fake, 'package.json'), JSON.stringify({ name: '@haystash/db', version: '9.9.9', files: ['db.js'] }));
  writeFileSync(join(fake, 'db.js'), '// fake');
  const r = run(dir, 'app', '--client', fake);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /@haystash\/db 9\.9\.9/);
  assert.equal(readFileSync(join(dir, 'app/vendor/haystash-db/db.js'), 'utf8'), '// fake');
});

test('refuses a non-empty folder, a missing name, and a wrong --client', t => {
  const dir = tmp(t);
  mkdirSync(join(dir, 'taken'));
  writeFileSync(join(dir, 'taken/x'), '');
  assert.match(run(dir, 'taken').stderr, /not empty/);
  assert.equal(run(dir).status, 1);
  assert.match(run(dir, 'a', '--client', dir).stderr, /not the @haystash\/db package/);
});
