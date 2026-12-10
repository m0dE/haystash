#!/usr/bin/env node
// Fingerprints of the Haystash DB client: the files an app bundles from packages/db, which are
// also the files a Haystash DB server serves under /sdk/.
//
//   node scripts/sdk-fingerprints.mjs              write packages/db/FINGERPRINTS.json
//   node scripts/sdk-fingerprints.mjs --check      fail if that file is out of date (CI)
//   node scripts/sdk-fingerprints.mjs --verify <server address>
//                                                  fetch <server>/sdk/<file> for each file and
//                                                  compare it with FINGERPRINTS.json
//
// Each fingerprint is the SHA-384 of the file, in the form browsers accept in an `integrity`
// attribute ("sha384-<base64>").
//
// What --verify proves: that this server, asked from here and now, serves the published
// client. What it cannot prove: that it serves the same bytes to every visitor. Only bundling
// the client with your app takes the server out of the picture.

import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkgDir = join(root, 'packages', 'db');
const outFile = join(pkgDir, 'FINGERPRINTS.json');

// The code a browser runs when it imports db.js: the entry point, what it imports, and the
// WebAssembly with its loader. Keep in step with Dockerfile.db, which copies the same files.
const FILES = [
  'db.js',
  'server.js',
  'storage.js',
  'offline.js',
  'pkg/haystash_db_wasm.js',
  'pkg/haystash_db_wasm_bg.wasm',
];

const fingerprint = (bytes) => 'sha384-' + createHash('sha384').update(bytes).digest('base64');

async function current() {
  const { version } = JSON.parse(await readFile(join(pkgDir, 'package.json'), 'utf8'));
  const files = {};
  for (const f of FILES) files[f] = fingerprint(await readFile(join(pkgDir, f)));
  return JSON.stringify({ package: '@haystash/db', version, algorithm: 'sha384', files }, null, 2) + '\n';
}

async function check() {
  const want = await current();
  const have = await readFile(outFile, 'utf8').catch(() => '');
  if (have !== want) {
    console.error('packages/db/FINGERPRINTS.json is out of date. Run: node scripts/sdk-fingerprints.mjs');
    process.exit(1);
  }
}

async function verify(server) {
  if (!server) {
    console.error('usage: node scripts/sdk-fingerprints.mjs --verify <server address>');
    process.exit(2);
  }
  const base = server.replace(/\/+$/, '');
  const { files } = JSON.parse(await readFile(outFile, 'utf8'));
  let bad = 0;
  for (const [f, want] of Object.entries(files)) {
    const url = `${base}/sdk/${f}`;
    let got;
    try {
      const res = await fetch(url, { redirect: 'error' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      got = fingerprint(Buffer.from(await res.arrayBuffer()));
    } catch (e) {
      got = `not fetched (${e.message})`;
    }
    const ok = got === want;
    if (!ok) bad += 1;
    console.log(`${ok ? 'same     ' : 'DIFFERENT'}  ${url}${ok ? '' : `\n           published ${want}\n           served    ${got}`}`);
  }
  if (bad) {
    console.error(`\n${bad} file(s) differ from the published client. The server may run another version, or serve changed code.`);
    process.exit(1);
  }
  console.log('\nThis server serves the published client to this machine.');
}

const [mode, arg] = process.argv.slice(2);
if (mode === '--check') await check();
else if (mode === '--verify') await verify(arg);
else if (mode === undefined) await writeFile(outFile, await current());
else {
  console.error('usage: node scripts/sdk-fingerprints.mjs [--check | --verify <server address>]');
  process.exit(2);
}
