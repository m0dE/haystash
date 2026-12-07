#!/usr/bin/env node
// create-haystash-app: copy the starter in template/ into a new folder, name the package after
// the folder, and print what to do next. No dependencies.
//   npm create haystash-app my-app
//   node packages/create-haystash-app/index.js my-app            (from this repository)
//   node packages/create-haystash-app/index.js my-app --client /path/to/haystash/packages/db
//
// @haystash/db is not on npm yet. When this script finds the client (next to it in the
// repository, or at --client), it copies it into the new app's vendor/haystash-db and points
// the dependency there, so `npm install` works with no registry. Otherwise the app depends on
// @haystash/db from npm, and the script says that this will not install until it is published.

import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const TEMPLATE = path.join(here, 'template');
const USAGE = `Usage: npm create haystash-app <folder> [-- --client <path to haystash/packages/db>]
       node index.js <folder> [--client <path>]`;
const SKIP = new Set(['node_modules', 'dist', '.env', 'vendor', 'package-lock.json']);

function fail(message) {
  console.error(`create-haystash-app: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const args = { dir: null, client: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') { console.log(USAGE); process.exit(0); }
    else if (a === '--client') args.client = argv[++i] ?? fail('--client needs a path');
    else if (a.startsWith('--client=')) args.client = a.slice('--client='.length);
    else if (a.startsWith('-')) fail(`unknown option ${a}\n${USAGE}`);
    else if (args.dir) fail(`one folder only (got ${args.dir} and ${a})`);
    else args.dir = a;
  }
  if (!args.dir) fail(`name the folder to create\n${USAGE}`);
  return args;
}

/** A valid npm package name from a folder name: lower case, URL-safe, no leading dot or _. */
function packageName(folder) {
  const name = folder.toLowerCase().replace(/[^a-z0-9._~-]+/g, '-').replace(/^[._-]+/, '').replace(/-+$/, '').slice(0, 214);
  return name || 'haystash-app';
}

/** The @haystash/db package folder to copy, or null. */
function findClient(given) {
  const dir = given ? path.resolve(given) : path.join(here, '..', 'db');
  try {
    if (JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).name === '@haystash/db') return dir;
  } catch { /* not there */ }
  if (given) fail(`${given} is not the @haystash/db package (packages/db in the Haystash repository)`);
  return null;
}

/** Copy the client's published files (its package.json "files") into `to`. */
function vendorClient(from, to) {
  const pkg = JSON.parse(readFileSync(path.join(from, 'package.json'), 'utf8'));
  mkdirSync(to, { recursive: true });
  for (const f of ['package.json', ...(pkg.files ?? [])]) {
    const src = path.join(from, f);
    if (existsSync(src)) cpSync(src, path.join(to, f), { recursive: true });
  }
  return pkg.version;
}

function main() {
  const { dir, client } = parseArgs(process.argv.slice(2));
  const target = path.resolve(dir);
  if (existsSync(target) && readdirSync(target).length) fail(`${dir} exists and is not empty`);
  const clientDir = findClient(client);

  cpSync(TEMPLATE, target, { recursive: true, filter: src => !SKIP.has(path.basename(src)) });
  // npm leaves .gitignore out of published packages, so the template keeps it as _gitignore.
  renameSync(path.join(target, '_gitignore'), path.join(target, '.gitignore'));

  const pkgFile = path.join(target, 'package.json');
  const pkg = JSON.parse(readFileSync(pkgFile, 'utf8'));
  pkg.name = packageName(path.basename(target));
  let clientNote;
  if (clientDir) {
    const version = vendorClient(clientDir, path.join(target, 'vendor', 'haystash-db'));
    pkg.dependencies['@haystash/db'] = 'file:vendor/haystash-db';
    clientNote = `The Haystash client (@haystash/db ${version}) is copied into vendor/haystash-db.`;
  } else {
    clientNote = '@haystash/db is not on npm yet, so `npm install` will fail until it is. Run this again with\n' +
      '--client /path/to/haystash/packages/db to copy the client into the app instead.';
  }
  writeFileSync(pkgFile, JSON.stringify(pkg, null, 2) + '\n');

  const rel = path.relative(process.cwd(), target);
  const cd = !rel ? '.' : rel.startsWith('..') ? target : rel;
  console.log(`
Created ${cd} (package "${pkg.name}").
${clientNote}

Next:
  cd ${cd}
  cp .env.example .env      # the Haystash address and keys; see README.md
  npm install
  npm run setup             # creates the notes table, with body locked
  npm run dev               # http://localhost:5173

README.md says what each part can read, and how to deploy it.`);
}

main();
