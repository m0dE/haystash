// Shared settings and small helpers for the walkthrough's scripts (seed, before, migrate, after).
//
// Every setting comes from the environment, with defaults that match the README:
//   MONGO_URL           the old app's MongoDB, database in the path   mongodb://127.0.0.1:27027/lanternfall
//   HAYSTASH_URL        the Haystash DB server                         http://127.0.0.1:7450
//   HAYSTASH_ADMIN_TOKEN  or the file admin.token in HAYSTASH_DATA_DIR (default .haystash-db/migrate)
//   HAYSTASH_PG_URL     the server's own Postgres, only to show what it stores
//                                                   postgres://haystash_server@127.0.0.1:54329/haystash_migrate
//   MIGRATE_DEMO_STATE  where after.mjs keeps each user's device file  apps/migrate-demo/.state

import { spawn } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import pg from 'pg';

export const here = fileURLToPath(new URL('.', import.meta.url));
export const repo = join(here, '../..');
const cliBin = join(repo, 'packages/cli/bin/haystash.js');

export const mongoUrl = process.env.MONGO_URL || 'mongodb://127.0.0.1:27027/lanternfall';
export const haystashUrl = (process.env.HAYSTASH_URL || 'http://127.0.0.1:7450').replace(/\/+$/, '');
export const pgUrl = process.env.HAYSTASH_PG_URL || 'postgres://haystash_server@127.0.0.1:54329/haystash_migrate';
export const stateDir = process.env.MIGRATE_DEMO_STATE || join(here, '.state');

/** The private columns this walkthrough locks, and the public ones it leaves readable. */
export const PRIVATE = ['realName', 'birthDate', 'privateNotes'];
export const PUBLIC = ['displayName', 'level', 'bio'];

export function adminToken() {
  if (process.env.HAYSTASH_ADMIN_TOKEN) return process.env.HAYSTASH_ADMIN_TOKEN.trim();
  const dir = process.env.HAYSTASH_DATA_DIR || join(repo, '.haystash-db/migrate');
  const file = join(dir, 'admin.token');
  if (!existsSync(file)) {
    throw new Error(`no admin token: set HAYSTASH_ADMIN_TOKEN, or HAYSTASH_DATA_DIR to the server's data directory (looked for ${file})`);
  }
  return readFileSync(file, 'utf8').trim();
}

// ---- Narration ---------------------------------------------------------------------------------

const bold = s => (process.stdout.isTTY ? `\x1b[1m${s}\x1b[0m` : s);
const dim = s => (process.stdout.isTTY ? `\x1b[2m${s}\x1b[0m` : s);

export function step(title) { console.log(`\n${bold(`== ${title}`)}`); }
export function say(...lines) { for (const l of lines) console.log(l); }
export function note(...lines) { for (const l of lines) console.log(dim(l)); }
const indent = text => text.replace(/\s+$/, '').split('\n').map(l => `    ${l}`).join('\n');

/** Show a value the way a reader can follow: long ciphertext cut short. */
export function cell(v) {
  if (v === null || v === undefined) return 'NULL';
  const s = v instanceof Date ? v.toISOString() : typeof v === 'string' ? v : JSON.stringify(v);
  return s.length > 44 ? `${s.slice(0, 40)}…` : s;
}

/** What kind of cell Postgres holds in a locked column (docs/db/CONCEPTS.md, "cells"). */
export function cellKind(v) {
  if (v === null || v === undefined) return 'empty';
  if (typeof v !== 'string') return 'plaintext';
  if (v.startsWith('hs1.k.')) return 'device';
  if (v.startsWith('hs1.s.')) return 'sealed';
  if (v.startsWith('hs0.')) return 'waiting';
  return 'plaintext';
}

export function table(rows, columns) {
  const widths = columns.map(c => Math.max(c.length, ...rows.map(r => cell(r[c]).length)));
  const line = vals => vals.map((v, i) => v.padEnd(widths[i])).join('  ').trimEnd();
  say(indent([line(columns), line(widths.map(w => '-'.repeat(w))), ...rows.map(r => line(columns.map(c => cell(r[c]))))].join('\n')));
}

// ---- The haystash CLI --------------------------------------------------------------------------

/**
 * Run `haystash <args>` (packages/cli), print the command and its output, and return
 * `{ code, stdout }`. `expect` lists the exit codes that are not a failure.
 */
export function haystash(args, { expect = [0], quiet = false } = {}) {
  if (!quiet) say(`\n  $ haystash ${args.map(a => (/[\s"'{}]/.test(a) ? `'${a}'` : a)).join(' ')}`);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliBin, ...args], {
      env: { ...process.env, HAYSTASH_URL: haystashUrl, HAYSTASH_ADMIN_TOKEN: adminToken() },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.on('error', reject);
    child.on('exit', code => {
      if (!quiet) {
        if (stdout.trim()) say(indent(stdout));
        if (stderr.trim()) say(indent(stderr));
      }
      if (!expect.includes(code)) {
        if (quiet) say(indent(stdout), indent(stderr));
        return reject(new Error(`haystash ${args.slice(0, 2).join(' ')} exited with code ${code}`));
      }
      resolve({ code, stdout, stderr });
    });
  });
}

/** The admin API, for the numbers the console shows. */
export async function admin(method, path, body) {
  const r = await fetch(haystashUrl + path, {
    method,
    redirect: 'error',
    headers: { 'x-admin-token': adminToken(), 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}

/** Each locked column of a table, with the counts the console's Columns tab shows. */
export async function lockCounts(name) {
  const r = await admin('GET', `/admin/tables/${encodeURIComponent(name)}`);
  if (r.status !== 200) throw new Error(`GET /admin/tables/${name}: ${r.status} ${JSON.stringify(r.body)}`);
  return r.body.columns.filter(c => c.lock).map(c => ({ column: c.name, ...c.lock }));
}

/** The same, as rows for table(). */
export const lockTable = async name => (await lockCounts(name)).map(l => ({
  column: l.column, state: l.state, 'on devices': l.device_rows, sealed: l.sealed_rows, waiting: l.waiting_rows,
}));

// ---- The server's Postgres -------------------------------------------------------------------

/** Run SQL against the Haystash server's own Postgres (read only, to show what it holds). */
export async function pgQuery(text, params) {
  const c = new pg.Client({ connectionString: pgUrl });
  await c.connect();
  try { return (await c.query(text, params)).rows; } finally { await c.end(); }
}

/** The profiles table as Postgres holds it, by display name. */
export const storedProfiles = () => pgQuery(
  'SELECT owner, "displayName", "realName", "birthDate", "privateNotes" FROM profiles ORDER BY "displayName"',
);
