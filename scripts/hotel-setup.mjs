// Creates Stash Hotel's tables (apps/site/hotel/schema.js) on a Haystash DB project, every
// column locked and every table `owner` access. Safe to run again: it creates only what is
// missing and stops on anything that differs, since a locked column cannot be renamed, retyped
// or unlocked.
//
//   Hosted:       HAYSTASH_URL=https://<host>/api/cli/<ref> HAYSTASH_CLI_TOKEN=hs_cli_… node scripts/hotel-setup.mjs
//   Self-hosted:  HAYSTASH_URL=http://127.0.0.1:7400 HAYSTASH_ADMIN_TOKEN=… node scripts/hotel-setup.mjs
//
// Keep the token out of git: set it in the environment only.

import { TABLES } from '../apps/site/hotel/schema.js';

const base = (process.env.HAYSTASH_URL || '').replace(/\/+$/, '');
const cli = process.env.HAYSTASH_CLI_TOKEN;
const admin = process.env.HAYSTASH_ADMIN_TOKEN;
if (!base || !(cli || admin)) {
  console.error('Set HAYSTASH_URL and HAYSTASH_CLI_TOKEN (hosted) or HAYSTASH_ADMIN_TOKEN (self-hosted).');
  process.exit(2);
}
const auth = cli ? { 'x-haystash-cli-token': cli } : { 'x-admin-token': admin };

async function call(method, path, body) {
  const r = await fetch(`${base}${path}`, {
    method,
    headers: { ...auth, accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = typeof data.error === 'object' ? data.error : { code: data.error, message: data.message };
    throw new Error(`${method} ${path}: ${r.status} ${e.code ?? ''} ${e.message ?? ''}`.trim());
  }
  return data;
}

const { tables } = await call('GET', '/admin/tables');
const have = new Map(tables.map(t => [t.name, t]));
let problems = 0;

for (const [name, cols] of Object.entries(TABLES)) {
  const t = have.get(name);
  if (!t) {
    await call('POST', '/admin/tables', {
      name, access: 'owner',
      columns: Object.entries(cols).map(([c, type]) => ({ name: c, type, nullable: true, locked: true })),
    });
    console.log(`created ${name} (${Object.keys(cols).length} locked columns)`);
    continue;
  }
  if (t.access !== 'owner') { console.error(`${name}: access is ${t.access}, expected owner`); problems++; }
  for (const [c, type] of Object.entries(cols)) {
    const col = t.columns.find(x => x.name === c);
    if (!col) {
      await call('POST', `/admin/tables/${name}/columns`, { name: c, type, locked: true });
      console.log(`added ${name}.${c} (locked)`);
    } else if (col.lock?.state !== 'locked' || col.type !== type) {
      console.error(`${name}.${c}: ${col.type}, ${col.lock?.state ?? 'not locked'}; expected ${type}, locked`);
      problems++;
    }
  }
  if (!problems) console.log(`${name}: ok`);
}
process.exit(problems ? 1 : 0);
