// Development mock for the console: serves apps/console at /console/ and implements the admin
// API (SPEC §6.3) and the Key Gate admin routes the console uses (/gate/admin/*), backed by
// in-memory fixtures. Nothing here is cryptography: "cells" are random bytes in the right
// textual form (SPEC §2.1) so the console can be built and tested without a server.
//
//   node apps/console/dev-mock.mjs            # http://127.0.0.1:7499/console/, token dev-admin-token
//   PORT=7499 ADMIN_TOKEN=... node apps/console/dev-mock.mjs
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = fileURLToPath(new URL('.', import.meta.url));
const PORT = +(process.env.PORT || 7499);
const TOKEN = process.env.ADMIN_TOKEN || 'dev-admin-token';
const SEAL_TICK_MS = +(process.env.SEAL_TICK_MS || 450);
const OFFLINE_BUILD_MS = +(process.env.OFFLINE_BUILD_MS || 2500); // how long "Preparing…" lasts
const NOW = Date.now();
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;

// ---- Deterministic randomness, so screenshots are stable ----------------------------------
let seed = 0x9e3779b9;
function rand() { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; }
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function b64(bytes) { let s = ''; for (let i = 0; i < Math.ceil(bytes * 4 / 3); i++) s += B64[Math.floor(rand() * 64)]; return s; }
const padded = n => { let p = 32; while (p < n + 4) p *= 2; return p; };
const jsonOf = (v, type) => JSON.stringify((type === 'bigint' || type === 'numeric') && typeof v === 'number' ? String(v) : v);
// iv(12) + padded plaintext + tag(16)
const deviceCell = (v, type) => `hs1.k.1.${b64(12 + padded(jsonOf(v, type).length) + 16)}`;
// ephemeral public key(32) + padded plaintext + tag(16)
const sealedCell = (v, type) => `hs1.s.1.${b64(32 + padded(jsonOf(v, type).length) + 16)}`;
const waitingCell = (v, type) => `hs0.${jsonOf(v, type)}`;
// Written by the owner's device while offline: sealed to the owner's own key (SPEC §2.1, §6.4).
const offlineCell = (v, type) => `hs1.o.1.${b64(32 + padded(jsonOf(v, type).length) + 16)}`;
const formOf = c => typeof c !== 'string' ? null : c.startsWith('hs1.k.') ? 'device' : c.startsWith('hs1.s.') ? 'sealed' : c.startsWith('hs1.o.') ? 'offline' : c.startsWith('hs0.') ? 'waiting' : null;
const uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, ch => { const r = Math.floor(rand() * 16); return (ch === 'x' ? r : (r & 3) | 8).toString(16); });
const gid = p => `${p}_${b64(9)}`;

// ---- Key Gate: users, devices, imports ---------------------------------------------------
const DEVICE_NAMES = ['Firefox on macOS', 'Safari on iPhone', 'Chrome on Windows', 'Chrome on Android', 'Safari on iPad', 'Firefox on Linux'];
function mkUser(email, name, status, createdDaysAgo, seenHoursAgo, devices, risk = 0) {
  const id = gid('u');
  return {
    id, email, name, status, created: NOW - createdDaysAgo * DAY, last_seen: seenHoursAgo == null ? null : NOW - seenHoursAgo * HOUR,
    risk_7d: risk, sessions: status === 'active' ? devices : 0,
    devices: Array.from({ length: devices }, (_, i) => ({
      id: gid('d'), name: DEVICE_NAMES[(email.length + i) % DEVICE_NAMES.length], status: 'active',
      created: NOW - (createdDaysAgo - i * 3) * DAY, last_unlock: NOW - (seenHoursAgo ?? 100) * HOUR - i * 7 * HOUR, unlocks: 14 + i * 9 + email.length, ready: true,
    })),
  };
}
const users = [
  mkUser('ada.okafor@example.com', 'Ada Okafor', 'active', 41, 2, 2),
  mkUser('milan.novak@example.com', 'Milan Novák', 'active', 39, 26, 1),
  mkUser('priya.raman@example.com', 'Priya Raman', 'active', 33, 0.3, 3),
  mkUser('tomas.berg@example.com', 'Tomas Berg', 'suspended', 30, 240, 1, 2),
  mkUser('yuki.tanaka@example.com', 'Yuki Tanaka', 'active', 22, 5, 2),
  mkUser('sam.whitfield@example.com', 'Sam Whitfield', 'active', 18, 49, 1),
  mkUser('lea.fontaine@example.com', 'Léa Fontaine', 'pending', 1, null, 0),
  mkUser('omar.haddad@example.com', 'Omar Haddad', 'active', 9, 11, 1),
  mkUser('ines.duarte@example.com', 'Inês Duarte', 'active', 4, 3, 1),
];
users[3].devices[0].status = 'revoked';
const imports = [
  ['4182', 'grace.liu@example.com', 'Grace Liu'], ['4190', 'hannah.moss@example.com', 'Hannah Moss'],
  ['4207', 'jonas.weber@example.com', 'Jonas Weber'], ['4213', 'kofi.mensah@example.com', 'Kofi Mensah'],
  ['4229', 'lucia.romero@example.com', ''], ['4231', 'noah.price@example.com', 'Noah Price'],
  ['4240', 'zara.ahmed@example.com', 'Zara Ahmed'],
].map(([id, email, name], i) => ({ id, email, name, created: NOW - 2 * DAY - i * MIN }));
let deletesThisHour = 0;

// How the sealer treats an owner (SPEC §5): keys → seal; deleted → remove; imported or an
// unfinished sign-up → wait; anything else is unknown (a lock blocker).
const ownerState = id => {
  const u = users.find(x => x.id === id);
  if (u) return u.status === 'deleted' ? 'deleted' : u.status === 'pending' ? 'imported' : 'keys';
  const i = imports.find(x => x.id === id);
  return i ? (i.deleted ? 'deleted' : 'imported') : 'unknown';
};

// ---- Postgres: tables, rows, manifest ----------------------------------------------------
const PROJECT = 'p_7kq2m4x9c3vbn8ty';
const OWNER_DEFAULT = "current_setting('hs.uid'::text, true)";
const stdCols = () => [
  { name: 'id', type: 'uuid', nullable: false, default: 'gen_random_uuid()', lock: null },
  { name: 'owner', type: 'text', nullable: false, default: OWNER_DEFAULT, lock: null },
  { name: 'created_at', type: 'timestamptz', nullable: false, default: 'now()', lock: null },
];
const col = (name, type, extra = {}) => ({ name, type, nullable: true, default: null, lock: null, ...extra });
const iso = t => new Date(t).toISOString().replace('T', ' ').replace(/\.\d+Z$/, '+00');
const keyed = users.filter(u => u.status !== 'pending').map(u => u.id);
const importedIds = imports.map(i => i.id);

const tables = new Map();
const retired = new Set();            // "table.column" and "table" names that can never be reused
const manifest = { version: 0, columns: [] }; // {table, column, type, state, since}

function addTable(t) { tables.set(t.name, t); return t; }

// notes: body is locked; settled rows hold Device cells, a few still Sealed. Available offline,
// with a few Offline cells written by devices that have not synced since.
{
  const titles = ['Monday', 'Call with the landlord', 'Gift ideas', 'Things to ask Dr. Patel', 'Reading list', 'Trip to Porto', 'Budget for March', 'Running log', 'Interview notes', 'Plants to repot', 'Recipe: dal', 'Questions for the bank', 'Letter to Ana', 'Weekend', 'Passwords to change'];
  const t = addTable({ name: 'notes', access: 'owner', pk: 'id', offline: true, columns: [...stdCols(), col('title', 'text'), col('body', 'text', { lock: { state: 'locked', since: NOW - 3 * DAY } }), col('pinned', 'boolean', { nullable: false, default: 'false' })], rows: [] });
  for (let i = 0; i < 38; i++) {
    const owner = keyed[i % keyed.length];
    const body = i % 9 === 4 ? null : (i % 5 === 1 ? sealedCell('x'.repeat(30 + (i * 37) % 300), 'text') : i % 11 === 3 ? offlineCell('x'.repeat(40), 'text') : deviceCell('x'.repeat(20 + (i * 53) % 600), 'text'));
    t.rows.push({ id: uuid(), owner, created_at: iso(NOW - (40 - i) * 19 * HOUR), title: titles[i % titles.length], body, pinned: i % 7 === 0 });
  }
  manifest.columns.push({ table: 'notes', column: 'body', type: 'text', state: 'locked', since: NOW - 3 * DAY });
  manifest.version = 2; // locking, then locked
}

// profiles: phone is locking; imported users' cells are still Waiting.
{
  const t = addTable({ name: 'profiles', access: 'owner', pk: 'id', columns: [...stdCols(), col('display_name', 'text'), col('phone', 'text', { lock: { state: 'locking', since: NOW - 22 * MIN } }), col('birth_date', 'date'), col('address', 'jsonb')], rows: [] });
  const owners = [...keyed, ...importedIds];
  const cities = ['Lisbon', 'Leeds', 'Accra', 'Osaka', 'Brno', 'Toronto', 'Lyon', 'Pune', 'Malmö', 'Porto', 'Austin', 'Cork', 'Oslo', 'Kyiv', 'Quito'];
  const names = ['Ada', 'Milan', 'Priya', 'Tomas', 'Yuki', 'Sam', 'Omar', 'Inês', 'Grace', 'Hannah', 'Jonas', 'Kofi', 'Lucía', 'Noah', 'Zara'];
  owners.forEach((owner, i) => {
    const imported = importedIds.includes(owner);
    const phone = `+${[351, 44, 233, 81, 420, 1, 33, 91, 46][i % 9]} ${String(200 + i * 37).padStart(3, '0')} ${String(4000 + i * 913).slice(0, 4)} ${String(10 + i * 7).slice(-2)}`;
    t.rows.push({
      id: uuid(), owner, created_at: iso(NOW - (60 - i * 2) * DAY), display_name: names[i % names.length],
      phone: imported ? (i % 4 === 2 ? null : waitingCell(phone, 'text')) : (i % 3 === 0 ? sealedCell(phone, 'text') : deviceCell(phone, 'text')),
      birth_date: i % 5 === 3 ? null : `19${70 + (i * 7) % 29}-${String(1 + i % 12).padStart(2, '0')}-${String(3 + (i * 5) % 25).padStart(2, '0')}`,
      address: i % 6 === 5 ? null : { city: cities[i % cities.length], postcode: String(1000 + i * 271).slice(0, 4), line1: `${12 + i} ${['Rua Augusta', 'Park Lane', 'Oxford St', 'Kanal 3'][i % 4]}` },
    });
  });
  manifest.columns.push({ table: 'profiles', column: 'phone', type: 'text', state: 'locking', since: NOW - 22 * MIN });
  manifest.version = 3;
}

// orders: imported from another Postgres, bare; some rows have no owner and email is indexed.
{
  const t = addTable({ name: 'orders', access: 'private', pk: 'id', columns: [col('id', 'bigint', { nullable: false }), col('owner', 'text'), col('email', 'text', { indexed: true }), col('total', 'numeric', { nullable: false }), col('placed_at', 'timestamptz', { nullable: false })], rows: [] });
  const emails = [...users.map(u => u.email), ...imports.map(i => i.email)];
  for (let i = 0; i < 64; i++) {
    const owner = i % 11 === 7 ? null : i % 13 === 5 ? 'legacy-99' : [...keyed, ...importedIds][i % (keyed.length + importedIds.length)];
    t.rows.push({ id: 100230 + i * 3, owner, email: emails[i % emails.length], total: (12.5 + (i * 7.31) % 240).toFixed(2), placed_at: iso(NOW - (64 - i) * 31 * HOUR) });
  }
}

// articles: public_read, so its columns cannot be locked.
{
  const t = addTable({ name: 'articles', access: 'public_read', pk: 'id', policiesIntact: false, columns: [...stdCols(), col('title', 'text', { nullable: false }), col('body', 'text'), col('published', 'boolean', { nullable: false, default: 'false' })], rows: [] });
  ['Release notes for March', 'How we back up', 'Changelog', 'Moving to a new region', 'Pricing update'].forEach((title, i) =>
    t.rows.push({ id: uuid(), owner: keyed[0], created_at: iso(NOW - (20 - i * 3) * DAY), title, body: `${title}. Lorem ipsum dolor sit amet, consectetur adipiscing elit.`, published: i !== 4 }));
}

// audit_events: private, bare, no owner column.
{
  const t = addTable({ name: 'audit_events', access: 'private', pk: 'id', columns: [col('id', 'bigint', { nullable: false, default: "nextval('audit_events_id_seq'::regclass)" }), col('kind', 'text', { nullable: false }), col('payload', 'jsonb'), col('at', 'timestamptz', { nullable: false, default: 'now()' })], rows: [] });
  for (let i = 0; i < 12; i++) t.rows.push({ id: 9001 + i, kind: ['sign_in', 'export', 'settings_changed'][i % 3], payload: { ip: `203.0.113.${10 + i}` }, at: iso(NOW - i * 3 * HOUR) });
}

// contacts: email is locked, but someone dropped its hs_lock_ constraint in Postgres (SPEC §4.4).
{
  const t = addTable({ name: 'contacts', access: 'owner', pk: 'id', columns: [...stdCols(), col('label', 'text'), col('email', 'text', { lock: { state: 'locked', since: NOW - 6 * DAY }, constraintOk: false })], rows: [] });
  ['Dentist', 'Landlord', 'Accountant', 'School office'].forEach((label, i) =>
    t.rows.push({ id: uuid(), owner: keyed[i % keyed.length], created_at: iso(NOW - (12 - i) * DAY), label, email: deviceCell(`${label.toLowerCase().replace(' ', '.')}@mail.test`, 'text') }));
  manifest.columns.push({ table: 'contacts', column: 'email', type: 'text', state: 'locked', since: NOW - 6 * DAY });
}

// A column dropped after being locked: its name is retired forever.
manifest.columns.push({ table: 'notes', column: 'mood', type: 'integer', state: 'dropped', since: NOW - 9 * DAY });
retired.add('notes.mood');
manifest.version = 4;
manifest.at = NOW - 22 * MIN;

let serviceKey = { suffix: 'Xk2Q', created: NOW - 41 * DAY };

// ---- Derived state -----------------------------------------------------------------------
function lockCounts(t, c) {
  const n = { waiting_rows: 0, sealed_rows: 0, device_rows: 0, offline_rows: 0 };
  for (const r of t.rows) { const f = formOf(r[c]); if (f) n[f + '_rows']++; }
  return n;
}
// SPEC §6.3 `Table`. A locked column's `type` is its logical type, as the server reports it.
// A missing lock constraint (`constraint_ok: false`) also makes `policies_intact` false (§4.4).
const brokenChecks = t => t.columns.filter(c => c.lock && c.constraintOk === false);
// §6.4.1: `offline` only once the sync index is built; `offline_building` until then.
const building = t => !!t.offline && Date.now() < (t.buildingUntil || 0);
function tableJson(t) {
  return {
    name: t.name, access: t.access, pk: t.pk, row_count: t.rows.length, policies_intact: t.policiesIntact !== false && !brokenChecks(t).length,
    offline: !!t.offline && !building(t), offline_building: building(t),
    columns: t.columns.map(c => ({ name: c.name, type: c.lockType || c.type, nullable: c.nullable, default: c.default, lock: c.lock ? { state: c.lock.state, since: c.lock.since, ...lockCounts(t, c.name), constraint_ok: c.constraintOk !== false } : null })),
  };
}
// §4.4: every schema change on a table whose lock constraint is missing is refused.
function requireChecks(t) {
  const broken = brokenChecks(t);
  if (broken.length) throw new E(409, 'manifest_mismatch', `the lock constraint of ${broken.map(c => `column "${c.name}"`).join(', ')} in table "${t.name}" is missing or not the server's; schema changes on this table are refused until it is back`);
}
function manifestBody() {
  if (!manifest.version) return null;
  return { project: PROJECT, version: manifest.version, at: manifest.at, columns: [...manifest.columns].sort((a, b) => (a.table + '.' + a.column).localeCompare(b.table + '.' + b.column)) };
}
// The claim as devices receive it: the body is base64url, the signature is random bytes here.
function claimJson() {
  const body = manifestBody();
  if (!body) return null;
  return { kind: 'manifest', signer: 'gk_' + b64(12), body: Buffer.from(JSON.stringify(body)).toString('base64url'), sig: b64(64) };
}
function advance(table, column, type, state) {
  const e = manifest.columns.find(x => x.table === table && x.column === column);
  if (e) e.state = state; else manifest.columns.push({ table, column, type, state, since: Date.now() });
  manifest.version++; manifest.at = Date.now();
}

function dryRun(t, cname) {
  const c = t.columns.find(x => x.name === cname);
  const blockers = [];
  const hasOwner = t.columns.some(x => x.name === 'owner');
  if (!t.pk) blockers.push({ code: 'no_primary_key', count: 0, detail: 'The table has no single-column primary key.' });
  if (!hasOwner) blockers.push({ code: 'no_owner_column', count: 0, detail: 'The table has no owner column, so no row can be tied to a user.' });
  if (t.access === 'public_read') blockers.push({ code: 'access_public_read', count: 0, detail: 'The table is public_read. A table with a locked column must be private or owner.' });
  if (cname === t.pk) blockers.push({ code: 'column_is_primary_key', count: 0, detail: 'The primary key cannot be locked.' });
  if (cname === 'owner') blockers.push({ code: 'column_is_owner', count: 0, detail: 'The owner column cannot be locked.' });
  if (c.lock) blockers.push({ code: 'already_locked', count: 0, detail: `The column is already ${c.lock.state}.` });
  if (c.indexed) blockers.push({ code: 'column_has_index', count: 0, detail: `Index ${t.name}_${cname}_idx uses this column.` });
  if (c.default && cname !== t.pk && cname !== 'owner') blockers.push({ code: 'column_has_default', count: 0, detail: `The column has the default ${c.default}.` });
  const r = { table: t.name, column: cname, type: c.lockType || c.type, rows_total: t.rows.length, rows_null: 0, rows_sealable_now: 0, rows_waiting: 0, owners_waiting: 0, rows_owner_deleted: 0, rows_owner_without_keys: 0, blockers };
  const waitingOwners = new Set(); let orphans = 0;
  for (const row of t.rows) {
    const st = hasOwner ? ownerState(row.owner) : 'unknown';
    if (hasOwner && (st === 'unknown' || row.owner == null)) orphans++;
    if (row[cname] == null) { r.rows_null++; continue; }
    if (st === 'imported') { r.rows_waiting++; waitingOwners.add(row.owner); }
    else if (st === 'keys') r.rows_sealable_now++;
    else if (st === 'deleted') r.rows_owner_deleted++;
  }
  r.owners_waiting = waitingOwners.size;
  if (hasOwner && orphans) blockers.push({ code: 'rows_without_owner', count: orphans, detail: `${orphans} rows have an owner that is empty or matches no user or imported user.` });
  return r;
}

// The sealer: every tick, seal a few Waiting cells whose owner has keys; finish when none are left.
function sealerTick() {
  for (const t of tables.values()) for (const c of t.columns) {
    if (c.lock?.state !== 'locking') continue;
    let budget = 3;
    for (const row of t.rows) {
      if (budget === 0) break;
      if (formOf(row[c.name]) !== 'waiting') continue;
      const st = ownerState(row.owner);
      if (st === 'keys') { row[c.name] = sealedCell(JSON.parse(row[c.name].slice(4)), c.type); budget--; }
      else if (st === 'deleted') { row[c.name] = null; budget--; }
    }
    if (!t.rows.some(r => formOf(r[c.name]) === 'waiting')) { c.lock.state = 'locked'; advance(t.name, c.name, c.lockType || c.type, 'locked'); }
  }
}
setInterval(sealerTick, SEAL_TICK_MS).unref();

// ---- HTTP --------------------------------------------------------------------------------
class E extends Error { constructor(status, code, message, extra) { super(message); this.status = status; this.code = code; this.extra = extra; } }
const NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const TYPES = ['text', 'integer', 'bigint', 'numeric', 'boolean', 'timestamptz', 'date', 'jsonb', 'uuid', 'double precision'];
const getTable = n => { const t = tables.get(n); if (!t) throw new E(404, 'not_found', `no table named "${n}"`); return t; };
const getCol = (t, n) => { const c = t.columns.find(x => x.name === n); if (!c) throw new E(404, 'not_found', `table "${t.name}" has no column named "${n}"`); return c; };

async function admin(method, parts, q, body) {
  const [a, b, c, d, e] = parts; // after /admin/
  if (method === 'GET' && a === 'whoami' && !b) return { project: PROJECT };
  if (method === 'GET' && a === 'overview' && !b) {
    const cols = [...tables.values()].flatMap(t => t.columns.map(c => ({ t, c })));
    return {
      project: PROJECT, postgres: '16.4', tables: tables.size,
      locked_columns: cols.filter(x => x.c.lock?.state === 'locked').length,
      locking_columns: cols.filter(x => x.c.lock?.state === 'locking').length,
      waiting_cells: cols.filter(x => x.c.lock).reduce((s, x) => s + lockCounts(x.t, x.c.name).waiting_rows, 0),
      users: users.filter(u => u.status !== 'deleted').length, imported_unclaimed: imports.filter(i => !i.deleted).length,
      manifest_version: manifest.version,
      // §6.4.2: nothing holds the change feed back here (the console test injects a lag).
      offline_tables: [...tables.values()].filter(t => t.offline && !building(t)).length,
      sync_lag: { xids: 0, oldest_transaction_seconds: null },
    };
  }
  if (a === 'tables' && !b) {
    if (method === 'GET') return { tables: [...tables.values()].map(tableJson) };
    if (method === 'POST') {
      const { name, access = 'private', columns = [], bare = false } = body || {};
      if (!NAME.test(name || '')) throw new E(400, 'invalid_name', 'Table names use lower-case letters, digits and underscores, and start with a letter.');
      if (tables.has(name)) throw new E(409, 'table_exists', `A table named ${name} already exists.`);
      if (retired.has(name)) throw new E(409, 'name_retired', `The name ${name} belonged to a table with locked columns and cannot be used again.`);
      if (!['private', 'owner', 'public_read'].includes(access)) throw new E(400, 'invalid_access', 'Access must be private, owner or public_read.');
      const cols = bare ? [] : stdCols();
      for (const c of columns) {
        if (!NAME.test(c.name || '')) throw new E(400, 'invalid_name', `Column name "${c.name || ''}" is not allowed.`);
        if (!TYPES.includes(c.type)) throw new E(400, 'invalid_type', `Type ${c.type} is not allowed.`);
        if (cols.some(x => x.name === c.name)) throw new E(400, 'duplicate_column', `Column ${c.name} appears twice.`);
        if (retired.has(`${name}.${c.name}`)) throw new E(409, 'name_retired', `${name}.${c.name} is retired.`);
        cols.push(col(c.name, c.locked ? 'text' : c.type, { nullable: c.locked ? true : c.nullable !== false, lock: c.locked ? { state: 'locked', since: Date.now() } : null, lockType: c.type }));
      }
      if (access === 'public_read' && cols.some(c => c.lock)) throw new E(400, 'access_public_read', 'a table with a locked column must be private or owner');
      const t = addTable({ name, access, pk: bare ? (columns.find(c => c.primary_key)?.name || null) : 'id', columns: cols, rows: [] });
      for (const c of cols) if (c.lock) advance(name, c.name, c.lockType, 'locked');
      return tableJson(t);
    }
  }
  if (a === 'tables' && b) {
    const t = getTable(b);
    if (!c) {
      if (method === 'GET') return tableJson(t);
      if (method === 'DELETE') {
        requireChecks(t);
        if (body?.confirm !== t.name) throw new E(400, 'confirm_required', `Type ${t.name} to delete this table.`);
        for (const x of t.columns) if (x.lock) { advance(t.name, x.name, x.lockType || x.type, 'dropped'); retired.add(`${t.name}.${x.name}`); retired.add(t.name); }
        tables.delete(t.name);
        return { ok: true, manifest_version: manifest.version };
      }
      if (method === 'PATCH') {
        // §6.4.1: turning offline on or off.
        if (typeof body?.offline !== 'boolean' || Object.keys(body).length !== 1) throw new E(400, 'invalid_body', 'expected {"offline": true | false}');
        if (body.offline) {
          if (t.access !== 'owner') throw new E(400, 'offline_needs_owner', `table "${t.name}" must have access owner to be offline`);
          const pk = t.columns.find(x => x.name === t.pk);
          if (!pk || pk.type !== 'uuid' || pk.lock) throw new E(400, 'offline_needs_pk', `table "${t.name}" needs a single uuid primary key to be offline`);
          if (t.name === 'stream') throw new E(400, 'offline_reserved_name', 'the table name "stream" is reserved');
          if (!t.offline && t.columns.some(x => x.name.startsWith('_hs_'))) throw new E(409, 'offline_reserved_columns', `table "${t.name}" has a column starting with _hs_`);
          requireChecks(t);
          if (!t.offline) { t.offline = true; t.buildingUntil = Date.now() + OFFLINE_BUILD_MS; }
        } else if (t.offline) {
          const count = t.columns.filter(x => x.lock).reduce((n, x) => n + lockCounts(t, x.name).offline_rows, 0);
          if (count) throw new E(409, 'offline_cells_remain', `${count} rows have an Offline cell, written by a device while its keys were closed; offline stays on until each owner's device has read and settled them`, { count });
          t.offline = false; t.buildingUntil = 0;
        }
        return tableJson(t);
      }
    }
    if (c === 'access' && method === 'PUT') {
      const acc = body?.access;
      if (!['private', 'owner', 'public_read'].includes(acc)) throw new E(400, 'invalid_access', 'Access must be private, owner or public_read.');
      if (acc !== 'private' && !t.columns.some(x => x.name === 'owner')) throw new E(400, 'no_owner_column', 'This mode needs an owner column.');
      if (acc === 'public_read' && t.columns.some(x => x.lock)) throw new E(400, 'access_public_read', 'a table with a locked column must be private or owner');
      if (t.offline && acc !== 'owner') throw new E(409, 'offline_on', `table "${t.name}" is offline; turn offline off first`);
      requireChecks(t);
      t.access = acc; t.policiesIntact = true; return tableJson(t);
    }
    if (c === 'policies' && d === 'repair' && method === 'POST') {
      // Puts a missing lock constraint back only when every value is a cell or NULL (§4.4).
      const bad = brokenChecks(t).map(x => ({ name: x.name, count: t.rows.filter(r => r[x.name] != null && !formOf(r[x.name])).length })).filter(x => x.count);
      if (bad.length) throw new E(409, 'not_cells', `${bad.map(x => `${x.count} values in ${t.name}.${x.name}`).join(', ')} are neither a cell nor null`, { count: bad.reduce((n, x) => n + x.count, 0), columns: bad });
      for (const x of brokenChecks(t)) x.constraintOk = true;
      t.policiesIntact = true; return tableJson(t);
    }
    if (c === 'scrub' && method === 'POST') { await new Promise(r => setTimeout(r, 900)); return { scrubbed: true }; }
    if (c === 'rows' && method === 'GET') {
      const limit = Math.min(Math.max(+(q.get('limit') || 50), 1), 200), offset = Math.max(+(q.get('offset') || 0), 0);
      return { rows: t.rows.slice(offset, offset + limit), total: t.rows.length };
    }
    if (c === 'columns' && !d && method === 'POST') {
      const x = body || {};
      requireChecks(t);
      if (!NAME.test(x.name || '')) throw new E(400, 'invalid_name', 'Column names use lower-case letters, digits and underscores.');
      if (!TYPES.includes(x.type)) throw new E(400, 'invalid_type', `Type ${x.type} is not allowed.`);
      if (t.columns.some(y => y.name === x.name)) throw new E(409, 'column_exists', `${t.name} already has a column named ${x.name}.`);
      if (retired.has(`${t.name}.${x.name}`)) throw new E(409, 'name_retired', `${t.name}.${x.name} was a locked column and its name is retired.`);
      if (x.locked && t.access === 'public_read') throw new E(400, 'access_public_read', 'a table with a locked column must be private or owner');
      t.columns.push(col(x.name, x.locked ? 'text' : x.type, { nullable: x.locked ? true : x.nullable !== false, lock: x.locked ? { state: 'locked', since: Date.now() } : null, lockType: x.type }));
      for (const r of t.rows) r[x.name] = null;
      if (x.locked) advance(t.name, x.name, x.type, 'locked');
      return tableJson(t);
    }
    if (c === 'columns' && d) {
      const cc = getCol(t, d);
      if (method === 'DELETE' && !e) {
        requireChecks(t);
        if (cc.lock && body?.confirm !== `${t.name}.${cc.name}`) throw new E(400, 'confirm_required', `Type ${t.name}.${cc.name} to drop this locked column.`);
        if (cc.name === t.pk) throw new E(400, 'column_is_primary_key', 'The primary key cannot be dropped.');
        if (cc.lock) { advance(t.name, cc.name, cc.lockType || cc.type, 'dropped'); retired.add(`${t.name}.${cc.name}`); }
        t.columns = t.columns.filter(y => y !== cc); for (const r of t.rows) delete r[cc.name];
        return { ...tableJson(t), manifest_version: manifest.version };
      }
      if (method === 'POST' && e === 'lock') {
        const report = dryRun(t, cc.name);
        if (body?.dry_run) { await new Promise(r => setTimeout(r, 350)); return report; }
        requireChecks(t);
        if (report.blockers.length) throw new E(409, 'lock_blocked', 'the column cannot be locked yet; see blockers', { blockers: report.blockers, report });
        cc.lockType = cc.type;
        for (const r of t.rows) if (r[cc.name] != null) r[cc.name] = waitingCell(r[cc.name], cc.type);
        const empty = !t.rows.some(r => r[cc.name] != null);
        cc.type = 'text'; cc.nullable = true; cc.lock = { state: empty ? 'locked' : 'locking', since: Date.now() };
        advance(t.name, cc.name, cc.lockType, cc.lock.state);
        return { state: cc.lock.state, manifest_version: manifest.version };
      }
      if (method === 'POST' && e === 'purge') {
        if (body?.dry_run === true) {
          // What the purge below would do: seal (owner has keys), remove (everyone else). The mock
          // has no active account without keys, so nothing is ever kept.
          if (cc.lock?.state !== 'locking') throw new E(409, 'not_locking', `${t.name}.${cc.name} is not a column being locked`);
          const plan = { to_seal: 0, to_remove: 0, kept_for_active_users: 0 };
          for (const r of t.rows) if (formOf(r[cc.name]) === 'waiting') plan[ownerState(r.owner) === 'keys' ? 'to_seal' : 'to_remove']++;
          return plan;
        }
        if (body?.confirm !== `${t.name}.${cc.name}`) throw new E(400, 'confirm_required', `Type ${t.name}.${cc.name} to purge.`);
        if (cc.lock?.state !== 'locking') throw new E(409, 'not_locking', 'Only a column that is locking has waiting cells to purge.');
        // First a sealer pass (owners with keys), then the Waiting cells left are set to NULL.
        let sealed = 0, purged = 0;
        for (const r of t.rows) {
          if (formOf(r[cc.name]) !== 'waiting') continue;
          if (ownerState(r.owner) === 'keys') { r[cc.name] = sealedCell(JSON.parse(r[cc.name].slice(4)), cc.lockType); sealed++; }
          else { r[cc.name] = null; purged++; }
        }
        cc.lock.state = 'locked'; advance(t.name, cc.name, cc.lockType || cc.type, 'locked');
        return { sealed, purged, state: 'locked', manifest_version: manifest.version };
      }
    }
  }
  if (a === 'keys' && !b && method === 'GET') return serviceKey;
  if (a === 'keys' && b === 'rotate' && method === 'POST') {
    const key = 'hsk_' + b64(32).slice(0, 43);
    serviceKey = { suffix: key.slice(-4), created: Date.now() };
    return { key, created: serviceKey.created };
  }
  if (a === 'manifest' && method === 'GET') return { version: manifest.version, claim: claimJson(), manifest: manifestBody() };
  throw new E(404, 'not_found', `No route ${method} /admin/${parts.join('/')}.`);
}

// Key Gate admin routes: same shapes as crates/gate/src/lib.rs. Errors are {"error": "<sentence>"}.
async function gate(method, parts, q) {
  const [a, b, c] = parts; // after /gate/admin/
  const user = id => { const u = users.find(x => x.id === id); if (!u) throw new E(404, null, 'no such user'); return u; };
  const listed = u => ({ id: u.id, email: u.email, name: u.name, status: u.status, created: u.created, last_seen: u.last_seen, devices: u.devices.filter(d => d.status === 'active').length, risk_7d: u.risk_7d });
  if (method === 'GET' && a === 'overview') return { users: users.filter(u => u.status !== 'deleted').length, active_users: users.filter(u => u.status === 'active').length, suspended_users: users.filter(u => u.status === 'suspended').length, devices: users.reduce((s, u) => s + u.devices.filter(d => d.status === 'active').length, 0), unlocks_24h: 57, risk_events_24h: 1, active_grants: 0 };
  if (method === 'GET' && a === 'users' && !b) {
    // Newest first, `total` counts every match (SPEC §7 item 13).
    const needle = (q.get('q') || '').toLowerCase();
    const limit = Math.min(Math.max(+(q.get('limit') ?? 500) || 0, 0), 500), offset = Math.max(+(q.get('offset') || 0), 0);
    const all = users.filter(u => u.email.toLowerCase().includes(needle) || (u.name || '').toLowerCase().includes(needle)).sort((x, y) => y.created - x.created);
    return { users: all.slice(offset, offset + limit).map(listed), total: all.length };
  }
  const liveImports = imports.filter(i => !i.deleted);
  if (method === 'GET' && a === 'imports' && !b) return { count: liveImports.length, imports: liveImports.slice(0, 200) };
  if (method === 'DELETE' && a === 'imports' && b) {
    const i = liveImports.find(x => x.id === b);
    if (!i) throw new E(404, null, 'no such import');
    if (++deletesThisHour > 20) throw new E(429, null, 'too many account deletions in the last hour; try again later');
    i.deleted = Date.now(); return { ok: true };
  }
  if (a === 'users' && b && !c) {
    const u = user(b);
    if (method === 'GET') return { id: u.id, email: u.email, name: u.name, status: u.status, created: u.created, last_seen: u.last_seen, sessions: u.sessions, devices: u.devices, events: [], grants: [] };
    if (method === 'DELETE') {
      if (u.status === 'deleted') throw new E(404, null, 'no such user');
      if (++deletesThisHour > 20) throw new E(429, null, 'too many deletions this hour');
      u.status = 'deleted'; const n = u.devices.length; u.devices.forEach(d => { d.status = 'revoked'; }); u.sessions = 0;
      return { ok: true, devices_shredded: n };
    }
  }
  if (method === 'POST' && a === 'users' && b && c) {
    const u = user(b);
    if (c === 'suspend') { if (!['active', 'pending'].includes(u.status)) throw new E(400, null, `user is ${u.status}`); u.status = 'suspended'; u.sessions = 0; return { ok: true }; }
    if (c === 'reactivate') { if (u.status !== 'suspended') throw new E(400, null, `user is ${u.status}`); u.status = 'active'; return { ok: true }; }
    if (c === 'signout') { const n = u.sessions; u.sessions = 0; return { ok: true, sessions_ended: n }; }
  }
  if (method === 'POST' && a === 'devices' && c === 'revoke') {
    const d = users.flatMap(u => u.devices).find(x => x.id === b);
    if (!d) throw new E(404, null, 'no such device');
    d.status = 'revoked'; return { ok: true };
  }
  throw new E(404, null, 'not found');
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json' };
function send(res, status, obj) { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname;
  try {
    if (path === '/') { res.writeHead(302, { location: '/console/' }); return res.end(); }
    if (path === '/health') return send(res, 200, { ok: true });
    const isAdmin = path.startsWith('/admin/'), isGate = path.startsWith('/gate/admin/');
    if (isAdmin || isGate) {
      let raw = ''; for await (const ch of req) raw += ch;
      const body = raw ? JSON.parse(raw) : undefined;
      if (req.headers['x-admin-token'] !== TOKEN) return send(res, 401, isGate ? { error: 'platform admin token required' } : { error: 'unauthorized', message: 'The admin token is missing or wrong.' });
      const parts = path.slice(isAdmin ? 7 : 12).split('/').filter(Boolean).map(decodeURIComponent);
      return send(res, 200, isAdmin ? await admin(req.method, parts, url.searchParams, body) : await gate(req.method, parts, url.searchParams));
    }
    if (path === '/console') { res.writeHead(301, { location: '/console/' }); return res.end(); }
    if (path.startsWith('/console/')) {
      let rel = normalize(decodeURIComponent(path.slice(9)) || 'index.html');
      if (rel.endsWith('/')) rel += 'index.html';
      if (rel.startsWith('..') || rel.includes('\0') || /^(dev-mock|test)\.mjs$/.test(rel)) return send(res, 404, { error: 'not_found' });
      const data = await readFile(join(DIR, rel)).catch(() => null);
      if (!data) return send(res, 404, { error: 'not_found', message: 'No such file.' });
      res.writeHead(200, { 'content-type': MIME[extname(rel)] || 'application/octet-stream', 'cache-control': 'no-store' });
      return res.end(data);
    }
    send(res, 404, { error: 'not_found', message: 'Not found.' });
  } catch (err) {
    if (err instanceof E) return send(res, err.status, err.code ? { error: err.code, message: err.message, ...err.extra } : { error: err.message });
    console.error(err);
    send(res, 500, { error: 'internal', message: 'The mock failed.' });
  }
});
server.listen(PORT, '127.0.0.1', () => console.log(`console mock on http://127.0.0.1:${PORT}/console/  (admin token: ${TOKEN})`));
