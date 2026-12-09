// What every import shares, whatever the source: naming rules, the owner column, creating the
// table, sending rows in batches, re-runs (`--append`) and owners the Key Gate does not know
// (refused by the server unless `--skip-unknown-owners` or `--allow-unknown-owners`).
//
// A source adapter (postgres.js, mongodb.js) provides:
//   tables()          → [{ source, name }] every table or collection, cheap (no row reads)
//   describe(t, opts) → a plan: { source, columns: [{ source, name, type, nullable, primary_key,
//                       note }], pk, refused, notes, ownerNulls }
//   rows(plan)        → async iterable of { cells: [JSON text per column], owner: string|null }
// Cells are JSON texts already (not values), so numbers too large for JavaScript reach Postgres
// exactly as they were read.

/** The server's row and byte limits per bulk insert (SPEC §6, §6.3), with room to spare. */
export const MAX_BATCH_ROWS = 5000;
export const DEFAULT_BATCH_BYTES = 4 * 1024 * 1024;
const MAX_BODY = 8 * 1024 * 1024;

// ---- Names ---------------------------------------------------------------------------------------

/** The server accepts letters, digits and `_`, not starting with a digit, at most 55 bytes. */
const MAX_NAME = 55;
const VALID = /^[A-Za-z_][A-Za-z0-9_]*$/;

const validName = n => VALID.test(n) && n.length <= MAX_NAME;

function sanitize(name) {
  let s = Array.from(name, ch => (/[A-Za-z0-9_]/.test(ch) ? ch : '_')).join('');
  if (!s || /^[0-9]/.test(s)) s = `_${s}`;
  return s.slice(0, MAX_NAME);
}

/**
 * Give every source name a target name, by one stated rule:
 * 1. `fixed` names (like `id` for MongoDB's `_id`) are taken first.
 * 2. Names that are already valid keep their spelling, in code-point order of the source name.
 * 3. Other names: every character outside A–Z, a–z, 0–9 and `_` becomes `_`, a leading digit
 *    gets a `_` in front, and the result is cut to 55 bytes; in code-point order.
 * A name equal, ignoring case, to one already taken gets `_2`, `_3`, … (cut to fit 55 bytes).
 * Two names never merge. Returns Map(source → { name, why }) where `why` explains a rename.
 */
export function assignNames(items) {
  const taken = new Map(); // lower-case name → source that took it
  const out = new Map();
  const claim = (src, name, why) => {
    taken.set(name.toLowerCase(), src);
    out.set(src, { name, why });
  };
  const withSuffix = base => {
    for (let n = 2; ; n++) {
      const tail = `_${n}`;
      const cand = base.slice(0, MAX_NAME - tail.length) + tail;
      if (!taken.has(cand.toLowerCase())) return cand;
    }
  };
  const order = (a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0);
  for (const it of items.filter(i => i.fixed)) claim(it.source, it.fixed, it.fixedWhy ?? null);
  const rest = items.filter(i => !i.fixed);
  for (const it of rest.filter(i => validName(i.source)).sort(order)) {
    const other = taken.get(it.source.toLowerCase());
    if (other === undefined) claim(it.source, it.source, null);
    else {
      const name = withSuffix(it.source);
      claim(it.source, name, `renamed to ${name}: clashes with ${JSON.stringify(other)} (names that differ only in case are one name to most SQL tools)`);
    }
  }
  for (const it of rest.filter(i => !validName(i.source)).sort(order)) {
    let name = sanitize(it.source);
    const why = it.source.length > MAX_NAME && VALID.test(it.source)
      ? `longer than ${MAX_NAME} bytes`
      : 'not a valid name (letters, digits and _ only, not starting with a digit)';
    let clash = '';
    if (taken.has(name.toLowerCase())) {
      clash = `; ${name} was taken by ${JSON.stringify(taken.get(name.toLowerCase()))}`;
      name = withSuffix(name);
    }
    claim(it.source, name, `renamed to ${name}: ${why}${clash}`);
  }
  return out;
}

// ---- Ids ---------------------------------------------------------------------------------------

const HEX24 = /^[0-9a-fA-F]{24}$/;

/** SPEC §9: ids are text, written one way; 24 hex characters are lowercased. */
export function idString(s) {
  return HEX24.test(s) ? s.toLowerCase() : s;
}

// ---- Owners ------------------------------------------------------------------------------------

/**
 * Add the owner column to a plan (SPEC §9: the mapped value, as text, goes to `owner`).
 * `field` is the source name of the mapped column. Returns an error message, or null.
 */
function applyOwner(plan, field, { notNull }) {
  const mapped = plan.columns.find(c => c.source === field);
  const existing = plan.columns.find(c => c.name === 'owner');
  if (existing && existing.source !== field) {
    return `${plan.source} already has a column named "owner" (${JSON.stringify(existing.source)}), but the owner mapping names ${JSON.stringify(field)}; ` +
      'map "owner" itself, or rename that column in the source';
  }
  plan.ownerSource = field;
  if (mapped && mapped.name === 'owner') {
    mapped.type = 'text';
    mapped.nullable = !notNull;
    mapped.isOwner = true;
    mapped.note = [mapped.note, 'owner column: values written as text'].filter(Boolean).join('; ');
  } else {
    plan.columns.push({
      source: `(${field})`,
      name: 'owner',
      type: 'text',
      nullable: !notNull,
      primary_key: false,
      isOwner: true,
      added: true,
      note: `added: the value of ${field}, as text`,
    });
  }
  return null;
}

/** Why the server left a row out with --skip-unknown-owners. */
const UNKNOWN_OWNER = 'owner is not a user or imported user in the Key Gate (--skip-unknown-owners)';

/** Column names that usually hold password hashes. */
const HASHY = /^(password|passwd|pw|pwd|pass)(_?hash(ed)?)?$|^(password|pw)_?digest$|^hash(ed)?_?password$|^encrypted_?password$/i;

// ---- Rows --------------------------------------------------------------------------------------

/** One row as the JSON object the server takes. */
function rowJson(keys, plan, rec) {
  const parts = [];
  let ci = 0;
  for (let i = 0; i < plan.columns.length; i++) {
    const c = plan.columns[i];
    let cell;
    if (c.isOwner) {
      cell = rec.owner === null || rec.owner === undefined ? 'null' : JSON.stringify(rec.owner);
      if (!c.added) ci++;
    } else {
      cell = rec.cells[ci++];
    }
    parts.push(`${keys[i]}:${cell}`);
  }
  return `{${parts.join(',')}}`;
}

/**
 * The server refused a batch because of rows whose owner the Key Gate does not know: the import
 * stops here, before it changes anything further.
 */
class UnknownOwners extends Error {
  constructor(info) {
    super('unknown owners');
    this.info = info;
  }
}

class Batcher {
  constructor({ client, table, append, unknownOwners, maxRows, maxBytes, io, result }) {
    Object.assign(this, { client, table, append, unknownOwners, maxRows, maxBytes, io, result });
    this.rows = [];
    this.bytes = 2;
    this.first = 1; // 1-based number of the first row in the batch, in read order
    this.sent = 0;
    this.allowed = 0; // rows inserted with an owner the Key Gate does not know (--allow-unknown-owners)
  }

  async add(json, n) {
    const size = Buffer.byteLength(json) + 1;
    if (size + 2 > MAX_BODY) {
      skip(this.result, `row larger than the server accepts in one request (8 MiB)`);
      return;
    }
    if (this.rows.length && (this.rows.length >= this.maxRows || this.bytes + size > this.maxBytes)) await this.flush();
    if (!this.rows.length) this.first = n;
    this.rows.push(json);
    this.bytes += size;
  }

  /** `last`: no rows follow this batch. */
  async flush(last = false) {
    if (!this.rows.length) return;
    const rows = this.rows;
    const first = this.first;
    this.rows = [];
    this.bytes = 2;
    await this.send(rows, first, last);
    this.result.batches++;
    this.io.progress(`${this.table}: ${this.result.written} rows written${this.result.already_present ? `, ${this.result.already_present} already present` : ''}`);
  }

  async send(rows, first, last) {
    try {
      const r = await this.client.insertRows(this.table, `[${rows.join(',')}]`, { skipExisting: this.append, unknownOwners: this.unknownOwners });
      this.result.written += r.inserted;
      this.result.already_present += r.existing ?? 0;
      if (r.unknown_owner && this.unknownOwners === 'skip') skip(this.result, UNKNOWN_OWNER, r.unknown_owner);
      if (r.unknown_owner && this.unknownOwners === 'allow') this.allowed += r.unknown_owner;
    } catch (e) {
      if (e.status === 400 && e.code === 'unknown_owner') {
        throw new UnknownOwners({
          table: this.table,
          count: e.body?.count ?? null,
          examples: e.body?.examples ?? [],
          rows: [first, first + rows.length - 1],
          last_batch: last,
        });
      }
      const err = new Error(`rows ${first}–${first + rows.length - 1} (in read order) were refused: ${e.readable ?? e.message}`);
      err.cause = e;
      throw err;
    }
  }
}

function skip(result, reason, n = 1) {
  result.skipped[reason] = (result.skipped[reason] ?? 0) + n;
}

/** Whether an existing table can take these rows; an error message, or null. */
function appendable(plan, table) {
  if (plan.pk && table.pk !== plan.pk) return `the existing table's primary key is ${table.pk ?? 'missing'}, not ${plan.pk}`;
  for (const c of plan.columns) {
    const t = table.columns.find(x => x.name === c.name);
    if (!t) return `the existing table has no column ${c.name}`;
    if (t.lock) return `column ${c.name} is locked; new values cannot be imported into it as plaintext (import before locking, or write them from the app)`;
    if (t.type !== c.type) return `column ${c.name} is ${t.type} in the existing table, but the source maps to ${c.type}`;
  }
  return null;
}

/**
 * Import every planned table. Never throws for one table's problem: each table's outcome is in
 * its result (`created`, `appended`, `exists`, `planned`, `refused`, `failed`). Returns
 * `{ tables, stopped }`: `stopped` is set when the server refused rows whose owner the Key Gate
 * does not know; the tables after that one are not started.
 */
export async function importTables({ client, adapter, selected, opts, io }) {
  const results = [];
  let stopped = null;
  for (const t of selected) {
    if (stopped) break;
    const result = {
      source: t.source,
      target: t.name,
      status: null,
      read: 0,
      written: 0,
      already_present: 0,
      skipped: {},
      batches: 0,
      columns: [],
      notes: [...(t.notes ?? [])],
      error: null,
      access: null,
      existing_access: null,
    };
    results.push(result);
    try {
      await importTable({ client, adapter, t, opts, io, result });
    } catch (e) {
      if (e instanceof UnknownOwners) {
        stopped = e.info;
        result.status = 'failed';
        result.error = `stopped: rows whose owner the Key Gate does not know (${result.written} rows written before them are in ${t.name})`;
        continue;
      }
      const started = result.status === 'created' || result.status === 'appended';
      result.status = 'failed';
      result.error = e.readable ?? e.message;
      if (started) {
        result.error += `. The ${result.written} rows written before it are in ${t.name}; after fixing the cause, run the same command with --append to add the rest`;
      }
    }
  }
  return { tables: results, stopped };
}

/** One table: plan it, then (unless refused or a dry run) create it and copy its rows. Its
 * outcome goes into `result`; throws for a failure that stops the table. */
async function importTable({ client, adapter, t, opts, io, result }) {
  const refuse = error => {
    result.status = 'refused';
    result.error = error;
  };
  if (t.refused) return refuse(t.refused);
  const existing = await client.table(t.name);
  result.existing_access = existing?.access ?? null;
  if (existing && !opts.append) {
    result.status = 'exists';
    result.notes.push(`${t.name} already exists in Haystash DB: skipped (re-run with --append to add the rows it is missing)`);
    return;
  }
  const ownerField = opts.owners.get(t.source) ?? opts.owners.get(t.sourceName);
  const plan = await planTable({ adapter, t, ownerField, opts, result });
  if (plan.refused) return refuse(plan.refused);
  const why = existing && appendable(plan, existing);
  if (why) return refuse(`cannot append to ${t.name}: ${why}`);
  if (opts.dryRun) {
    result.status = existing ? 'would append' : 'planned';
    return;
  }
  if (!existing) {
    await client.createTable({
      name: t.name,
      bare: true,
      columns: plan.columns.map(c => ({ name: c.name, type: c.type, nullable: c.nullable, primary_key: !!c.primary_key })),
    });
    io.progress(`${t.name}: created`);
  }
  result.status = existing ? 'appended' : 'created';
  await copyRows({ client, adapter, t, plan, ownerField, append: !!existing, opts, io, result });
  if (opts.access && ownerField) {
    try {
      const after = await client.setAccess(t.name, opts.access);
      result.access = after.access;
    } catch (e) {
      result.notes.push(`access could not be set to ${opts.access}: ${e.readable ?? e.message}`);
      result.status = 'failed';
      result.error = `rows imported, but access could not be set to ${opts.access}`;
    }
  }
}

/** The adapter's plan of a table with the owner column added, its notes and columns in `result`. */
async function planTable({ adapter, t, ownerField, opts, result }) {
  const plan = await adapter.describe(t, { ownerField });
  result.notes.push(...(plan.notes ?? []));
  if (!plan.refused && ownerField) {
    const err = applyOwner(plan, ownerField, { notNull: opts.skipUnknownOwners || plan.ownerNulls === 0 });
    if (err) plan.refused = err;
    else if (plan.ownerNulls > 0 && !opts.skipUnknownOwners) {
      result.notes.push(`${plan.ownerNulls} rows have no value in ${ownerField}: their owner stays empty, so "owner" is nullable and this table cannot be given access "owner" until they are fixed or deleted`);
    }
  }
  const hashes = plan.columns.filter(c => HASHY.test(c.source)).map(c => c.source);
  if (hashes.length) {
    result.notes.push(`${hashes.join(', ')} ${hashes.length === 1 ? 'looks like a column' : 'look like columns'} of password hashes: imported rows are readable by your backend and the admin API. ` +
      'Leave them out with --skip-columns, and use haystash import users for passwords');
  }
  result.columns = plan.columns.map(c => ({
    source: c.source, name: c.name, type: c.type, nullable: c.nullable, primary_key: !!c.primary_key, note: c.note ?? null,
  }));
  return plan;
}

/** Read the table's rows from the source and send them in batches, then note what to know. */
async function copyRows({ client, adapter, t, plan, ownerField, append, opts, io, result }) {
  const keys = plan.columns.map(c => JSON.stringify(c.name));
  const batcher = new Batcher({
    client,
    table: t.name,
    append,
    unknownOwners: !ownerField ? undefined : opts.skipUnknownOwners ? 'skip' : opts.allowUnknownOwners ? 'allow' : undefined,
    maxRows: opts.batchRows, maxBytes: opts.batchBytes, io, result,
  });
  for await (const rec of adapter.rows(plan)) {
    result.read++;
    if (rec.error) {
      skip(result, rec.error);
      continue;
    }
    // Rows with no owner value at all are left out here; the server checks the others
    // against the Key Gate (unknown_owners=skip) and counts them.
    if (ownerField && opts.skipUnknownOwners && (rec.owner === null || rec.owner === undefined || rec.owner === '')) {
      skip(result, `no owner in ${ownerField} (--skip-unknown-owners)`);
      continue;
    }
    await batcher.add(rowJson(keys, plan, rec), result.read);
  }
  await batcher.flush(true);
  if (batcher.allowed) {
    result.notes.push(`${batcher.allowed} row${batcher.allowed === 1 ? ' has an owner' : 's have owners'} the Key Gate does not know (--allow-unknown-owners): no column of ${t.name} can be locked until those users are imported or the rows are deleted`);
  }
  if (plan.jsonNulls) {
    result.notes.push(`${plan.jsonNulls} JSON null value${plan.jsonNulls === 1 ? ' in jsonb columns is' : 's in jsonb columns are'} stored as SQL NULL, as Haystash stores every JSON null`);
  }
  if (result.already_present) {
    result.notes.push(`${result.already_present} rows were already there and were left as they are`);
  }
}

/** The commands to run next, from what was imported. */
export function nextSteps(results, opts) {
  const next = [];
  for (const r of results) {
    if (!['created', 'appended'].includes(r.status)) continue;
    const owner = r.columns.some(c => c.name === 'owner');
    if (!owner) continue;
    if ((r.access ?? r.existing_access) !== 'owner') next.push(`haystash access ${r.target} owner`);
    const lockable = r.columns.find(c => !c.primary_key && c.name !== 'owner' && !c.added);
    if (lockable) next.push(`haystash lock ${r.target}.<column> --dry-run`);
  }
  if (!next.length && results.some(r => ['created', 'appended'].includes(r.status)) && !opts.owners.size) {
    next.push('re-import with --owner <table>=<column> to say who owns each row, before locking a column');
  }
  return [...new Set(next)];
}
