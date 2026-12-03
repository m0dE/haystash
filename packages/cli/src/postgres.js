// Reading a Postgres source: its tables, their columns mapped to Haystash's ten logical types
// (SPEC §4.4), and their rows through a server-side cursor (never a whole table in memory).
//
// Every value is read as Postgres's own text output (DateStyle ISO, TimeZone UTC, shortest
// exact floats) and sent on as a JSON string, so Haystash's Postgres parses it with the same
// input function: nothing passes through a JavaScript number or Date. json and jsonb values are
// sent as the JSON text itself.

import pg from 'pg';
import { assignNames, idString } from './import.js';

/** Postgres spellings → logical type (the server's own rule, SPEC §4.4). */
const LOGICAL = {
  text: 'text', 'character varying': 'text', character: 'text', citext: 'text', 'public.citext': 'text',
  smallint: 'integer', integer: 'integer', bigint: 'bigint', numeric: 'numeric', boolean: 'boolean',
  'timestamp with time zone': 'timestamptz', date: 'date', json: 'jsonb', jsonb: 'jsonb', uuid: 'uuid',
  real: 'double precision', 'double precision': 'double precision',
};

const baseName = t => t.replace(/\(.*\)/, '').replace(/\[\]$/, '').trim();
const q = name => `"${name.replace(/"/g, '""')}"`;
const FETCH = 500;

/** `host:port/database` of a Postgres URL: never its user or password. */
export function describePostgresUrl(url) {
  try {
    const u = new URL(url);
    return `postgres://${u.host}${u.pathname}`;
  } catch {
    return 'postgres source';
  }
}

export async function connectPostgres(url) {
  // Every value as text: no JavaScript Date or number ever holds a source value.
  const client = new pg.Client({ connectionString: url, types: { getTypeParser: () => v => v } });
  try {
    await client.connect();
  } catch (e) {
    throw new Error(`could not connect to the Postgres source ${describePostgresUrl(url)}: ${e.code ?? ''} ${sourceMessage(e)}`.replace(/\s+/g, ' ').trim());
  }
  client.on('error', () => {});
  await client.query("SET DateStyle = 'ISO, YMD'; SET TimeZone = 'UTC'; SET extra_float_digits = 1; SET IntervalStyle = 'postgres'");
  return client;
}

/** A Postgres error's message without anything that could quote a value or the URL. */
function sourceMessage(e) {
  if (e.code === '28P01' || e.code === '28000') return 'the user name or password was refused';
  if (e.code === '3D000') return 'that database does not exist';
  if (e.code === '42601') return 'a syntax error, or more than one statement (Postgres error 42601)';
  if (e.code === 'ECONNREFUSED') return 'nothing is listening there';
  if (e.code === 'ENOTFOUND') return 'the host name was not found';
  return e.code && /^[0-9A-Z]{5}$/.test(e.code) ? `Postgres error ${e.code}` : (e.message ?? 'unknown error').split('\n')[0].slice(0, 200);
}

/** How one source column becomes a Haystash column, or why it cannot. */
function mapColumn(c) {
  const declared = c.declared;
  const eff = c.eff_type;
  const b = baseName(eff);
  if (c.eff_category === 'A') {
    const el = baseName(c.elem_type ?? '');
    if (LOGICAL[el] || c.elem_typtype === 'e' || el === 'timestamp without time zone') {
      return { type: 'jsonb', expr: `to_jsonb(${q(c.column)})::text`, json: true, note: `${declared} copied as a JSON array` };
    }
    return { refuse: `${declared} (an array of a type Haystash has no column type for)` };
  }
  if (c.eff_typtype === 'e') return { type: 'text', expr: `${q(c.column)}::text`, note: `enum ${declared}: labels copied as text` };
  if (b === 'timestamp without time zone') {
    return { type: 'timestamptz', expr: `(${q(c.column)} AT TIME ZONE 'UTC')::text`, note: 'timestamp without time zone: values read as UTC' };
  }
  const logical = LOGICAL[b];
  if (!logical) return { refuse: declared };
  // Only a real change of type is worth a note, not another spelling of the same one.
  const converted = ['smallint', 'real', 'json', 'character', 'citext', 'public.citext'].includes(b);
  const note = c.typtype === 'd' ? `domain ${declared} over ${eff}` : converted ? `${declared} → ${logical}` : null;
  return { type: logical, expr: `${q(c.column)}::text`, json: logical === 'jsonb', note };
}

export function postgresSource(client, { schema = 'public', skipColumns = new Set() } = {}) {
  let catalog;

  async function load() {
    if (catalog) return catalog;
    const cols = (await client.query(
      `SELECT c.relname AS table, a.attname AS column, a.attnum, a.attnotnull AS notnull, a.attgenerated AS generated,
              format_type(a.atttypid, a.atttypmod) AS declared, t.typtype,
              format_type(et.oid, CASE WHEN t.typtype = 'd' THEN t.typtypmod ELSE a.atttypmod END) AS eff_type,
              et.typtype AS eff_typtype, et.typcategory AS eff_category,
              format_type(el.oid, NULL) AS elem_type, el.typtype AS elem_typtype,
              pg_get_expr(d.adbin, d.adrelid) AS "default"
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         JOIN pg_type t ON t.oid = a.atttypid
         JOIN pg_type et ON et.oid = CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE t.oid END
         LEFT JOIN pg_type el ON el.oid = et.typelem AND et.typcategory = 'A'
         LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND NOT c.relispartition
        ORDER BY c.relname, a.attnum`,
      [schema],
    )).rows;
    const pks = (await client.query(
      `SELECT c.relname AS table, array_agg(a.attname::text ORDER BY k.ord) AS cols
         FROM pg_index i
         JOIN pg_class c ON c.oid = i.indrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
         CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
        WHERE i.indisprimary AND n.nspname = $1
        GROUP BY c.relname`,
      [schema],
    )).rows;
    const pk = new Map(pks.map(r => [r.table, parseArray(r.cols)]));
    const tables = new Map();
    for (const c of cols) {
      if (!tables.has(c.table)) tables.set(c.table, []);
      tables.get(c.table).push(c);
    }
    const names = assignNames([...tables.keys()].map(source => ({ source })));
    catalog = { tables, pk, names };
    return catalog;
  }

  return {
    kind: 'postgres',

    async tables() {
      const { tables, names } = await load();
      return [...tables.keys()].map(name => {
        const n = names.get(name);
        return {
          source: `${schema}.${name}`,
          sourceName: name,
          name: n.name,
          notes: n.why ? [`table ${n.why}`] : [],
        };
      });
    },

    async describe(t, { ownerField } = {}) {
      const { tables, pk } = await load();
      const cols = tables.get(t.sourceName);
      const keys = pk.get(t.sourceName) ?? [];
      const plan = { source: t.source, sourceName: t.sourceName, columns: [], notes: [], refused: null, pk: null, ownerNulls: 0 };
      if (keys.length === 0) {
        plan.refused = `${t.source} has no primary key. Haystash needs a single-column primary key to lock anything, and a re-run needs one to recognise rows already copied; add one in the source first`;
        return plan;
      }
      if (keys.length > 1) {
        plan.refused = `${t.source} has a composite primary key (${keys.join(', ')}). Haystash needs a single-column key to lock anything, ` +
          'and importing it with a made-up key would change the shape of the data; give the table a single-column key in the source (or skip it)';
        return plan;
      }
      const kept = cols.filter(c => !skipColumns.has(`${t.sourceName}.${c.column}`) && !skipColumns.has(`${t.source}.${c.column}`));
      for (const c of cols) if (!kept.includes(c)) plan.notes.push(`${c.column}: skipped (--skip-columns)`);
      if (!kept.some(c => c.column === keys[0])) {
        plan.refused = `${t.source}: the primary key ${keys[0]} cannot be skipped`;
        return plan;
      }
      const names = assignNames(kept.map(c => ({ source: c.column })));
      const refused = [];
      for (const c of kept) {
        const m = mapColumn(c);
        if (m.refuse) {
          refused.push(`${t.sourceName}.${c.column} (${m.refuse})`);
          continue;
        }
        const n = names.get(c.column);
        const notes = [n.why, m.note];
        if (c.default) notes.push(`default ${c.default} not copied`);
        if (c.generated) notes.push('generated expression not kept; its values are copied');
        plan.columns.push({
          source: c.column,
          name: n.name,
          type: m.type,
          nullable: c.notnull !== 't' && c.notnull !== true && c.column !== keys[0],
          primary_key: c.column === keys[0],
          note: notes.filter(Boolean).join('; ') || null,
          expr: m.expr,
          json: m.json,
        });
      }
      if (refused.length) {
        plan.refused = `${refused.join(', ')}: Haystash has no column type that holds this faithfully. ` +
          `Convert it in the source, or leave it out with --skip-columns ${refused.map(r => r.split(' ')[0]).join(',')}`;
        return plan;
      }
      plan.pk = plan.columns.find(c => c.primary_key).name;
      plan.order = q(keys[0]);
      if (ownerField) {
        if (!cols.some(c => c.column === ownerField)) {
          plan.refused = `${t.source} has no column ${ownerField} (named in --owner)`;
          return plan;
        }
        const r = await client.query(`SELECT count(*) AS n FROM ${q(schema)}.${q(t.sourceName)} WHERE ${q(ownerField)} IS NULL`);
        plan.ownerNulls = Number(r.rows[0].n);
      }
      return plan;
    },

    async *rows(plan) {
      const own = plan.ownerSource;
      const select = plan.columns.filter(c => !c.added).map(c => (c.isOwner ? `${q(c.source)}::text` : c.expr));
      if (own) select.push(`${q(own)}::text`);
      const sqlText = `SELECT ${select.join(', ')} FROM ${q(schema)}.${q(plan.sourceName)} ORDER BY ${plan.order}`;
      const native = plan.columns.filter(c => !c.added);
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      try {
        await client.query(`DECLARE hs_import NO SCROLL CURSOR FOR ${sqlText}`);
        for (;;) {
          const r = await client.query({ text: `FETCH ${FETCH} FROM hs_import`, rowMode: 'array' });
          for (const row of r.rows) {
            const cells = native.map((c, i) => {
              const v = row[i];
              if (v === null) return 'null';
              if (c.json && v === 'null') plan.jsonNulls = (plan.jsonNulls ?? 0) + 1;
              return c.json ? v : JSON.stringify(v);
            });
            const ownerRaw = own ? row[row.length - 1] : null;
            yield { cells, owner: ownerRaw === null ? null : idString(ownerRaw) };
          }
          if (r.rows.length < FETCH) break;
        }
      } finally {
        await client.query('ROLLBACK').catch(() => {});
      }
    },

    /** Users for `import users`: rows of {id, email, name, hash} as text. */
    async *users({ table, id, email, hash, name, where }) {
      const { tables } = await load();
      if (!tables.has(table)) throw new Error(`the source has no table ${schema}.${table}`);
      const have = new Set(tables.get(table).map(c => c.column));
      for (const [flag, col] of [['--id', id], ['--email', email], ['--hash', hash], ['--name', name]]) {
        if (col && !have.has(col)) throw new Error(`${schema}.${table} has no column ${col} (given as ${flag})`);
      }
      const cols = [id, email, hash, name].map(c => (c ? `${q(c)}::text` : 'NULL'));
      const sqlText = `SELECT ${cols.join(', ')} FROM ${q(schema)}.${q(table)}${where ? ` WHERE (${where})` : ''}`;
      // A --where clause can read, never change, the source: the transaction is READ ONLY, and
      // the query goes through the extended protocol, which refuses a second statement (with the
      // simple protocol `true); COMMIT; DELETE …` would end the transaction and then write).
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      try {
        try {
          await client.query({ text: `DECLARE hs_users NO SCROLL CURSOR FOR ${sqlText}`, queryMode: 'extended' });
        } catch (e) {
          throw new Error(`the source refused the query${where ? ' (check --where)' : ''}: ${sourceMessage(e)}`);
        }
        for (;;) {
          const r = await client.query({ text: `FETCH ${FETCH} FROM hs_users`, rowMode: 'array' });
          for (const [i, e, h, n] of r.rows) yield { id: i, email: e, hash: h, name: n };
          if (r.rows.length < FETCH) break;
        }
      } finally {
        await client.query('ROLLBACK').catch(() => {});
      }
    },

    close: () => client.end().catch(() => {}),
  };
}

/** `array_agg` comes back as Postgres array text, since every parser returns text. */
function parseArray(text) {
  if (Array.isArray(text)) return text;
  const inner = text.slice(1, -1);
  if (!inner) return [];
  const out = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quoted) {
      if (ch === '\\') cur += inner[++i];
      else if (ch === '"') quoted = false;
      else cur += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out;
}
