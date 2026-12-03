// Reading a MongoDB source. Every document of a collection is scanned (not a sample) to decide
// each top-level field's column type; a second scan copies the rows. Both scans use a cursor in
// `_id` order, so nothing holds a whole collection in memory.
//
// Top-level fields:
//   _id                           → id text primary key (ObjectId as 24-char lowercase hex; a
//                                   string of 24 hex characters lowercased; numbers as digits)
//   strings, ObjectIds            → text (ObjectIds as lowercase hex)
//   booleans                      → boolean
//   whole numbers within ±2^53, Long → bigint
//   any fraction (or a whole number beyond ±2^53) → double precision
//   Decimal128, or fractions mixed with Longs beyond ±2^53 → numeric (exact)
//   Date                          → timestamptz
//   UUID (Binary subtype 4)       → uuid
//   documents, arrays, mixed kinds → jsonb
//   other Binary, Timestamp, regex, code, MinKey/MaxKey → refused (leave out with --skip-columns)
//   missing field or null         → NULL
// Inside jsonb values: ObjectId → hex string, Date → ISO 8601 string (UTC, milliseconds), Long and
// Decimal128 → JSON numbers written exactly (Decimal128 NaN/Infinity as strings), NaN and
// ±Infinity doubles → the strings "NaN", "Infinity", "-Infinity", UUID → its string, other Binary
// → base64 string, anything else → its MongoDB Extended JSON (relaxed) form.

import mongodb from 'mongodb';

const { MongoClient } = mongodb;
const { EJSON } = mongodb.BSON;
import { assignNames, idString } from './import.js';

const SAFE = 2 ** 53;

/** `mongodb://host/db` of a MongoDB URI: never its user or password. */
export function describeMongoUri(uri, db) {
  const m = /^(mongodb(?:\+srv)?:\/\/)(?:[^@/]*@)?([^/?]*)/.exec(uri ?? '');
  return m ? `${m[1]}${m[2]}/${db ?? ''}` : 'mongodb source';
}

export async function connectMongo(uri, dbName) {
  let client;
  try {
    client = new MongoClient(uri, { serverSelectionTimeoutMS: 10_000, useBigInt64: true, monitorCommands: false });
    await client.connect();
  } catch (e) {
    await client?.close().catch(() => {});
    throw new Error(`could not connect to the MongoDB source ${describeMongoUri(uri, dbName)}: ${mongoMessage(e)}`);
  }
  const name = dbName || /^mongodb(?:\+srv)?:\/\/[^/]*\/([^?]+)/.exec(uri)?.[1];
  if (!name) {
    await client.close().catch(() => {});
    throw new Error('name the MongoDB database with --db (or in the URI path)');
  }
  return { client, db: client.db(name), name };
}

/** A driver error as a sentence without the URI or credentials. */
function mongoMessage(e) {
  if (e?.name === 'MongoServerSelectionError') return 'no server answered (check the host and port)';
  if (e?.codeName === 'AuthenticationFailed' || /auth/i.test(e?.message ?? '')) return 'the user name or password was refused';
  if (e?.name === 'MongoParseError' || e?.name === 'MongoAPIError') return 'the URI is not valid';
  return e?.codeName ?? e?.name ?? 'unknown error';
}

// ---- Values --------------------------------------------------------------------------------------

/** What kind of value this is, for typing. */
function kindOf(v) {
  if (v === null || v === undefined) return 'null';
  switch (typeof v) {
    case 'string': return 'string';
    case 'boolean': return 'bool';
    case 'number': return Number.isSafeInteger(v) ? 'int' : 'double';
    case 'bigint': return 'long';
    default: break;
  }
  if (v instanceof Date) return 'date';
  if (Array.isArray(v)) return 'array';
  switch (v._bsontype) {
    case 'ObjectId': return 'objectId';
    case 'Decimal128': return 'decimal';
    case 'Long': return 'long';
    case 'Int32': return 'int';
    case 'Double': return Number.isSafeInteger(v.value) ? 'int' : 'double';
    case 'Binary': return v.sub_type === 4 ? 'uuid' : 'binary';
    case undefined: return v instanceof RegExp ? 'regex' : 'object';
    default: return v._bsontype.toLowerCase();
  }
}

const NUMBER = new Set(['int', 'long', 'double', 'decimal']);
const NESTED = new Set(['object', 'array']);
const REFUSED = { binary: 'Binary data', timestamp: 'BSON Timestamps', regex: 'regular expressions', bsonregexp: 'regular expressions', code: 'JavaScript code', minkey: 'MinKey', maxkey: 'MaxKey', dbref: 'DBRefs', bsonsymbol: 'symbols' };

function uuidText(b) {
  const h = Buffer.from(b.buffer).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function isoDate(d) {
  if (Number.isNaN(d.getTime())) throw new Error('a date outside the range JavaScript can read');
  return d.toISOString();
}

function numberJson(n) {
  if (Number.isFinite(n)) return String(n);
  return JSON.stringify(Number.isNaN(n) ? 'NaN' : n > 0 ? 'Infinity' : '-Infinity');
}

/** Decimal128 as text: its exact digits, or NaN / Infinity / -Infinity. */
function decimalText(d) {
  const s = d.toString();
  return s === '-NaN' ? 'NaN' : s;
}

function decimalJson(d) {
  const s = decimalText(d);
  return /^-?(NaN|Inf)/.test(s) ? JSON.stringify(s) : s;
}

/** A value as JSON text, by the documented rules for nested values. */
export function toJson(v) {
  if (v === null || v === undefined) return 'null';
  switch (typeof v) {
    case 'string': return JSON.stringify(v);
    case 'boolean': return v ? 'true' : 'false';
    case 'number': return numberJson(v);
    case 'bigint': return v.toString();
    default: break;
  }
  if (v instanceof Date) return JSON.stringify(isoDate(v));
  if (Array.isArray(v)) return `[${v.map(toJson).join(',')}]`;
  switch (v._bsontype) {
    case 'ObjectId': return JSON.stringify(v.toHexString());
    case 'Long': return v.toString();
    case 'Int32': case 'Double': return numberJson(v.value);
    case 'Decimal128': return decimalJson(v);
    case 'Binary': return JSON.stringify(v.sub_type === 4 ? uuidText(v) : Buffer.from(v.buffer).toString('base64'));
    case undefined:
      if (v instanceof RegExp) return EJSON.stringify(v, { relaxed: true });
      return `{${Object.entries(v).map(([k, x]) => `${JSON.stringify(k)}:${toJson(x)}`).join(',')}}`;
    default: return EJSON.stringify(v, { relaxed: true });
  }
}

/** A value as id text (SPEC §9), or null when it has no single text form. */
export function idText(v) {
  switch (kindOf(v)) {
    case 'string': return idString(v);
    case 'objectId': return v.toHexString();
    case 'int': case 'long': return typeof v === 'object' ? v.toString() : String(v);
    case 'uuid': return uuidText(v);
    case 'date': return isoDate(v);
    case 'decimal': return v.toString();
    default: return null;
  }
}

/** One value as the JSON text for a column of `type`. */
function cell(v, type) {
  if (v === null || v === undefined) return 'null';
  switch (type) {
    case 'text': return JSON.stringify(kindOf(v) === 'objectId' ? v.toHexString() : String(v));
    case 'boolean': return v ? 'true' : 'false';
    case 'timestamptz': return JSON.stringify(isoDate(v));
    case 'uuid': return JSON.stringify(uuidText(v));
    case 'bigint': return JSON.stringify(v.toString());
    case 'double precision': return typeof v === 'number' ? numberJson(v) : JSON.stringify(v.toString());
    case 'numeric': {
      if (typeof v === 'number') return JSON.stringify(Number.isNaN(v) ? 'NaN' : String(v));
      return JSON.stringify(v._bsontype === 'Decimal128' ? decimalText(v) : v.toString());
    }
    default: return toJson(v);
  }
}

// ---- Typing ------------------------------------------------------------------------------------

function decide(field, st) {
  const kinds = [...st.kinds].filter(k => k !== 'null').sort();
  const list = kinds.join(', ');
  const bad = kinds.filter(k => REFUSED[k] || !['string', 'objectId', 'bool', 'date', 'uuid', ...NUMBER, ...NESTED].includes(k));
  if (bad.length) return { refuse: `${field} holds ${bad.map(k => REFUSED[k] ?? k).join(' and ')}` };
  if (!kinds.length) return { type: 'text', note: 'always missing or null' };
  if (kinds.every(k => k === 'string' || k === 'objectId')) {
    return { type: 'text', note: kinds.includes('objectId') ? `ObjectIds written as 24-character hex${kinds.length > 1 ? ' (strings and ObjectIds)' : ''}` : null };
  }
  if (kinds.length === 1 && kinds[0] === 'bool') return { type: 'boolean' };
  if (kinds.length === 1 && kinds[0] === 'date') return { type: 'timestamptz' };
  if (kinds.length === 1 && kinds[0] === 'uuid') return { type: 'uuid', note: 'UUID binary values written as UUIDs' };
  if (kinds.every(k => NUMBER.has(k))) {
    const mixed = kinds.length > 1 ? `numbers of several kinds (${list})` : null;
    if (kinds.includes('decimal')) return { type: 'numeric', note: [mixed, 'Decimal128 kept exact'].filter(Boolean).join('; ') };
    if (kinds.includes('double')) {
      if (st.unsafeLong) return { type: 'numeric', note: `fractions and whole numbers beyond 2^53: numeric keeps both exact` };
      return { type: 'double precision', note: mixed };
    }
    return { type: 'bigint', note: mixed };
  }
  if (kinds.every(k => NESTED.has(k))) return { type: 'jsonb', note: kinds.length > 1 ? 'documents and arrays: stored as JSON' : null };
  return { type: 'jsonb', note: `mixed types (${list}): stored as JSON`, mixed: true };
}

// ---- The source --------------------------------------------------------------------------------

export function mongoSource({ client, db }, { skipColumns = new Set() } = {}) {
  let names;
  async function load() {
    if (names) return names;
    const all = await db.listCollections({}, { nameOnly: false }).toArray();
    const colls = all.filter(c => !c.name.startsWith('system.'));
    names = { list: colls, map: assignNames(colls.map(c => ({ source: c.name }))) };
    return names;
  }

  const isSkipped = (coll, field) => skipColumns.has(`${coll}.${field}`);

  return {
    kind: 'mongodb',

    async tables() {
      const { list, map } = await load();
      return list.map(c => ({
        source: c.name,
        sourceName: c.name,
        name: map.get(c.name).name,
        notes: map.get(c.name).why ? [`table ${map.get(c.name).why}`] : [],
        refused: c.type === 'view' ? `${c.name} is a view; import the collections it reads from` : null,
      }));
    },

    /** Scan every document of the collection and plan its columns. */
    async describe(t, { ownerField } = {}) {
      const plan = { source: t.source, sourceName: t.sourceName, columns: [], notes: [], refused: null, pk: 'id', ownerNulls: 0 };
      const fields = new Map(); // field → { kinds, unsafeLong }
      let count = 0;
      for await (const doc of db.collection(t.sourceName).find({}, { sort: { _id: 1 } })) {
        count++;
        for (const [k, v] of Object.entries(doc)) {
          let st = fields.get(k);
          if (!st) fields.set(k, (st = { kinds: new Set(), unsafeLong: false }));
          const kind = kindOf(v);
          st.kinds.add(kind);
          if (kind === 'long' && (v > SAFE || v < -SAFE)) st.unsafeLong = true;
        }
        if (ownerField) {
          const o = ownerField === '_id' ? doc._id : doc[ownerField];
          if (o === null || o === undefined || idText(o) === null) plan.ownerNulls++;
        }
      }
      plan.rowsSeen = count;
      plan.scanned = new Set(fields.keys());
      plan.notes.push(`${count} documents scanned to choose column types`);
      if (ownerField && ownerField !== '_id' && !fields.has(ownerField) && count > 0) {
        plan.refused = `no document in ${t.source} has a field ${ownerField} (named in --owner)`;
        return plan;
      }
      const idKinds = [...(fields.get('_id')?.kinds ?? [])].filter(k => !['string', 'objectId', 'int', 'long', 'uuid', 'date', 'decimal'].includes(k));
      if (idKinds.length) {
        plan.refused = `${t.source} has _id values that are ${idKinds.join(' and ')}, which have no single text form for the id column`;
        return plan;
      }
      const all = [...fields.keys()].filter(f => f !== '_id');
      const kept = all.filter(f => !isSkipped(t.sourceName, f));
      for (const f of all) if (!kept.includes(f)) plan.notes.push(`${f}: skipped (--skip-columns)`);
      const map = assignNames([
        { source: '_id', fixed: 'id', fixedWhy: '_id becomes the primary key id' },
        ...kept.map(f => ({ source: f })),
      ]);
      plan.columns.push({ source: '_id', name: 'id', type: 'text', nullable: false, primary_key: true, note: '_id as text (ObjectIds as 24-character lowercase hex)', field: '_id' });
      const refused = [];
      for (const f of kept.sort()) {
        const d = decide(f, fields.get(f));
        if (d.refuse) {
          refused.push(d.refuse);
          continue;
        }
        const n = map.get(f);
        plan.columns.push({
          source: f, name: n.name, type: d.type, nullable: true, primary_key: false,
          note: [n.why, d.note].filter(Boolean).join('; ') || null, field: f, kinds: fields.get(f).kinds,
        });
        if (d.mixed) plan.notes.push(`${f}: ${d.note}`);
        if (n.why) plan.notes.push(`${f}: ${n.why}`);
      }
      if (refused.length) {
        plan.refused = `${refused.join('; ')}, which no column type holds. Leave ${refused.length > 1 ? 'them' : 'it'} out with --skip-columns ` +
          refused.map(r => `${t.sourceName}.${r.split(' holds ')[0]}`).join(',');
      }
      return plan;
    },

    async *rows(plan) {
      const native = plan.columns.filter(c => !c.added);
      const own = plan.ownerSource;
      let n = 0;
      for await (const doc of db.collection(plan.sourceName).find({}, { sort: { _id: 1 } })) {
        n++;
        // A document written between the two scans may not fit the columns chosen: skip it and
        // say so, rather than drop a field or fail the batch.
        const changed = Object.keys(doc).find(k => !plan.scanned.has(k))
          ?? native.find(c => c.kinds && c.type !== 'jsonb' && !c.kinds.has(kindOf(doc[c.field])) && kindOf(doc[c.field]) !== 'null')?.source;
        if (changed) {
          yield { error: `the document changed after the type scan (field ${changed}); import again with --append to add it`, n };
          continue;
        }
        try {
          const cells = native.map(c => (c.field === '_id' ? JSON.stringify(idText(doc._id)) : c.isOwner ? 'null' : cell(doc[c.field], c.type)));
          const o = own ? (own === '_id' ? doc._id : doc[own]) : null;
          yield { cells, owner: own ? idText(o) : null };
        } catch (e) {
          yield { error: `a value could not be converted (${e.message})`, n };
        }
      }
    },

    /** Users for `import users`. */
    async *users({ table, id, email, hash, name, filter }) {
      const coll = db.collection(table);
      const projection = Object.fromEntries([id, email, hash, name].filter(Boolean).map(f => [f, 1]));
      for await (const doc of coll.find(filter ?? {}, { projection })) {
        const text = f => {
          if (!f) return null;
          const v = doc[f];
          if (v === null || v === undefined) return null;
          return f === id ? idText(v) : typeof v === 'string' ? v : null;
        };
        yield { id: text(id), email: text(email), hash: text(hash), name: text(name) };
      }
    },

    close: () => client.close().catch(() => {}),
  };
}
