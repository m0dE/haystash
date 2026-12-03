// The six commands as functions that return a result object; bin/haystash.js prints it.

import mongodb from 'mongodb';
import { connectPostgres, describePostgresUrl, postgresSource } from './postgres.js';
import { connectMongo, describeMongoUri, mongoSource } from './mongodb.js';
import { importTables, nextSteps, DEFAULT_BATCH_BYTES, MAX_BATCH_ROWS } from './import.js';
import { importUsers } from './users.js';
import { lockColumn } from './lock.js';

export const ACCESS_MODES = ['private', 'owner', 'public_read'];

export async function status({ client }) {
  const o = await client.overview();
  return { command: 'status', server: client.base, connection: client.connection, ...o };
}

export async function access({ client, table, mode }) {
  if (!ACCESS_MODES.includes(mode)) throw new Error(`access mode must be one of: ${ACCESS_MODES.join(', ')}`);
  const t = await client.setAccess(table, mode);
  return { command: 'access', table, access: t.access, policies_intact: t.policies_intact };
}

export function sourceKind(url) {
  if (/^postgres(ql)?:\/\//i.test(url ?? '')) return 'postgres';
  if (/^mongodb(\+srv)?:\/\//i.test(url ?? '')) return 'mongodb';
  throw new Error('the source must be a postgres:// or mongodb:// URL');
}

async function openSource(kind, url, { db, schema, skipColumns }) {
  if (kind === 'postgres') {
    const conn = await connectPostgres(url);
    return { source: postgresSource(conn, { schema, skipColumns }), label: describePostgresUrl(url) };
  }
  const conn = await connectMongo(url, db);
  return { source: mongoSource(conn, { skipColumns }), label: describeMongoUri(url, conn.name) };
}

/** `import postgres` and `import mongodb`. */
export async function importRows({ client, kind, url, opts, io }) {
  const { source, label } = await openSource(kind, url, opts);
  try {
    const all = await source.tables();
    let selected = all;
    if (opts.only?.length) {
      selected = [];
      for (const want of opts.only) {
        const t = all.find(x => x.sourceName === want || x.source === want);
        if (!t) throw new Error(`the source has no ${kind === 'postgres' ? 'table' : 'collection'} named ${JSON.stringify(want)}`);
        selected.push(t);
      }
    }
    for (const key of opts.owners.keys()) {
      if (!selected.some(t => t.sourceName === key || t.source === key)) {
        throw new Error(`--owner ${key}=…: ${JSON.stringify(key)} is not one of the ${kind === 'postgres' ? 'tables' : 'collections'} being imported`);
      }
    }
    const { tables, stopped } = await importTables({
      client,
      adapter: source,
      selected,
      opts: { batchRows: MAX_BATCH_ROWS, batchBytes: DEFAULT_BATCH_BYTES, ...opts },
      io,
    });
    return {
      command: `import ${kind}`,
      dry_run: !!opts.dryRun,
      source: label,
      tables,
      stopped,
      next: opts.dryRun || stopped ? [] : nextSteps(tables, opts),
    };
  } finally {
    await source.close();
  }
}

/** `import users`. */
export async function importUsersCommand({ client, opts, io }) {
  const kind = sourceKind(opts.from);
  if (opts.where && kind !== 'postgres') throw new Error('--where is for a Postgres source; use --filter for MongoDB');
  if (opts.filter && kind !== 'mongodb') throw new Error('--filter is for a MongoDB source; use --where for Postgres');
  let filter;
  if (opts.filter) {
    try {
      filter = mongodb.BSON.EJSON.parse(opts.filter, { relaxed: false });
    } catch {
      throw new Error('--filter must be a JSON object (MongoDB Extended JSON), for example {"erased": {"$ne": true}}');
    }
    if (typeof filter !== 'object' || filter === null || Array.isArray(filter)) throw new Error('--filter must be a JSON object');
  }
  const { source, label } = await openSource(kind, opts.from, { db: opts.db, schema: opts.schema });
  try {
    const result = await importUsers({ client, source, opts: { ...opts, filter }, io });
    result.source = label;
    result.next = !opts.dryRun && result.imported > 0
      ? ['import the tables these users own with --owner <table>=<column>, then: haystash lock <table>.<column> --dry-run']
      : [];
    return result;
  } finally {
    await source.close();
  }
}

export { lockColumn };
