#!/usr/bin/env node
// haystash: the Haystash DB command-line tool (docs/db/SPEC.md §9). Parses arguments, runs one
// command from src/commands.js and prints its result with src/output.js.
// Exit codes: 0 done; 1 an error, or a table that was refused or failed; 2 a lock has blockers.

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline/promises';
import { AdminClient } from '../src/client.js';
import { access, importRows, importUsersCommand, lockColumn, status } from '../src/commands.js';
import { lockExitCode } from '../src/lock.js';
import { createIo, render, urlSecrets } from '../src/output.js';

const USAGE = `haystash: import an existing database into Haystash DB and lock columns.

Usage:
  haystash status
  haystash import postgres [<source-url>] [--tables a,b] [--owner table=column …]
  haystash import mongodb [<uri>] --db <name> [--collections a,b] [--owner collection=field …]
  haystash import users [--from <postgres-url|mongodb-uri>] --source <table> --id <f> --email <f> --hash <f> [--name <f>]
  haystash import users [--from <postgres-url|mongodb-uri>] --source <table> --id <f> [--email <f>] [--name <f>] --external
  haystash lock <table>.<column> [--dry-run] [--yes] [--no-wait]
  haystash access <table> <private|owner|public_read>

Connection (every command):
  HAYSTASH_URL, HAYSTASH_ADMIN_TOKEN    or --url <url>, --admin-token <token> (the flag lands in shell history)
  HAYSTASH_URL, HAYSTASH_CLI_TOKEN      a hosted project: HAYSTASH_URL=<site>/api/cli/<project ref>
                                        and the project's CLI token from the dashboard (set one token, not both)

Source database (imports):
  HAYSTASH_SOURCE_URL       or --source-url-file <path> (a file holding the URL), or the URL as an
                            argument (a password in it lands in shell history and the process list)

Imports:
  --dry-run                 show what would be created and how each field maps; change nothing
  --append                  add rows to tables that already exist (rows already there are left as they are)
  --owner t=col             write col's value, as text, to the table's "owner" column (repeatable)
  --skip-unknown-owners     leave out rows whose owner is not a user or imported user in the Key Gate
                            (without it or --allow-unknown-owners, such a row stops the import)
  --allow-unknown-owners    import those rows anyway; each one blocks locking its table until fixed
  --access owner            set the access mode of tables with an owner mapping after importing
  --skip-columns t.c,…      leave these columns out (for types Haystash has no column type for)
  --schema <name>           Postgres schema to read (default public)
  --db <name>               MongoDB database (or put it in the URI path)
  --where <sql>             import users: only rows matching this condition (Postgres)
  --filter <json>           import users: only documents matching this filter (MongoDB)
  --external                import users: your app signs its users in itself (Google, Discord, its own
                            passwords) and will sign them in to Haystash with tickets; no password hash
                            is read, and a user without an email is kept

Output:
  --json                    print the result as JSON
`;

const OPTIONS = {
  url: { type: 'string' },
  'admin-token': { type: 'string' },
  tables: { type: 'string' },
  collections: { type: 'string' },
  owner: { type: 'string', multiple: true },
  'skip-unknown-owners': { type: 'boolean' },
  'allow-unknown-owners': { type: 'boolean' },
  'source-url-file': { type: 'string' },
  'skip-columns': { type: 'string' },
  append: { type: 'boolean' },
  'dry-run': { type: 'boolean' },
  access: { type: 'string' },
  schema: { type: 'string' },
  db: { type: 'string' },
  from: { type: 'string' },
  source: { type: 'string' },
  id: { type: 'string' },
  email: { type: 'string' },
  hash: { type: 'string' },
  external: { type: 'boolean' },
  name: { type: 'string' },
  where: { type: 'string' },
  filter: { type: 'string' },
  yes: { type: 'boolean', short: 'y' },
  'no-wait': { type: 'boolean' },
  json: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  'batch-rows': { type: 'string' },
  'batch-bytes': { type: 'string' },
};

const COMMON = ['url', 'admin-token', 'json', 'help'];
const ROWS = ['source-url-file', 'owner', 'skip-unknown-owners', 'allow-unknown-owners', 'skip-columns', 'append', 'dry-run', 'access', 'batch-rows', 'batch-bytes'];
const ALLOWED = {
  status: [],
  'import postgres': [...ROWS, 'tables', 'schema'],
  'import mongodb': [...ROWS, 'collections', 'db'],
  'import users': ['from', 'source-url-file', 'source', 'id', 'email', 'hash', 'name', 'where', 'filter', 'db', 'schema', 'dry-run', 'external'],
  lock: ['dry-run', 'yes', 'no-wait'],
  access: [],
};

class UsageError extends Error {}

const list = s => (s ? s.split(',').map(x => x.trim()).filter(Boolean) : []);

function owners(values = []) {
  const m = new Map();
  for (const v of values) {
    const i = v.indexOf('=');
    if (i <= 0 || i === v.length - 1) throw new UsageError(`--owner takes table=column, not ${JSON.stringify(v)}`);
    const t = v.slice(0, i);
    if (m.has(t)) throw new UsageError(`--owner names ${t} twice`);
    m.set(t, v.slice(i + 1));
  }
  return m;
}

function positiveInt(v, flag, max) {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > max) throw new UsageError(`${flag} must be a whole number from 1 to ${max}`);
  return n;
}

const SOURCE_ONCE = 'give the source once: as an argument, with --source-url-file, or in HAYSTASH_SOURCE_URL';

/**
 * The source database URL of an import: the argument (`--from` for users), else the file named by
 * --source-url-file, else HAYSTASH_SOURCE_URL. `inArgv` when it came from the command line.
 */
function sourceOf(command, o, pos) {
  if (!command.startsWith('import ')) return {};
  const arg = command === 'import users' ? o.from : pos[2];
  const file = o['source-url-file'];
  if (arg !== undefined && file !== undefined) throw new UsageError(SOURCE_ONCE);
  if (arg !== undefined) return { url: arg, inArgv: true };
  if (file !== undefined) {
    let text;
    try {
      text = readFileSync(file, 'utf8');
    } catch (e) {
      throw new UsageError(`could not read --source-url-file ${file}: ${e.code ?? 'unreadable'}`);
    }
    const url = text.trim();
    if (!url || /\s/.test(url)) throw new UsageError(`--source-url-file ${file} must hold one URL and nothing else`);
    return { url };
  }
  if (process.env.HAYSTASH_SOURCE_URL) return { url: process.env.HAYSTASH_SOURCE_URL.trim() };
  throw new UsageError(`no source database: ${SOURCE_ONCE.replace('give the source once: ', 'give it ')}`);
}

/** Whether a source URL carries a password (in its user info, or as a `password` parameter). */
function hasPassword(url) {
  const m = /^[a-z+]+:\/\/([^@/]*)@/i.exec(url);
  return (!!m && m[1].includes(':') && m[1].indexOf(':') < m[1].length - 1) || /[?&]password=[^&]/i.test(url);
}

async function typedConfirmation(expected) {
  const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY });
  try {
    process.stderr.write(`Locking cannot be undone. Type ${expected} to lock it: `);
    const answer = await new Promise(resolve => {
      rl.once('line', resolve);
      rl.once('close', () => resolve(''));
    });
    if (!process.stdin.isTTY) process.stderr.write('\n');
    return answer.trim() === expected;
  } finally {
    rl.close();
  }
}

/** The arguments, checked: `{ help: true }`, or the command and its options. */
function parse(argv) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    throw new UsageError(e.message);
  }
  const { values: o, positionals: pos } = parsed;
  if (o.help || pos.length === 0) return { help: true };
  const command = pos[0] === 'import' ? `import ${pos[1] ?? ''}`.trim() : pos[0];
  if (!ALLOWED[command]) throw new UsageError(`unknown command: ${pos.slice(0, 2).join(' ')}`);
  for (const k of Object.keys(o)) {
    if (!COMMON.includes(k) && !ALLOWED[command].includes(k)) throw new UsageError(`--${k} does not apply to haystash ${command}`);
  }
  return { command, o, pos };
}

/** The source of an import, the output (hiding the token and the source's password) and the
 * client of the server, with the warnings about how they were given. */
function connect({ command, o, pos }) {
  const adminToken = o['admin-token'] ?? process.env.HAYSTASH_ADMIN_TOKEN;
  const cliToken = process.env.HAYSTASH_CLI_TOKEN;
  if (adminToken && cliToken) {
    throw new UsageError(`both ${o['admin-token'] ? '--admin-token' : 'HAYSTASH_ADMIN_TOKEN'} and HAYSTASH_CLI_TOKEN are set; set only one (HAYSTASH_CLI_TOKEN for a hosted project, the admin token for your own server)`);
  }
  const token = cliToken || adminToken;
  const kind = cliToken ? 'cli' : 'admin';
  const source = sourceOf(command, o, pos);
  errIo.secrets.push(...urlSecrets(source.url));
  const io = createIo({ secrets: [token, ...urlSecrets(source.url)].filter(Boolean) });
  if (o['admin-token']) io.warn('--admin-token puts the token in your shell history; prefer HAYSTASH_ADMIN_TOKEN');
  if (source.inArgv && hasPassword(source.url)) {
    io.warn('the source URL on the command line puts its password in your shell history and the process list; prefer HAYSTASH_SOURCE_URL or --source-url-file');
  }
  const client = new AdminClient({ url: o.url ?? process.env.HAYSTASH_URL, token, kind, onRetry: msg => io.progress(msg) });
  if (client.insecure) io.warn(`${client.host} is reached over plain http: the ${kind === 'cli' ? 'CLI' : 'admin'} token crosses the network unencrypted`);
  return { source, io, client };
}

/** The import options of `import postgres` and `import mongodb`, checked. */
function importOptions(o, kind, io) {
  if (o.access && o.access !== 'owner' && o.access !== 'private') throw new UsageError('--access takes owner or private');
  const opts = {
    only: list(kind === 'postgres' ? o.tables : o.collections),
    owners: owners(o.owner),
    skipColumns: new Set(list(o['skip-columns'])),
    skipUnknownOwners: !!o['skip-unknown-owners'],
    allowUnknownOwners: !!o['allow-unknown-owners'],
    append: !!o.append,
    dryRun: !!o['dry-run'],
    access: o.access,
    schema: o.schema ?? 'public',
    db: o.db,
  };
  if (opts.skipUnknownOwners && opts.allowUnknownOwners) throw new UsageError('--allow-unknown-owners and --skip-unknown-owners cannot be used together');
  if (opts.skipUnknownOwners && !opts.owners.size) throw new UsageError('--skip-unknown-owners needs --owner');
  if (opts.allowUnknownOwners && !opts.owners.size) throw new UsageError('--allow-unknown-owners needs --owner');
  if (opts.allowUnknownOwners) {
    io.warn('--allow-unknown-owners: rows whose owner is not a user or imported user in the Key Gate are imported anyway; ' +
      'each such row will block locking any column of its table until that user is imported or the row is deleted');
  }
  if (opts.access && !opts.owners.size) throw new UsageError('--access needs --owner: a table without an owner column can only be private');
  const rows = positiveInt(o['batch-rows'], '--batch-rows', 5000);
  const bytes = positiveInt(o['batch-bytes'], '--batch-bytes', 7 * 1024 * 1024);
  if (rows) opts.batchRows = rows;
  if (bytes) opts.batchBytes = bytes;
  return opts;
}

async function importTablesCommand({ command, o, pos, source, client, io }) {
  if (pos.length !== (source.inArgv ? 3 : 2)) throw new UsageError(`usage: haystash ${command} [<${command === 'import postgres' ? 'source-url' : 'uri'}>] …`);
  const kind = command.split(' ')[1];
  if (kind === 'postgres' && !/^postgres(ql)?:\/\//i.test(source.url)) throw new UsageError('the source must be a postgres:// URL');
  if (kind === 'mongodb' && !/^mongodb(\+srv)?:\/\//i.test(source.url)) throw new UsageError('the source must be a mongodb:// URI');
  const result = await importRows({ client, kind, url: source.url, opts: importOptions(o, kind, io), io });
  return { result, code: result.tables.some(t => t.status === 'refused' || t.status === 'failed') ? 1 : 0 };
}

async function importUsers({ o, pos, source, client, io }) {
  if (pos.length !== 2) throw new UsageError('haystash import users takes its source as --from <url>');
  if (o.external && o.hash !== undefined) {
    throw new UsageError('--external and --hash cannot be used together: choose one (--external when your app signs users in itself, --hash to import their passwords)');
  }
  for (const f of o.external ? ['source', 'id'] : ['source', 'id', 'email']) if (!o[f]) throw new UsageError(`haystash import users needs --${f}`);
  if (!o.external && !o.hash) throw new UsageError('haystash import users needs --hash (or --external, if your app signs users in itself)');
  const result = await importUsersCommand({
    client,
    opts: {
      from: source.url, table: o.source, id: o.id, email: o.email, hash: o.hash, name: o.name,
      where: o.where, filter: o.filter, db: o.db, schema: o.schema ?? 'public', dryRun: !!o['dry-run'],
      external: !!o.external,
    },
    io,
  });
  return { result, code: 0 };
}

async function lock({ o, pos, client, io }) {
  const m = pos.length === 2 ? /^([^.]+)\.(.+)$/.exec(pos[1]) : null;
  if (!m) throw new UsageError('usage: haystash lock <table>.<column> [--dry-run]');
  const result = await lockColumn({
    client,
    table: m[1],
    column: m[2],
    opts: { dryRun: !!o['dry-run'], yes: !!o.yes, wait: !o['no-wait'] },
    confirm: typedConfirmation,
    io,
  });
  return { result, code: lockExitCode(result) };
}

/** Each command: checks its arguments, runs, and resolves to `{ result, code }`. */
const RUN = {
  async status({ pos, client }) {
    if (pos.length !== 1) throw new UsageError('haystash status takes no arguments');
    return { result: await status({ client }), code: 0 };
  },
  async access({ pos, client }) {
    if (pos.length !== 3) throw new UsageError('usage: haystash access <table> <private|owner|public_read>');
    return { result: await access({ client, table: pos[1], mode: pos[2] }), code: 0 };
  },
  'import postgres': importTablesCommand,
  'import mongodb': importTablesCommand,
  'import users': importUsers,
  lock,
};

async function main(argv) {
  const args = parse(argv);
  if (args.help) return args;
  const { source, io, client } = connect(args);
  const { result, code } = await RUN[args.command]({ ...args, source, client, io });
  io.print(args.o.json ? JSON.stringify(result, null, 2) : render(result));
  return { code };
}

const errIo = createIo({
  secrets: [process.env.HAYSTASH_ADMIN_TOKEN, process.env.HAYSTASH_CLI_TOKEN, ...urlSecrets(process.env.HAYSTASH_SOURCE_URL), ...process.argv.flatMap(a => urlSecrets(a))].filter(Boolean),
});
// The value after --admin-token is a secret too.
const flagAt = process.argv.findIndex(a => a === '--admin-token' || a.startsWith('--admin-token='));
if (flagAt >= 0) {
  const a = process.argv[flagAt];
  errIo.secrets.push(a.includes('=') ? a.slice(a.indexOf('=') + 1) : process.argv[flagAt + 1]);
}

try {
  const r = await main(process.argv.slice(2));
  if (r.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
  } else {
    process.exitCode = r.code;
  }
} catch (e) {
  if (e instanceof UsageError) {
    errIo.error(e.message);
    process.stderr.write('Run haystash --help for usage.\n');
  } else {
    errIo.error(e.readable ?? e.message);
  }
  process.exitCode = 1;
}
