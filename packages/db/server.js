// @haystash/db: the query builder and the service client. No WebAssembly, no cryptography:
// a backend that imports only this file sees locked values as the cell strings the database
// holds. The device client (db.js) builds on the same Query and Connection.

/** An error with a stable `code`. `status` is the HTTP status, or 0 if found on this device. */
export class HaystashError extends Error {
  constructor({ code, message, status = 0, stored }) {
    super(message);
    this.name = 'HaystashError';
    this.code = code;
    this.status = status;
    if (stored) this.stored = true;
  }
}

/** `{ code, message, status }` (and `stored: true` when it applies) from anything thrown here. */
export function errorOf(e) {
  if (e && typeof e.code === 'string') {
    const out = { code: e.code, message: String(e.message), status: e.status | 0 };
    if (e.stored) out.stored = true;
    return out;
  }
  return { code: 'unexpected', message: `something went wrong on this device (${e?.name ?? 'error'})`, status: 0 };
}

export const ok = data => ({ data, error: null });
export const fail = e => ({ data: null, error: errorOf(e) });

const CELL = /^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$|^hs0\./;

/** Is this value a locked cell (as a service client reads one) rather than data? */
export function isLocked(value) {
  return typeof value === 'string' && CELL.test(value);
}

const enc = s => encodeURIComponent(s).replace(/%2C/gi, ',');
const text = v => (v instanceof Date ? v.toISOString() : String(v));
const local = (code, message) => ({ code, message, status: 0 });
const count = n => Number.isSafeInteger(n) && n >= 0;
// eslint-disable-next-line no-control-regex
const BAD_TABLE = /[/?#\u0000-\u001f\u007f]/;

/**
 * A query on one table. Chain the builder methods, then `await` it for `{ data, error }`.
 * Nothing throws for an API error.
 */
export class Query {
  constructor(conn, table) {
    this.conn = conn;
    this.table = table;
    this.method = 'GET';
    this.columns = '*';
    this.body = undefined;
    this.filters = [];   // [column, "op.value"]
    this.orders = [];    // [column, "asc" | "desc"]
    this.count = undefined;
    this.skip = undefined;
    this.one = null;     // null | 'single' | 'maybe'
    this.withStored = false;
    this.problem = null; // a builder misuse, reported when awaited
    if (typeof table !== 'string' || table === '' || table === '.' || table === '..' || BAD_TABLE.test(table)) {
      this.problem = local('bad_table', 'not a table name');
    }
  }

  misuse(code, message) {
    this.problem ??= local(code, message);
    return this;
  }

  select(columns = '*') {
    this.columns = Array.isArray(columns) ? columns.join(',') : String(columns).replace(/\s+/g, '');
    return this;
  }
  insert(rows) { return this.write('POST', rows); }
  update(values) { return this.write('PATCH', values); }
  delete() { return this.write('DELETE', undefined); }
  write(method, body) {
    if (this.method !== 'GET') this.misuse('bad_query', 'a query can do one of insert, update or delete');
    this.method = method;
    this.body = body;
    return this;
  }

  eq(column, value) { return this.filter(column, 'eq', value); }
  neq(column, value) { return this.filter(column, 'neq', value); }
  gt(column, value) { return this.filter(column, 'gt', value); }
  gte(column, value) { return this.filter(column, 'gte', value); }
  lt(column, value) { return this.filter(column, 'lt', value); }
  lte(column, value) { return this.filter(column, 'lte', value); }
  like(column, pattern) { return this.filter(column, 'like', pattern); }
  ilike(column, pattern) { return this.filter(column, 'ilike', pattern); }
  filter(column, op, value) {
    this.filters.push([column, `${op}.${text(value)}`]);
    return this;
  }
  /** Values may not contain `,` `(` `)` or `"`. */
  in(column, values) {
    const items = [...values].map(text);
    if (items.some(v => /[,()"]/.test(v))) {
      return this.misuse('bad_filter', `in(${column}): values cannot contain , ( ) or "`);
    }
    this.filters.push([column, `in.(${items.join(',')})`]);
    return this;
  }
  /** `is(column, null)`. */
  is(column, value) {
    if (value !== null) return this.misuse('bad_filter', `is(${column}): only null`);
    this.filters.push([column, 'is.null']);
    return this;
  }
  /** `not(column, 'is', null)`, the only `not` form. */
  not(column, op, value) {
    if (op !== 'is' || value !== null) return this.misuse('bad_filter', `not(${column}): only not(column, 'is', null)`);
    this.filters.push([column, 'not.is.null']);
    return this;
  }
  order(column, { ascending = true } = {}) {
    this.orders.push([column, ascending ? 'asc' : 'desc']);
    return this;
  }
  limit(n) {
    if (!count(n)) return this.misuse('bad_query', 'limit must be a whole number, 0 or more');
    this.count = n;
    return this;
  }
  /** Rows `from` to `to`, both included, counting from 0. */
  range(from, to) {
    if (!count(from) || !count(to) || to < from) return this.misuse('bad_query', 'range(from, to) needs whole numbers with from <= to');
    this.skip = from;
    this.count = to - from + 1;
    return this;
  }
  /** Exactly one row as `data`; anything else is an error. */
  single() { this.one = 'single'; return this; }
  /** One row or `null` as `data`; more than one is an error. */
  maybeSingle() { this.one = 'maybe'; return this; }
  /**
   * Also return `stored`: the rows exactly as the server sent them (locked values unopened),
   * in the same order as `data`, from the same response. Reads only.
   */
  includeStored() { this.withStored = true; return this; }

  get isWrite() { return this.method !== 'GET'; }

  /** The request URL for `base`; a read asks for `select` (by default the app's own). */
  url(base, select = this.columns) {
    const q = [];
    if (!this.isWrite) q.push(`select=${enc(select)}`);
    for (const [c, f] of this.filters) q.push(`${enc(c)}=${enc(f)}`);
    if (!this.isWrite) {
      if (this.orders.length) q.push(`order=${enc(this.orders.map(([c, d]) => `${c}.${d}`).join(','))}`);
      if (this.count !== undefined) q.push(`limit=${this.count}`);
      if (this.skip !== undefined) q.push(`offset=${this.skip}`);
    }
    const path = `${base}/v1/rows/${enc(this.table)}`;
    return q.length ? `${path}?${q.join('&')}` : path;
  }

  /** The columns this query filters or orders on. */
  get usedColumns() {
    return [...new Set([...this.filters.map(f => f[0]), ...this.orders.map(o => o[0])])];
  }

  async run() {
    if (this.problem) return { data: null, error: this.problem };
    if ((this.method === 'PATCH' || this.method === 'DELETE') && !this.filters.length) {
      return { data: null, error: local('filter_required', 'update and delete need at least one filter') };
    }
    if (this.withStored && this.isWrite) return { data: null, error: local('bad_query', 'includeStored() is for select') };
    let out;
    try {
      out = await this.conn.execute(this);
    } catch (e) {
      return fail(e);
    }
    const r = this.shape(out.rows);
    if (!this.withStored || r.error) return r;
    return { ...r, stored: this.shape(out.received).data };
  }

  /** `rows` as this query returns them: all of them, or the one row `single`/`maybeSingle` asks for. */
  shape(rows) {
    if (!this.one) return ok(rows);
    if (rows.length === 1) return ok(rows[0]);
    if (rows.length === 0 && this.one === 'maybe') return ok(null);
    return { data: null, error: local('not_one_row', `expected one row, got ${rows.length}`) };
  }

  then(resolve, reject) { return this.run().then(resolve, reject); }
}

/**
 * Sends queries. This base is the service client's; the device client (db.js) overrides the
 * hooks to lock, open and check the manifest in WebAssembly.
 */
export class Connection {
  constructor(base, fetch) {
    this.base = base;
    this.fetch = fetch ?? globalThis.fetch.bind(globalThis);
    this.seen = 0; // the highest x-haystash-manifest this connection has been told
  }

  // ---- hooks ----
  check() {}
  /** Called before every query, before anything is checked or sent. */
  async ready() {}
  headers() { return {}; }
  checkColumns() {}
  /** Called before rows of `table` are asked for or opened. Throws only when the session
   * ended (401). */
  async prepare() {}
  /** The `select` to send for a read the app made with `columns`. */
  selectFor(table, columns) { return columns; }
  lockRows(table, rows) { return rows; }
  /** `{ rows, hidden }`: the rows for the app, and a column to leave out of `stored` too. */
  openRows(table, rows) { return { rows, hidden: null }; }
  version() { return this.seen; }
  /** Called with each response's x-haystash-manifest before the response is used. */
  async observe(header) {
    const v = Number(header);
    if (header !== null && Number.isSafeInteger(v) && v > this.seen) this.seen = v;
  }
  /** After `409 manifest_stale`: learn the server's current manifest before retrying. */
  async catchUp(header) { await this.observe(header); }

  /** One HTTP request. Throws a coded error when the server cannot be reached. */
  async send(method, url, headers, body) {
    let r;
    try {
      r = await this.fetch(url, {
        method,
        headers: body === undefined ? headers : { ...headers, 'content-type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      throw new HaystashError({ code: 'network', message: 'could not reach the server' });
    }
    const json = await r.json().catch(() => null);
    return { status: r.status, json, header: r.headers.get('x-haystash-manifest') };
  }

  writeHeaders() {
    return { ...this.headers(), 'x-haystash-manifest': String(this.version()) };
  }

  /** Run a query; resolves to `{ rows, received }` (its rows, and the rows as the server sent
   * them) or throws a coded error. */
  async execute(q) {
    this.check();
    await this.ready();
    this.checkColumns(q.table, q.usedColumns);
    // A read may need the table's primary key to build its request; a write only to settle
    // what it returns, so a write refused on this device makes no request at all.
    if (!q.isWrite) await this.prepare(q.table);
    const url = q.isWrite ? q.url(this.base) : q.url(this.base, this.selectFor(q.table, q.columns));
    const attempt = async () => {
      if (!q.isWrite) return this.send('GET', url, this.headers());
      const body = q.body === undefined ? undefined : this.lockBody(q.table, q.body);
      return this.send(q.method, url, this.writeHeaders(), body);
    };
    let r = await attempt();
    if (r.status === 409 && r.json?.error === 'manifest_stale' && q.isWrite) {
      // The server has a newer manifest than this client wrote under: refresh, re-lock, retry once.
      await this.catchUp(r.header);
      r = await attempt();
    }
    const success = r.status >= 200 && r.status <= 299;
    try {
      await this.observe(r.header);
    } catch (e) {
      throw refreshFailed(e, q.isWrite && success);
    }
    if (!success) throw answerError(r);
    // From here on a write was stored: say so on any error, so the app does not write it twice.
    const rows = r.json?.rows;
    if (!Array.isArray(rows)) throw new HaystashError({ code: 'bad_response', message: 'the server sent no rows', stored: q.isWrite });
    // Again after the response: a manifest learnt from it may make this table one to settle.
    // Never fails the query: a write was stored by now.
    await this.prepare(q.table).catch(() => {});
    try {
      const { rows: opened, hidden } = this.openRows(q.table, rows, q.isWrite ? undefined : q.columns);
      // `stored` is never the app's `data`: the service client opens nothing, so copy.
      let received = opened === rows && q.withStored ? structuredClone(rows) : rows;
      if (hidden !== null) received = rows.map(r => { const c = { ...r }; delete c[hidden]; return c; });
      return { rows: opened, received };
    } catch (e) {
      throw q.isWrite ? new HaystashError({ ...errorOf(e), stored: true }) : e;
    }
  }

  lockBody(table, body) {
    const many = Array.isArray(body);
    const rows = this.lockRows(table, many ? body : [body]);
    return many ? rows : rows[0];
  }
}

/** The coded error for an error answer `{ status, json }` from `Connection.send`. */
function answerError(r) {
  return new HaystashError({
    code: typeof r.json?.error === 'string' ? r.json.error : `http_${r.status}`,
    message: typeof r.json?.message === 'string' ? r.json.message : `the server answered ${r.status}`,
    status: r.status,
  });
}

/** A refused manifest stays what it is (the client has stopped); anything else is reported
 * as a failed refresh, saying whether the write itself was stored. */
function refreshFailed(e, stored) {
  if (typeof e?.code === 'string' && e.code.startsWith('manifest_') && e.code !== 'manifest_refresh_failed') return e;
  return new HaystashError({
    code: 'manifest_refresh_failed',
    message: stored
      ? 'The write was stored, but the newer list of locked columns could not be fetched. Retry before writing again.'
      : 'The newer list of locked columns could not be fetched. Nothing was read.',
    status: 0,
    stored,
  });
}

class ServiceConnection extends Connection {
  constructor(base, key, fetch) {
    super(base, fetch);
    this.key = key;
  }
  headers() { return { apikey: this.key }; }
}

export const DEFAULT_TIMEOUT_MS = 30_000;
export const MAX_TIMEOUT_MS = 600_000;

/**
 * `fetch` with a time limit (default 30 s) on each request: the request is aborted and the
 * call rejects, which callers report as `network`. It rejects even if `fetch` ignores the
 * abort, so a hung request cannot hold anything up.
 */
export function timed(fetch, ms = DEFAULT_TIMEOUT_MS) {
  if (!(Number.isInteger(ms) && ms > 0 && ms <= MAX_TIMEOUT_MS)) {
    throw new TypeError(`timeoutMs must be a whole number of milliseconds from 1 to ${MAX_TIMEOUT_MS}`);
  }
  return (url, init = {}) => {
    const signal = AbortSignal.timeout(ms);
    return new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(new TypeError('the request timed out')), { once: true });
      Promise.resolve().then(() => fetch(url, { ...init, signal })).then(resolve, reject);
    });
  };
}

/** `https://DB.example.com/` → `https://db.example.com`. */
export function normalizeUrl(url) {
  const u = new URL(String(url));
  return u.origin + u.pathname.replace(/\/+$/, '');
}

/**
 * The same query builder for backends, with a service key. Locked values come back as the
 * cells the database holds (see `isLocked`), and can only be written as `null`.
 */
export function createServiceClient(url, serviceKey, options = {}) {
  const conn = new ServiceConnection(normalizeUrl(url), serviceKey, timed(options.fetch ?? globalThis.fetch.bind(globalThis), options.timeoutMs));
  return { from: table => new Query(conn, table), auth: serviceAuth(conn) };
}

/** Sign-in by the app (SPEC §7 item 17): what the service key does for the app's own sign-in. */
function serviceAuth(conn) {
  return {
    /**
     * A one-time sign-in ticket for a user your backend has signed in itself: `{ data: { ticket,
     * expiresIn }, error }`. `id` is your app's user id; `email` and `name` are optional, for
     * display only. Hand the ticket to that user's browser: it works once, for `expiresIn`
     * seconds. Never log it.
     */
    createTicket({ id, email, name } = {}) {
      if (typeof id !== 'string' || id === '') throw new TypeError('id is required (your app\'s user id)');
      return (async () => {
        try {
          const r = await conn.send('POST', `${conn.base}/v1/auth/ticket`, conn.headers(), { id, email: email ?? null, name: name ?? null });
          if (r.status !== 201) throw answerError(r);
          if (typeof r.json?.ticket !== 'string') throw new HaystashError({ code: 'bad_response', message: 'the server sent no ticket', status: r.status });
          return ok({ ticket: r.json.ticket, expiresIn: r.json.expires_in });
        } catch (e) {
          return fail(e);
        }
      })();
    },
  };
}
