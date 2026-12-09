// The Haystash DB admin API client (docs/db/SPEC.md §6.3). Every request the tool makes to
// Haystash goes through here. The token is sent in `x-admin-token` (a server's admin token) or
// `x-haystash-cli-token` (a hosted project's CLI token, through `<site>/api/cli/<ref>`), and
// never appears in an error message or in anything this module returns.

export class ApiError extends Error {
  /** `status` is the HTTP status (0 for a network failure); `code` the server's error code. */
  constructor(status, code, message, body) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }

  /** One readable line: the server's sentence, then its code. */
  get readable() {
    return this.status ? `${this.message} (${this.code}, HTTP ${this.status})` : `${this.message} (${this.code})`;
  }
}

const RETRY_CODES = new Set(['busy', 'rate_limited', 'timeout']);
export const sleep = ms => new Promise(r => setTimeout(r, ms));
/** The admin path of a table, or of one of its columns. */
const tablePath = (table, column) => `/admin/tables/${encodeURIComponent(table)}${column === undefined ? '' : `/columns/${encodeURIComponent(column)}`}`;

/** Whether a failed request may be sent again unchanged. */
function retryable(e) {
  if (e.status === 409 && e.code === 'busy') return true;
  if (e.status === 429) return true;
  // 503 manifest_pending means the change was made; sending it again would not repeat it.
  if (e.status === 503 && e.code !== 'manifest_pending') return true;
  return RETRY_CODES.has(e.code) && e.status >= 500;
}

export class AdminClient {
  /**
   * @param {object} o
   * @param {string} o.url      the server, e.g. https://db.example.com
   * @param {string} o.token    the admin token, or the CLI token when `kind` is 'cli'
   * @param {'admin'|'cli'} [o.kind]  which token it is (default 'admin')
   * @param {number} [o.attempts]  tries per request for busy/unavailable answers (default 6)
   * @param {(msg: string) => void} [o.onRetry]
   */
  constructor({ url, token, kind = 'admin', attempts = 6, timeoutMs = 120_000, onRetry = () => {}, fetch = globalThis.fetch }) {
    if (!url) throw new Error('no Haystash URL: pass --url or set HAYSTASH_URL');
    if (kind !== 'admin' && kind !== 'cli') throw new Error(`unknown token kind: ${kind}`);
    if (!token) throw new Error('no token: set HAYSTASH_ADMIN_TOKEN (or pass --admin-token), or HAYSTASH_CLI_TOKEN for a hosted project');
    let u;
    try {
      u = new URL(url);
    } catch {
      throw new Error('the Haystash URL is not a valid URL');
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('the Haystash URL must start with http:// or https://');
    if (u.username || u.password) throw new Error('the Haystash URL must not contain a user name or password; pass the token separately');
    this.base = u.origin + u.pathname.replace(/\/+$/, '');
    this.host = u.host;
    this.insecure = u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    this.connection = u.protocol === 'https:' ? 'https'
      : this.insecure ? `plain http to another host: the ${kind === 'cli' ? 'CLI' : 'admin'} token crosses the network unencrypted` : 'http to this machine';
    this.kind = kind;
    this.header = kind === 'cli' ? 'x-haystash-cli-token' : 'x-admin-token';
    // Kept off the instance's enumerable properties, so printing the client never shows it.
    Object.defineProperty(this, 'token', { value: token, enumerable: false });
    this.attempts = attempts;
    this.timeoutMs = timeoutMs;
    this.onRetry = onRetry;
    this.fetch = fetch;
  }

  /**
   * One request. `body` is an object (sent as JSON) or a string that is already JSON.
   * Returns the parsed answer; throws `ApiError` for an error answer.
   */
  async request(method, path, body, { retry = true } = {}) {
    const payload = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.once(method, path, payload);
      } catch (e) {
        const idempotentNetwork = e.status === 0 && e.code === 'network' && method === 'GET' && attempt < 3;
        if (!retry || attempt >= this.attempts || !(retryable(e) || idempotentNetwork)) throw e;
        const wait = Math.min(8000, 250 * 2 ** (attempt - 1));
        this.onRetry(`${method} ${path.split('?')[0]}: ${e.readable}; trying again in ${(wait / 1000).toFixed(1)} s`);
        await sleep(wait);
      }
    }
  }

  async once(method, path, payload) {
    let res;
    try {
      res = await this.fetch(this.base + path, {
        method,
        headers: { [this.header]: this.token, ...(payload !== undefined ? { 'content-type': 'application/json' } : {}) },
        body: payload,
        signal: AbortSignal.timeout(this.timeoutMs),
        // Never follow a redirect: on a cross-origin redirect fetch keeps custom headers such as
        // x-admin-token and x-haystash-cli-token, so the token would go to whatever host the
        // answer names.
        redirect: 'error',
      });
    } catch (e) {
      if (e?.cause?.message === 'unexpected redirect') {
        throw new ApiError(0, 'redirect', `Haystash DB at ${this.host} answered with a redirect; the tool does not follow redirects, so the token is not sent elsewhere. Use the server's final URL in HAYSTASH_URL or --url (for example https:// instead of http://)`);
      }
      const why = e?.name === 'TimeoutError' ? `no answer within ${this.timeoutMs / 1000} s` : (e?.cause?.code ?? e?.cause?.errors?.[0]?.code ?? 'the connection failed');
      throw new ApiError(0, 'network', `could not reach Haystash DB at ${this.host}: ${why}`);
    }
    const text = await res.text();
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    if (res.ok) return json;
    // Haystash DB answers `{error: <code>, message}`; the hosted service's own errors (a refused
    // CLI token, a rate limit) answer `{error: {code, message}}`.
    const err = json?.error && typeof json.error === 'object' ? json.error : json;
    const code = (typeof err?.error === 'string' ? err.error : err?.code) ?? `http_${res.status}`;
    let message = typeof err?.message === 'string' ? err.message : `Haystash DB answered HTTP ${res.status}`;
    if (res.status === 401) {
      message = this.kind === 'cli'
        ? 'the CLI token was refused (missing, revoked, not for this project, or the project is paused); check HAYSTASH_CLI_TOKEN and that HAYSTASH_URL ends in /api/cli/<project ref>'
        : 'the admin token was refused; check HAYSTASH_ADMIN_TOKEN';
    }
    if (res.status === 404 && !json) message = `${path.split('?')[0]} does not exist on this server; is the URL a Haystash DB server?`;
    throw new ApiError(res.status, code, message, json);
  }

  get(path) { return this.request('GET', path); }

  overview() { return this.get('/admin/overview'); }

  /** The table, or `null` when there is none. */
  async table(name) {
    try {
      return await this.get(tablePath(name));
    } catch (e) {
      if (e.status === 404 && e.code === 'not_found') return null;
      throw e;
    }
  }

  createTable(spec) { return this.request('POST', '/admin/tables', spec); }

  /**
   * Bulk insert; `rowsJson` is the JSON array as a string (at most 5000 rows). With
   * `skipExisting`, rows whose primary key exists are left as they are. `unknownOwners`:
   * unset, the server refuses a batch with a row whose owner the Key Gate does not know
   * (`400 unknown_owner` with `{count, examples}`); `'skip'` leaves such rows out; `'allow'`
   * inserts them. Answers `{inserted, existing, unknown_owner}`.
   */
  insertRows(table, rowsJson, { skipExisting = false, unknownOwners } = {}) {
    const q = new URLSearchParams();
    if (skipExisting) q.set('on_conflict', 'skip');
    if (unknownOwners) q.set('unknown_owners', unknownOwners);
    const query = q.size ? `?${q}` : '';
    return this.request('POST', `${tablePath(table)}/rows${query}`, rowsJson);
  }

  setAccess(table, access) {
    return this.request('PUT', `${tablePath(table)}/access`, { access });
  }

  /** The §5 dry-run report. */
  lockReport(table, column) {
    return this.request('POST', `${tablePath(table, column)}/lock`, { dry_run: true });
  }

  /** Start a lock: `{state, manifest_version}`. Not retried: a repeat would answer `already_locked`. */
  lockStart(table, column) {
    return this.request('POST', `${tablePath(table, column)}/lock`, {}, { retry: false });
  }

  importUsers(users) { return this.request('POST', '/admin/import/users', users); }
}
