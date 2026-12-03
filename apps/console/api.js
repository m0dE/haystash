// Every request the console makes goes through this module. The API lives at the same origin
// as the console (`/admin/*` and `/gate/admin/*`), whatever path the console is served under.
// The admin token is kept in sessionStorage: it lasts for this tab only.

const KEY = 'haystash.console.token';
const ROOT = new URL('/', location.href);

export class ApiError extends Error {
  constructor(status, code, message, data = {}) { super(message); this.status = status; this.code = code; this.data = data; }
  /** Something else held the schema or the table: the same request can simply be sent again. */
  get retryable() { return this.code === 'busy' || this.code === 'network'; }
}

// Codes whose server sentence is about the server; the console says what to do instead.
const SAY = {
  busy: 'Something else is changing the schema or using this table right now. Try again in a moment.',
  manifest_pending: 'The change was made and Postgres enforces it. The list of locked columns has not caught up yet; the server adds it on its next attempt. Reload in a moment to see it.',
  rate_limited: 'Too many wrong admin tokens were tried from this address. Wait a few seconds, then try again.',
};
// Codes whose sentence depends on the status (the same code can mean something else elsewhere).
const SAY_409 = {
  manifest_mismatch: 'The database’s own check on a locked column of this table is missing, so the server refuses schema changes here. Repair this table first, with the Repair button at the top of the table, then try again.',
};

export const token = {
  get: () => sessionStorage.getItem(KEY),
  set: t => sessionStorage.setItem(KEY, t),
  clear: () => sessionStorage.removeItem(KEY),
};

let onUnauthorized = () => {};
export function whenUnauthorized(fn) { onUnauthorized = fn; }

async function call(method, path, body, tok = token.get()) {
  const headers = { accept: 'application/json' };
  if (tok) headers['x-admin-token'] = tok;
  if (body !== undefined) headers['content-type'] = 'application/json';
  let r;
  try {
    r = await fetch(new URL(path.replace(/^\//, ''), ROOT), { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store' });
  } catch {
    throw new ApiError(0, 'network', 'The server did not answer. Check that it is running.');
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    // Admin API errors are {error: code, message}; Key Gate errors are {error: sentence}.
    const code = data.message ? data.error : null;
    const message = SAY[code] || (r.status === 409 && SAY_409[code]) || (data.message ? sentence(data.message) : data.error ? sentence(data.error) : `The server answered ${r.status}.`);
    const err = new ApiError(r.status, code, message, data);
    if (r.status === 401 && tok === token.get()) onUnauthorized(err);
    throw err;
  }
  return data;
}
/** The server's messages are lower-case clauses; show them as sentences. */
const sentence = s => { s = String(s).trim(); return s.charAt(0).toUpperCase() + s.slice(1) + (/[.?!]$/.test(s) ? '' : '.'); };
const seg = s => encodeURIComponent(s);

/**
 * `503 manifest_pending` means the change was made and Postgres enforces it; only the signed
 * list of locked columns lags behind. For the console that is a success with a note, not a
 * failure: resolve with `{manifest_pending: true, message}`.
 */
const made = p => p.catch(e => { if (e.code === 'manifest_pending') return { manifest_pending: true, message: e.message }; throw e; });

export const api = {
  /** Checks a token without storing it: `/admin/whoami` counts nothing; a server without it gets the overview. */
  check: tok => call('GET', '/admin/whoami', undefined, tok).catch(e => { if (e.status === 404) return call('GET', '/admin/overview', undefined, tok); throw e; }),

  overview: () => call('GET', '/admin/overview'),
  manifest: () => call('GET', '/admin/manifest'),
  tables: () => call('GET', '/admin/tables').then(r => r.tables),
  table: t => call('GET', `/admin/tables/${seg(t)}`),
  createTable: spec => made(call('POST', '/admin/tables', spec)),
  deleteTable: (t, confirm) => made(call('DELETE', `/admin/tables/${seg(t)}`, { confirm })),
  addColumn: (t, spec) => made(call('POST', `/admin/tables/${seg(t)}/columns`, spec)),
  dropColumn: (t, c, confirm) => made(call('DELETE', `/admin/tables/${seg(t)}/columns/${seg(c)}`, confirm ? { confirm } : {})),
  setAccess: (t, access) => call('PUT', `/admin/tables/${seg(t)}/access`, { access }),
  lockDryRun: (t, c) => call('POST', `/admin/tables/${seg(t)}/columns/${seg(c)}/lock`, { dry_run: true }),
  lock: (t, c) => made(call('POST', `/admin/tables/${seg(t)}/columns/${seg(c)}/lock`, {})),
  purgeDryRun: (t, c) => call('POST', `/admin/tables/${seg(t)}/columns/${seg(c)}/purge`, { dry_run: true }),
  purge: (t, c, confirm) => made(call('POST', `/admin/tables/${seg(t)}/columns/${seg(c)}/purge`, { confirm })),
  repair: t => call('POST', `/admin/tables/${seg(t)}/policies/repair`, {}),
  scrub: t => call('POST', `/admin/tables/${seg(t)}/scrub`, {}),
  rows: (t, limit, offset) => call('GET', `/admin/tables/${seg(t)}/rows?limit=${limit}&offset=${offset}`),
  keys: () => call('GET', '/admin/keys'),
  rotateKey: () => call('POST', '/admin/keys/rotate', {}),

  /** One page of accounts, newest first: `{users, total}`, where `total` counts every match. */
  users: ({ limit, offset = 0 } = {}) => call('GET', `/gate/admin/users?limit=${limit}&offset=${offset}`),
  user: id => call('GET', `/gate/admin/users/${seg(id)}`),
  imports: () => call('GET', '/gate/admin/imports'),
  deleteImport: id => call('DELETE', `/gate/admin/imports/${seg(id)}`),
  suspend: id => call('POST', `/gate/admin/users/${seg(id)}/suspend`, {}),
  reactivate: id => call('POST', `/gate/admin/users/${seg(id)}/reactivate`, {}),
  signOut: id => call('POST', `/gate/admin/users/${seg(id)}/signout`, {}),
  deleteUser: id => call('DELETE', `/gate/admin/users/${seg(id)}`),
  revokeDevice: id => call('POST', `/gate/admin/devices/${seg(id)}/revoke`, {}),

  /** The origin the API is served from, for the Connect screen. */
  origin: ROOT.origin,
};
