# API

*This page is for a developer writing code against Haystash DB. It covers the HTTP data API
(`/v1`), its filters, limits and error codes; the admin API; the Key Gate endpoints a client
uses; and the JavaScript client by example. The exact contract is [SPEC §6 to §8](SPEC.md#6-http-api);
the client's full reference, with every error code and what an app should do about it, is
[`packages/db/README.md`](../../packages/db/README.md). Every example here was run against a
real server.*

## One server, several prefixes

| Prefix | What | Credential |
|---|---|---|
| `/v1/…` | Data API | Session, service key, or none |
| `/gate/v1/…` (also `/gate/…`) | Key Gate: sign-up, sign-in, devices, recovery | Session |
| `/admin/…` | Admin API | Admin token |
| `/gate/admin/…` | Key Gate admin: users, devices, imports, policy | Admin token |
| `/console/` | Console | Admin token, pasted in |
| `/sdk/` | The JavaScript client, importable by a browser with no build step | None |
| `/journal/` | Example app | — |
| `/health` | `{"ok":true}` | None |

| Credential | Header | Who |
|---|---|---|
| Session | `authorization: Bearer <session>` | A signed-in user. The JavaScript client handles it. |
| Service key | `apikey: hsk_…` | Your backend. Every row of every table; locked columns only as cells. |
| Admin token | `x-admin-token: <token>` | The console and the importer. Not `Authorization: Bearer`. Grants nothing on `/v1`. |
| None | | A visitor: only `public_read` tables. |

Errors are JSON, `{"error": "<code>", "message": "<sentence>"}`, with a fitting status. Branch on
`error`; the message is for developers and logs. Key Gate errors are
`{"error": "<sentence>", "code": "<code>"}`, with `code` only where a client must tell cases apart
(`email_taken`, `device_revoked`, `device_incomplete`, `session_expired`).

## Data API (`/v1`)

The examples use the service key, so they can be run with `curl`; a signed-in user makes the
same requests through the client, and sees only their own rows.

```sh
U=http://127.0.0.1:7400
K=hsk_…            # the service key the server printed at first start
```

### `GET /v1/manifest`

The signed list of locked columns, read from the Key Gate. No credentials. `claim` is `null`
until the first column is locked. The client checks it ([Concepts](CONCEPTS.md#the-list-of-locked-columns)).

```
$ curl -s $U/v1/manifest
{"project":"p_P9QV4RM7QTFATC4T","gate_key":"F4D_Py_I…","claim":{…}}
```

### `GET /v1/schema`

The tables the caller can reach, with each column's logical type and lock state:

```
$ curl -s $U/v1/schema
{"tables":{}}
$ curl -s $U/v1/schema -H "apikey: $K"
{"tables":{"memos":{"access":"owner","pk":"id","columns":[
  {"locked":null,"name":"id","nullable":false,"type":"bigint"},
  {"locked":"locked","name":"body","nullable":true,"type":"text"}, …]}, …}}
```

### `GET /v1/rows/{table}`

| Parameter | Form |
|---|---|
| `select` | `*` (default) or `id,title` |
| any column name | `<op>.<value>`, `op` one of `eq neq gt gte lt lte like ilike`; `in.(a,b,c)`; `is.null`; `not.is.null`. Repeat for several filters (they combine with AND). |
| `order` | `title.asc` or `title.desc`, comma-separated for several |
| `limit` | Default 100. Values over 1000 are treated as 1000. |
| `offset` | Default 0 |

```
$ curl -s "$U/v1/rows/memos?select=id,owner&owner=eq.u_grace&order=id.desc&limit=1" -H "apikey: $K" -i
HTTP/1.1 200 OK
x-haystash-manifest: 22
{"rows":[{"id":2,"owner":"u_grace"}]}

$ curl -s "$U/v1/rows/memos?select=id&id=gt.1&id=lt.4" -H "apikey: $K"
{"rows":[{"id":2},{"id":3}]}

$ curl -s "$U/v1/rows/memos?select=id&id=in.(1,2)" -H "apikey: $K"
{"rows":[{"id":1},{"id":2}]}

$ curl -s "$U/v1/rows/memos?order=body.asc" -H "apikey: $K"
{"error":"locked_column","message":"column \"body\" is locked: it cannot be used to filter or order"}
```

Every `/v1` response carries `x-haystash-manifest: <version>`. A client that has an older
version fetches the manifest before using the response.

### `POST`, `PATCH`, `DELETE /v1/rows/{table}`

- `POST` takes a row object or an array of up to 1000; answers `201 {"rows": [...]}`.
- `PATCH ?<filters>` takes an object of columns to set; `DELETE ?<filters>` deletes. Both need
  at least one filter (`400 filter_required`) and answer `{"rows": [...]}` with the rows affected.
- A write to a locked column must be `null` or a Device cell made by the owner's device, and must
  carry `x-haystash-manifest: <the client's version>`. Anything else is `409 manifest_stale`,
  before any SQL runs; the client then refreshes and retries once.
- The service key may write only `null` to a locked column:

```
$ curl -s -X PATCH "$U/v1/rows/memos?id=eq.1" -H "apikey: $K" -H 'content-type: application/json' -d '{"body":"plain"}'
{"error":"locked_column","message":"column \"body\" is locked: a service key may write only null to it"}
```

- A signed-in user cannot set or change `owner` to someone else (`403 owner_column`); leave it
  out and it defaults to the user's id.

### `POST /v1/settle/{table}`

The client writes Sealed and Waiting cells back as Device cells after reading them
([Concepts](CONCEPTS.md#what-the-database-stores-cells)). Session callers only; you do not call
it yourself.

### Limits

| Limit | Value | Error |
|---|---|---|
| Request body | 8 MiB | `413 body_too_large` |
| Filters per request | 50 | `400 too_many_filters` |
| Values in one `in` list | 500 | `400 too_many_filters` |
| Rows per read | 1000 (`limit` above is lowered) | — |
| Rows per insert | 1000 | `400 invalid_body` |
| Response size | 32 MiB | `400 response_too_large` ("select fewer rows or columns") |
| Waiting for a database connection | 5 s | `503 busy` |
| Query time | 10 s signed-in user, 3 s visitor, 60 s service key | `503 timeout` |
| `/v1` requests per client address | 50 per second, bursts of 100 | `429 rate_limited` |
| Key Gate requests per client address | 20 per second | `429` |
| A locked value | 1 MiB as JSON | refused by the client |

### Error codes

| Status | Codes |
|---|---|
| 400 | `invalid_query` (bad `select`, `order`, `limit`), `invalid_filter`, `unknown_column`, `too_many_filters`, `locked_column` (filter or order on a locked column), `filter_required`, `invalid_json`, `invalid_body`, `invalid_value` (does not fit the column's type), `not_null_violation`, `check_violation`, `generated_column`, `response_too_large`, `invalid_manifest_header` |
| 401 | `unauthorized`: the session is missing, ended or expired |
| 403 | `forbidden`, `locked_column` (service key writing a value), `owner_column`, `account_not_active`, `session_required` |
| 404 | `not_found`: no such table, or one the caller cannot reach (the two look the same) |
| 409 | `manifest_stale`, `unique_violation`, `foreign_key_violation`, `busy` (the table is being changed) |
| 413 | `body_too_large` |
| 429 | `rate_limited` |
| 503 | `busy`, `timeout` |
| 500 | `internal`: details go to the server log only, never to the caller |

No error message contains SQL, a connection string or a stored value.

## Admin API (`/admin`)

Every route needs `x-admin-token`. It never sends CORS headers, so a browser page on another
origin cannot call it. The full list, with response shapes, is [SPEC §6.3](SPEC.md#63-admin-api).

| Route | Does |
|---|---|
| `GET /admin/overview` | Project id, Postgres version, counts, manifest version |
| `GET /admin/tables`, `GET /admin/tables/{t}` | Tables with columns, row counts and lock state |
| `POST /admin/tables` | Create a table: `{name, access?, columns: [{name, type, nullable?, locked?}], bare?}`. Unless `bare`, adds `id uuid` primary key, `owner text not null` and `created_at`. |
| `DELETE /admin/tables/{t}` | Body `{"confirm": "<t>"}`. A table that held locked columns has its name retired. |
| `POST /admin/tables/{t}/columns`, `DELETE /admin/tables/{t}/columns/{c}` | Add or drop a column; dropping a locked one needs `{"confirm": "<t>.<c>"}` and retires its name |
| `PUT /admin/tables/{t}/access` | `{"access": "private" \| "owner" \| "public_read"}` |
| `POST /admin/tables/{t}/columns/{c}/lock` | `{"dry_run": true}` for the report; `{}` to lock |
| `POST /admin/tables/{t}/columns/{c}/purge` | `{"confirm": "<t>.<c>"}` |
| `POST /admin/tables/{t}/scrub` | `VACUUM FULL` on the table |
| `GET /admin/tables/{t}/rows?limit&offset` | Rows exactly as stored (`limit` up to 200), plus `total` |
| `POST /admin/tables/{t}/rows` | Bulk insert for imports (up to 5000 rows); locked columns accept only `null`; `?on_conflict=skip`, `?unknown_owners=skip` |
| `POST /admin/import/users` | `[{id, email, name?, password_hash}]` |
| `GET /admin/keys`, `POST /admin/keys/rotate` | The service key's last four characters and creation time; rotate returns a new key once |
| `GET /admin/manifest` | The signed manifest and its decoded body |

```
$ T=$(cat .haystash-db/myapp/admin.token)
$ curl -s $U/admin/overview -H "x-admin-token: $T"
{"imported_unclaimed":0,"locked_columns":0,"locking_columns":0,"manifest_version":0,"postgres":"15.18",
 "project":"p_P9QV4RM7QTFATC4T","tables":0,"users":0,"waiting_cells":0}

$ curl -s -X POST $U/admin/tables/notes/columns -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '{"name":"diagnosis","type":"text","locked":true}'
{… "columns":[…, {"default":null,"lock":{"state":"locked", …},"name":"diagnosis","nullable":true,"type":"text"}] …}

$ curl -s -X DELETE $U/admin/tables/notes/columns/diagnosis -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '{"confirm":"notes.diagnosis"}'
{… "manifest_version":24 …}
$ curl -s -X POST $U/admin/tables/notes/columns -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '{"name":"diagnosis","type":"text"}'
{"error":"name_retired","message":"notes.diagnosis was a locked column; its name cannot be used again"}

$ curl -s -X PUT $U/admin/tables/notes/access -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '{"access":"public_read"}'
{"error":"access_public_read","message":"a table with a locked column must be private or owner"}
```

Admin error codes, besides the data API's: `invalid_name`, `invalid_type`, `invalid_access`,
`confirm_required`, `duplicate_column`, `table_exists`, `column_exists`, `name_retired`,
`name_too_long`, `owner_column_required`, `no_owner_column`, `no_primary_key`,
`invalid_primary_key`, `inconsistent_rows`, `has_dependents`, `lock_blocked` (with `blockers` and
`report`), `purge_incomplete`, `not_locking`, and `503 manifest_pending` (the change is made and
enforced in Postgres; the signed list catches up on the server's next attempt). Ten wrong admin
tokens from one address block that address for 2 seconds (`429 rate_limited`).

The Key Gate's admin routes, used by the console's **Users** screen, are under `/gate/admin/`:
`users`, `users/{id}` (`GET`, `DELETE`), `users/{id}/suspend`, `users/{id}/reactivate`,
`users/{id}/signout`, `devices/{id}/revoke`, `imports`, `imports/{id}` (`DELETE`), `policy`.

## Key Gate endpoints a client uses

The JavaScript client calls these for you; you only need them to write a client in another
language, and then you should read [SPEC §7](SPEC.md#7-key-gate-changes) and the Rust client in
`crates/sdk/src/account.rs`, because the requests carry signed and wrapped key material.

| Endpoint | For |
|---|---|
| `GET /gate/v1/info` | The Key Gate's public key and policy |
| `POST /gate/v1/signup`, `POST /gate/v1/signup/complete` | Sign-up, and claiming an imported account |
| `POST /gate/v1/login`, `POST /gate/v1/logout`, `GET /gate/v1/me` | Sign-in, sign-out, the current user |
| `POST /gate/v1/unlock` | Unlock on a device used before |
| `POST /gate/v1/recover`, `POST /gate/v1/recovery/new`, `PUT /gate/v1/recovery` | Recovery code |
| `POST /gate/v1/devices`, `DELETE /gate/v1/devices/{id}` | Enrol, revoke |
| `POST`/`GET /gate/v1/pending`, `POST /gate/v1/pending/{id}/approve` | New-device approval |

A failed sign-in answers `401` after at least 500 ms, the same for a wrong password and an
unknown email:

```
$ curl -s -X POST $U/gate/v1/login -H 'content-type: application/json' \
    -d '{"email":"nobody@example.com","password":"wrong password here"}' -w ' %{http_code} %{time_total}s\n'
{"error":"email or password is incorrect"} 401 0.501832s
```

## The JavaScript client by example

Install it from the repository (it is not on npm yet): `npm install /path/to/haystash/packages/db`.
In a browser, import it from the server: `import { createClient } from 'https://db.example.com/sdk/db.js'`
(see [Security, limit 2](SECURITY.md#known-limits) on bundling it instead). It works in browsers
and in Node 22.

### Connect

```js
import { createClient } from '@haystash/db'

const db = await createClient('http://127.0.0.1:7400', {
  pinned: ['entries.body'],   // refuse to run unless these columns are locked
})
```

`createClient` rejects (with a `HaystashError`) if the server's list of locked columns breaks a
rule, for example leaves out a pinned column; every other call resolves to `{ data, error }` and
never throws for a server error.

### Sign up, sign in

```js
const up = await db.auth.signUp({ email, password, name })
if (up.data?.recoveryCode) showOnce(up.data.recoveryCode)   // even if up.error is set
if (up.error) return showError(up.error)                    // email_taken, bad_request (password under 10 characters), …

const r = await db.auth.signIn({ email, password })
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)     // an imported user's first sign-in
if (r.error) return showError(r.error)                      // invalid_credentials, too_many_attempts, …
if (r.data.status === 'new_device') { /* approval or recovery, below */ }
```

A wrong password and an unknown email both answer `invalid_credentials`.

### A new device: approval

From a run with two devices of one user:

```js
// On the new device ("Zoe phone"):
const r = await phone.auth.signIn({ email, password })        // r.data.status === 'new_device'
const asked = await r.data.requestApproval()
show(asked.data.code)                                          // the user types this on the other device
const approved = await asked.data.done                         // resolves once approved

// On a device that is signed in ("Zoe laptop"):
const pending = await laptop.auth.pendingDevices()             // data: [{ id, name: 'Zoe phone', created }]
await laptop.auth.approveDevice(pending.data[0].id, typedCode)
```

```
phone sign-in: new_device
pending on laptop: [ 'Zoe phone' ]
approve: ok
phone reads: [ { body: 'zoe secret', title: 'from the laptop' } ]
```

### A new device: recovery

```js
const t = await tablet.auth.signIn({ email, password })       // new_device
const rec = await t.data.recover(recoveryCode)
if (rec.error) showError(rec.error)                            // recovery_failed: the code was not accepted
```

`db.auth.newRecoveryCode(password)` on a signed-in device replaces a lost code; the old one
stops working.

### Queries

```js
await db.from('entries').insert([{ title: 'Monday', body: 'slept badly' }, { title: 'Tuesday', body: 'better' }])

const { data, error } = await db.from('entries')
  .select('id, title, body')
  .in('title', ['Monday', 'Tuesday'])
  .order('title', { ascending: false })
  .limit(10)
// data: [ { id, title: 'Tuesday', body: 'better' }, { id, title: 'Monday', body: 'slept badly' } ]

await db.from('entries').select('title').eq('title', 'Monday').single()        // data: { title: 'Monday' }
await db.from('entries').select('title').eq('title', 'Sunday').maybeSingle()   // data: null
await db.from('entries').select('title').order('created_at').range(0, 1)       // rows 0 and 1
await db.from('entries').select('title').ilike('title', 'tue%')                // data: [ { title: 'Tuesday' } ]
await db.from('entries').update({ body: 'slept well after all' }).eq('title', 'Monday')
await db.from('entries').delete().eq('title', 'Draft')

await db.from('entries').select().is('body', null)   // error.code 'locked_column': body is locked
await db.from('entries').update({ title: 'x' })      // error.code 'filter_required'
```

Builder methods: `select insert update delete eq neq gt gte lt lte like ilike in is not order
limit range single maybeSingle includeStored`. `in` values may not contain `,` `(` `)` or `"`.

Include the primary key (or `*`) in reads of tables with locked columns: values the server sealed
are moved under the device's own key only when the read returns the key.

### What the server stores: `includeStored()`

```js
const { data, stored } = await db.from('notes').select('title, body').includeStored()
// data[0].body   === 'only I can read this'
// stored[0].body === 'hs1.k.1.E92QpQnklcSQ…'
```

`stored` is the same response, unopened. Use it to show users what a breach would expose.

### Errors and sessions ending

`error` is `{ code, message, status }`; `status` is 0 when the client refused before sending.
When the server ends the session (an admin signed the user out, suspended them, or revoked this
device), the call that finds out returns `unauthorized` and the client signs itself out. From a
run where an admin revoked the phone:

```
phone after revoke: unauthorized 401 user now null onChange [ null ]
laptop still works: ok
phone signs in again: new_device
```

React to `db.auth.onChange(user => …)`. A write that failed after it was stored carries
`error.stored === true`: do not send it again. The full list of codes, and what an app should
do for each, is in [`packages/db/README.md`](../../packages/db/README.md#errors).

### Staying signed in in Node

Browsers keep the device's credentials and session in IndexedDB, encrypted under a key the page
cannot read out, and resume the session after a reload. In Node nothing is kept unless you pass
`storage`. A file is enough for a script; it holds the device's credentials as they are, so keep
it private:

```js
import { readFile, writeFile } from 'node:fs/promises'

function fileStorage(path) {
  const load = async () => JSON.parse(await readFile(path, 'utf8').catch(() => '{}'))
  const save = async data => writeFile(path, JSON.stringify(data), { mode: 0o600 })
  return {
    async get(key) { return (await load())[key] ?? null },
    async set(key, value) { const d = await load(); d[key] = value; await save(d) },
    async delete(key) { const d = await load(); delete d[key]; await save(d) },
  }
}

const db = await createClient(url, { storage: fileStorage('./device.json'), persistSession: true })
if (!db.auth.user) await db.auth.signIn({ email, password })   // later runs resume: "resumed as …"
```

Settling happens in the background after a read; a script that exits at once may leave it
unfinished (it is retried on the next read).

### Backends

```js
import { createServiceClient, isLocked } from '@haystash/db'

const svc = createServiceClient('http://127.0.0.1:7400', process.env.HAYSTASH_SERVICE_KEY)
const { data } = await svc.from('entries').select('title, body').eq('title', 'Tuesday')
isLocked(data[0].body)                                            // true: a cell
await svc.from('entries').update({ body: 'from the backend' }).eq('title', 'Tuesday')
// error: { code: 'locked_column', status: 403 }
```
