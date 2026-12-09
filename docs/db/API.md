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
| `/journal/`, `/offline-notes/` | Example apps, only with `HAYSTASH_EXAMPLES=1` | — |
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
(`email_taken`, `device_revoked`, `device_incomplete`, `session_expired`, `password_signin_off`,
`device_required`: the session does not belong to a device yet, so it cannot revoke a device). A ticket that is unknown, used or expired is a plain `401`; the client
reports it as `invalid_credentials`.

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
  out and it defaults to the user's id. A signed-in user cannot change a row's primary key
  (`400 immutable_column`).
- A unique, primary-key or foreign-key violation answers a signed-in user or a visitor with
  `409 conflict`, which names neither the constraint nor the value; the service key gets
  `unique_violation` or `foreign_key_violation`. Postgres checks these constraints across every
  user's rows, so even `conflict` says that some row, possibly another user's, holds the value:
  make such constraints per owner (`UNIQUE (owner, x)`).

### `POST /v1/settle/{table}`

The client writes Sealed and Waiting cells back as Device cells after reading them
([Concepts](CONCEPTS.md#what-the-database-stores-cells)). Session callers only; you do not call
it yourself. Each row is named by its primary key as the server sent it. A table whose primary
key is a locked column has `"pk": null` in `/v1/schema` and cannot be settled
(`400 locked_primary_key`); the client refuses to open its rows.

### `POST /v1/auth/ticket`

Service key only. For apps that sign their users in themselves: after its own login check, the
backend gets a one-time ticket for that user, and the browser signs in with it
([README](README.md#your-app-keeps-its-own-sign-in), [SPEC §7, item 17](SPEC.md#7-key-gate-changes)).

```
POST /v1/auth/ticket   apikey: hsk_…
{"id": "u_4182", "email": "grace@example.com", "name": "Grace"}
→ 201 {"ticket": "…", "expires_in": 60}
```

- `id` is your app's user id (`[A-Za-z0-9_-]{1,64}`) and becomes the Haystash user id (the
  value in `owner` columns). An id the Key Gate has never seen is recorded as a user with no
  keys yet, like an imported user.
- `email` and `name` are optional and for display only (the console's user list). They never
  make a mint fail. An account without a password takes the email and name of each mint that
  gives them; an account that has a password is never changed by a mint. An account with no
  email is listed as `id:<user id>`.
- The ticket works once, for 60 seconds. At most five unused tickets are kept per user (the
  oldest is dropped).
- Errors: `400 invalid_id` (not `[A-Za-z0-9_-]{1,64}`), `403 user_suspended`, `409
  user_deleted` (the id belonged to a deleted account; ids are not reused), `403
  service_key_required` (any caller but the backend).
- Mint only for ids your app assigned, for the person your own session proves
  ([Security](SECURITY.md#sign-in-by-your-app-tickets)).

From Node, `createServiceClient(url, key).auth.createTicket({ id, email, name })` makes this
call ([Backends](#backends)).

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
| `/v1` requests per client address | 50 per second, bursts of 100 (`HAYSTASH_RATE_PER_SEC`) | `429 rate_limited` |
| `/v1` requests in flight per client address | 8 at once | `429 rate_limited` |
| Key Gate requests per client address | 20 per second | `429` |
| Password checks waiting | a queue of 8 per CPU core, at most 2 places per client address | `429` |
| Sign-ups started per client address | 100 per hour (`HAYSTASH_SIGNUPS_PER_HOUR`) | `429` |
| A locked value | 1 MiB as JSON | refused by the client |

### Error codes

| Status | Codes |
|---|---|
| 400 | `invalid_query` (bad `select`, `order`, `limit`), `invalid_filter`, `unknown_column`, `too_many_filters`, `locked_column` (filter or order on a locked column), `filter_required`, `invalid_json`, `invalid_body`, `invalid_value` (does not fit the column's type), `not_null_violation`, `check_violation`, `generated_column`, `immutable_column` (a user changing a primary key), `locked_primary_key` (a settle on a table keyed on a locked column), `response_too_large`, `invalid_manifest_header` |
| 401 | `unauthorized`: the session is missing, ended or expired |
| 400 | `invalid_id` (`POST /v1/auth/ticket`: the id is not `[A-Za-z0-9_-]{1,64}`) |
| 403 | `forbidden`, `locked_column` (service key writing a value), `owner_column`, `account_not_active`, `session_required`, `service_key_required` (`POST /v1/auth/ticket` without the service key), `user_suspended` (a ticket for a suspended account) |
| 404 | `not_found`: no such table, or one the caller cannot reach (the two look the same) |
| 409 | `manifest_stale`, `conflict` (users and visitors: a unique, primary-key or foreign-key violation), `unique_violation` and `foreign_key_violation` (the service key only), `busy` (the table is being changed), `user_deleted` (a ticket for a deleted account) |
| 413 | `body_too_large` |
| 429 | `rate_limited` (too many requests per second, or more than 8 at once, from one address) |
| 503 | `busy`, `timeout` |
| 500 | `internal`: details go to the server log only, never to the caller |

No error message contains SQL, a connection string or a stored value.

## Admin API (`/admin`)

Every route needs `x-admin-token`. It never sends CORS headers, so a browser page on another
origin cannot call it. The full list, with response shapes, is [SPEC §6.3](SPEC.md#63-admin-api).

| Route | Does |
|---|---|
| `GET /admin/whoami` | `{project}`. Counts nothing: the cheap way to check a token. |
| `GET /admin/overview` | Project id, Postgres version, counts, manifest version |
| `GET /admin/tables`, `GET /admin/tables/{t}` | Tables with columns, row counts and lock state. `lock.constraint_ok` is `false` when a locked column's constraint is missing or altered; `policies_intact` is `false` then too, or when the access rules were changed by hand. |
| `POST /admin/tables` | Create a table: `{name, access?, columns: [{name, type, nullable?, locked?}], bare?}`. Unless `bare`, adds `id uuid` primary key, `owner text not null` and `created_at`. |
| `DELETE /admin/tables/{t}` | Body `{"confirm": "<t>"}`. A table that held locked columns has its name retired. |
| `POST /admin/tables/{t}/columns`, `DELETE /admin/tables/{t}/columns/{c}` | Add or drop a column; dropping a locked one needs `{"confirm": "<t>.<c>"}` and retires its name |
| `PUT /admin/tables/{t}/access` | `{"access": "private" \| "owner" \| "public_read"}` |
| `POST /admin/tables/{t}/policies/repair` | Puts back the table's access rules, and any missing lock constraint when every value in the column is a cell or null (`409 not_cells` with counts otherwise). Returns the table. |
| `POST /admin/tables/{t}/columns/{c}/lock` | `{"dry_run": true}` for the report; `{}` to lock |
| `POST /admin/tables/{t}/columns/{c}/purge` | `{"confirm": "<t>.<c>"}`. `{"dry_run": true}` changes nothing and answers `{to_seal, to_remove, kept_for_active_users}`. |
| `POST /admin/tables/{t}/scrub` | `VACUUM (FULL, ANALYZE)` on the table |
| `GET /admin/tables/{t}/rows?limit&offset` | Rows exactly as stored (`limit` up to 200), plus `total` |
| `POST /admin/tables/{t}/rows` | Bulk insert for imports (up to 5000 rows); locked columns accept only `null`; `?on_conflict=skip`. On a table with an `owner` column, rows whose owner the Key Gate does not know are refused by default (`400 unknown_owner`, nothing inserted); `?unknown_owners=skip` leaves them out, `?unknown_owners=allow` inserts them. |
| `POST /admin/import/users` | `[{id, email, name?, password_hash}]`, or, for apps that sign users in themselves, `[{id, email?, name?, "external": true}]` with no hash (`haystash import users --external`). A row needs either a hash or `"external": true`. |
| `GET /admin/keys`, `POST /admin/keys/rotate` | The service key's last four characters and creation time; rotate returns a new key once |
| `GET /admin/manifest` | The signed manifest and its decoded body |
| `POST /admin/manifest/skip` | `{"by": n, "confirm": "skip"}`: after restoring a backup, signs the same list at its version plus `n` (1 to 1,000,000). See [Self-hosting](SELF_HOSTING.md#restoring-a-backup). |

```
$ T=$(cat .haystash-db/dev/admin.token)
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

$ curl -s -X POST $U/admin/tables/memos/rows -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '[{"owner":"u_grace","body":"eggs, flour"},{"owner":"u_grace","body":"blood test on Friday"},{"owner":"u_gone","body":"x"}]'
{"count":1,"error":"unknown_owner","examples":["u_gone"],"message":"1 row has an owner that is not a user or imported user in the Key Gate, and would block every lock on this table; nothing was inserted. …"}
$ curl -s -X POST "$U/admin/tables/memos/rows?unknown_owners=skip" …   (the same rows)
{"existing":0,"inserted":2,"unknown_owner":1}

$ curl -s -X POST $U/admin/tables/memos/columns/body/purge -H "x-admin-token: $T" -H 'content-type: application/json' \
    -d '{"dry_run":true}'
{"to_seal":0,"to_remove":2,"kept_for_active_users":0}
```

Admin error codes, besides the data API's: `invalid_name`, `invalid_type`, `invalid_access`,
`confirm_required`, `duplicate_column`, `table_exists`, `column_exists`, `name_retired`,
`name_too_long`, `owner_column_required`, `no_owner_column`, `no_primary_key`,
`invalid_primary_key`, `inconsistent_rows`, `has_dependents`, `lock_blocked` (with `blockers` and
`report`), `purge_incomplete`, `not_locking`, `unknown_owner` (with `count` and up to five
`examples`), `manifest_mismatch` (a lock constraint on the table is missing or altered: repair
it first), `not_cells`, `invalid_skip`, `no_manifest` (a skip before anything was locked),
`manifest_refused`, and `503 manifest_pending` (the change is made and
enforced in Postgres; the signed list catches up on the server's next attempt). Ten wrong admin
tokens from one address block that address for 2 seconds (`429 rate_limited`).

The Key Gate's admin routes, used by the console's **Users** screen, are under `/gate/admin/`:
`users`, `users/{id}` (`GET`, `DELETE`), `users/{id}/suspend`, `users/{id}/reactivate`,
`users/{id}/signout`, `devices/{id}/revoke`, `imports`, `imports/{id}` (`DELETE`), `policy`.
`GET /gate/admin/users?q&limit&offset` pages (`limit` up to 500, the default) and answers
`{users, total}`, where `total` counts every user matching `q`. `GET /gate/admin/users/{id}` still
answers `grants: []` and `GET /gate/admin/overview` `active_grants: 0`: kept for compatibility,
always empty (the grants they counted were removed).

## Key Gate endpoints a client uses

The JavaScript client calls these for you; you only need them to write a client in another
language, and then you should read [SPEC §7](SPEC.md#7-key-gate-changes) and the Rust client in
`crates/sdk/src/account.rs`, because the requests carry signed and wrapped key material.

| Endpoint | For |
|---|---|
| `GET /gate/v1/info` | The Key Gate's public key and policy. `witnesses: 0` and `services: {}` are kept for compatibility, always empty, and so is `kt_log`, which only repeats the id of the Key Gate's key. |
| `POST /gate/v1/signup`, `POST /gate/v1/signup/complete` | Sign-up, and claiming an imported account |
| `POST /gate/v1/login`, `POST /gate/v1/logout`, `GET /gate/v1/me` | Sign-in, sign-out, the current user |
| `POST /gate/v1/unlock` | Unlock on a device used before |
| `POST /gate/v1/recover`, `POST /gate/v1/recovery/new`, `PUT /gate/v1/recovery` | Recovery code |
| `POST /gate/v1/devices`, `DELETE /gate/v1/devices/{id}` | Enrol, revoke |
| `POST`/`GET /gate/v1/pending`, `POST /gate/v1/pending/{id}/approve` | New-device approval |
| `POST /gate/v1/ticket` | Sign in with a ticket from `POST /v1/auth/ticket`: `{ticket}` → `{user_id, enrolled: true, session}` when the account has keys (then unlock, or the new-device path), or `{user_id, enrolled: false, enroll}` when it has none yet: a one-time enrolment pass, good for 5 minutes, and no session |
| `POST /gate/v1/enroll` | The first device of an account without keys: `{enroll, sign_pub, box_pub, entry, device: {name, key}}` → the answer of `/signup`, then `/signup/complete` as for a sign-up |
| `POST /gate/v1/wraps/new` | A fresh Key Gate half for a new passkey or Keeper copy, below |
| `GET`/`POST /gate/v1/passkeys`, `POST /gate/v1/passkeys/open`, `DELETE /gate/v1/passkeys/{id}` | Passkeys, below |
| `GET`/`PUT`/`DELETE /gate/v1/keeper`, `POST /gate/v1/keeper/open` | The Keeper copy, below (only with `HAYSTASH_KEEPER=on`) |

The Key Gate's user directory is not served (`404`).

### Passkeys and the Keeper copy

A passkey or Keeper copy is one more sealed copy of the way into a user's keys
([SPEC §7, items 18 and 19](SPEC.md#7-key-gate-changes)). "Device session" below means a
session that belongs to a device (one that has unlocked or enrolled); without one the answer
is `403 device_required`. "Any session" means any live session of the account. Errors are
`{"error": "<sentence>", "code": "<code>"}`; `code` is there where a client must tell cases
apart.

| Route | Session | Answer |
|---|---|---|
| `POST /gate/v1/wraps/new` | device | `200 {gate_secret, ticket}`: a fresh Key Gate half and the Key Gate's sealed copy of it for this user |
| `GET /gate/v1/passkeys` | any | `200 {passkeys: [{id, name, created, last_used}]}`, oldest first; `id` is the passkey's credential id (base64url), `last_used` may be `null` |
| `POST /gate/v1/passkeys {proof}` | device | `201 {id}`. `proof` is a claim of kind `wrap` signed by the user's key: `{user, kind: "passkey", ref, name, wrap, ticket, ts}` (`ref` is the credential id, `ticket` comes from `/wraps/new`). `409 passkey_exists` for a credential already recorded; `400 too_many_passkeys` beyond 10; `name` 1 to 80 bytes; a bad or stale proof `403`; a ticket not made for this user `400`. Logged `passkey_added`. |
| `POST /gate/v1/passkeys/open {id}` | any | `200 {gate_secret, wrap}`; `404 no_such_passkey`. Counted against the account's recoveries per day, together with `/recover` and `/keeper/open` (`429` when used up). Sets `last_used`; logged `passkey_recovery_started`. |
| `DELETE /gate/v1/passkeys/{id}` | device | `200 {ok: true}`; `404 no_such_passkey`. Logged `passkey_removed`. |
| `GET /gate/v1/keeper` | any | `200 {set}` |
| `PUT /gate/v1/keeper {proof}` | device | `200 {ok: true}`. A `wrap` claim with `kind: "keeper"` and `ref: ""`; replaces the one before (at most one per account). Logged `keeper_set`. |
| `POST /gate/v1/keeper/open` | any | `200 {gate_secret, wrap}`; `404 keeper_not_set`. Counted and logged as a recovery (`keeper_recovery_started`). |
| `DELETE /gate/v1/keeper` | device | `200 {ok: true}`; `404 keeper_not_set`. Logged `keeper_removed`. |

With `HAYSTASH_KEEPER=off` (the default) every `/gate/v1/keeper` route answers
`403 keeper_off`, before anything else is checked. The Key Gate never checks a passkey
signature: the passkey's secret answer opens the copy, on the device
([Security](SECURITY.md#passkeys)). `GET /gate/v1/me` also gives `passkeys` (how many the
account has) and `keeper` (whether a Keeper copy is set; always `false` with the setting off).
Deleting an account deletes its copies.

### The Keeper service (`haystash-keeper`)

The Keeper is a separate service at its own address, not part of `haystash-db`
([SPEC §13](SPEC.md#13-the-keeper-optional-not-sealed-in-this-version),
[`deploy/keeper.md`](../../deploy/keeper.md)). **This version is not sealed**: its operator can
work out every secret it gives out. The client calls it for you.

| Route | Answer |
|---|---|
| `POST /v1/secret {id_token, key}` | `200 {sealed}`. `key` is a one-time public key made by the client (base64url). The id token must be signed by a configured issuer (RS256 or ES256), name a configured audience, be unexpired (60 s leeway), carry a `sub`, and carry `nonce = base64url(SHA-256("haystash-keeper-nonce:v1" ‖ key))`. `sealed` is the person's Keeper secret, sealed to `key`, so only the page holding that key opens it. Any token failure: `401` with `"error": "invalid_token"`, the same body every time. Errors are `{"error": "<code>", "message": "<sentence>"}`. A malformed body: `400 invalid_request`. More than 30 requests a minute from one address: `429 rate_limited`. The issuer's keys could not be fetched: `503 issuer_unavailable`. |
| `GET /v1/info` | `200 {sealed: false, issuers}`: the configured sign-ins |
| `GET /health` | `200 {ok: true}` |

`/gate/v1/ticket` gives one `401` for an unknown, used or expired ticket, and `403` for a
suspended account; it is limited per client address. With `HAYSTASH_PASSWORD_SIGNIN=off`,
`/gate/v1/signup` and `/gate/v1/login` answer `403` with code `password_signin_off`.

A failed sign-in answers `401` after at least 500 ms, the same for a wrong password and an
unknown email. When too many password checks are already waiting, or this address already has
two waiting, the answer is `429`, the same for every email:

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

### Sign in with your app's own sign-in

When your app signs its users in itself, its backend mints a ticket
([`POST /v1/auth/ticket`](#post-v1authticket)) and the browser signs in with it, in place of
`signUp` and `signIn`:

```js
const r = await db.auth.signInWithTicket({ userId, ticket })   // userId: your app's id for this person
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)        // the first time: this device made the keys
if (r.error) return showError(r.error)                         // wrong_user, …
if (r.data.status === 'new_device') { /* approval or recovery, below */ }
```

It resolves as `signIn` does: `{ data: { user, recoveryCode? } }`, or `{ data: { status:
'new_device', requestApproval(), recover(code) } }`. `user` is `{ id, email: null }`. The client
refuses with `wrong_user` when the server names anyone other than `userId`, and keeps this
device's factors under `userId`, never under an id the server sends. A ticket works once: when a
sign-in fails because the ticket was used or expired, or with `device_revoked`, ask your
backend for a new one and call again. A stored session resumes as usual, so a ticket is needed only when there is none;
call `signOut()` when your app signs the person out. `db.auth.newRecoveryCode({ ticket })`
replaces a lost recovery code for an account without a password.

### A new device: approval

From a run with two devices of one user:

```js
// On the new device ("Zoe phone"):
const r = await phone.auth.signIn({ email, password })        // r.data.status === 'new_device'
const asked = await r.data.requestApproval()
show(asked.data.code)                                          // six groups of four characters; the user types it on the other device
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

The code is made on the new device: the first part comes from its own public keys, the second
is a secret the server never sees. The approving device checks the first part against the
device the server lists, and seals the user's root key with the second; the new device opens
only a root sealed with its own secret. A mistyped first part is `approval_failed` on the
signed-in device; anything that does not open on the new device ends the request with
`approval_abandoned`, and `requestApproval()` again shows a new code. (This run was made before
the code changed to its current form; the calls are the same.)

### A new device: recovery

```js
const t = await tablet.auth.signIn({ email, password })       // new_device
const rec = await t.data.recover(recoveryCode)
if (rec.error) showError(rec.error)                            // recovery_failed: the code was not accepted
```

`db.auth.newRecoveryCode(password)` on a signed-in device replaces a lost code; the old one
stops working.

### Passkeys

A passkey takes the place of the recovery code where the browser can do it
([README](README.md#no-code-to-write-down-passkeys), [Security](SECURITY.md#passkeys)).

```js
// Once, signed in, from a click:
if (await db.auth.passkeys.supported()) {
  const p = await db.auth.addPasskey({ name: 'Zoe' })   // { data: { id } } or { error }
  if (p.error) showOnce(recoveryCode)                   // passkey_unsupported, passkey_cancelled, passkey_exists, not_signed_in
}

// On a new device:
const t = await tablet.auth.signIn({ email, password })       // new_device
if (t.data.hasPasskey) {
  const u = await t.data.usePasskey()                         // resolves like recover(code)
  if (u.error) showError(u.error)                             // no_passkey, passkey_cancelled, passkey_failed
}

const list = await db.auth.listPasskeys()     // { data: [{ id, name, created, lastUsed }] }
await db.auth.removePasskey(list.data[0].id)
```

- `db.auth.passkeys.supported()` → `Promise<boolean>`: the browser has WebAuthn and does not
  say the needed extension (PRF) is missing. `false` outside a browser.
- `addPasskey({ name })` makes a passkey (the browser shows `name`), then asks it once more for
  its secret answer and seals the copy with that answer, so what is stored is known to open.
  `passkey_unsupported`: no WebAuthn, or the passkey gave no answer; nothing is stored.
- `usePasskey()`: `no_passkey` when the account has none, `passkey_cancelled` when the person
  closed the prompt, `passkey_failed` when the passkey answered but the copy did not open.
- Options: `createClient(url, { passkeys: { rpId, rpName } })`, both optional. `rpId` defaults
  to the page's host name, and a passkey works only there. `credentials` replaces
  `navigator.credentials` (for tests).

### The Keeper

Only for apps that sign people in with Google or Apple, with `HAYSTASH_KEEPER=on` on the server
and a Keeper running ([Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default)). The
Keeper's address comes from your code, never from the server:

```js
const db = await createClient(url, { keeper: { url: 'https://keeper.example.com' } })

// Signed in: make a nonce, have Google or Apple sign the person in with it, store the copy.
const nonce = await db.auth.keeperNonce()
const idToken = await googleSignIn({ nonce })        // your Google or Apple sign-in, given this nonce
const k = await db.auth.setKeeper({ idToken })       // { error } on failure

// On a new device:
const r = await db.auth.signInWithTicket({ userId, ticket })   // new_device
if (r.data.hasKeeper) {
  const nonce = await db.auth.keeperNonce()
  const idToken = await googleSignIn({ nonce })
  const u = await r.data.useKeeper({ idToken })      // resolves like recover(code)
}

await db.auth.removeKeeper()
```

`keeperNonce()` makes a one-time key in the client's Rust code and returns the nonce for it;
the next `setKeeper` or `useKeeper` uses that key, so a token made for another nonce is
refused. That stops a token merely copied from logs or the network; it does not stop a
backend that runs the sign-in itself from asking for a token for a key of its own
([Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default)). Pass the nonce to Google or Apple exactly as returned. (Guides for Apple's native iOS
sign-in say to hash a nonce before passing it; do not hash this one, since the Keeper compares
the token's nonce with this value as it is.) Errors: `keeper_off` (the server has it off), `keeper_not_set`, `keeper_refused` (the
Keeper did not accept the token), `keeper_failed` (anything else), `keeper_unconfigured` (no
`keeper.url` given).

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

Values the server sealed are moved under the device's own key after a read (settling), whether
or not the read selects the primary key: the client adds the key to the request itself.
A filter or an order on any locked column, in any state, is refused before a request is built.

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

The revoked phone keeps its stored factors until recovery or approval has finished: the client
never deletes them on the server's word alone. If the app calls `signUp` for an email whose
factors this device already holds (the account was deleted and made again), the new factors
become current and the earlier ones are kept aside, so an account that still exists stays
reachable from this device.

React to `db.auth.onChange(user => …)`. A write that failed after it was stored carries
`error.stored === true`: do not send it again. The full list of codes, and what an app should
do for each, is in [`packages/db/README.md`](../../packages/db/README.md#errors).

### Staying signed in in Node

Browsers keep the device's credentials and session in IndexedDB, encrypted under a key the page
cannot read out, and resume the session after a reload. In Node nothing is kept unless you pass
`storage`. `fileStorage(path)` keeps it in one file, so a script stays the same device, signed
in, from run to run:

```js
import { createClient, fileStorage } from '@haystash/db'

const db = await createClient(url, { storage: fileStorage('./device.json'), persistSession: true })
if (!db.auth.user) await db.auth.signIn({ email, password })   // later runs resume
```

The file is created with mode 0600 and replaced atomically on every write. It is not
encrypted: anyone who can read it can act as this device, so keep it private and out of
version control. Run one process per file at a time. The [quickstart](README.md#3-read-and-write-it-from-the-client)
runs a script like this twice.

Settling happens in the background after a read; a script that exits at once may leave it
unfinished (it is retried on the next read).

### Offline tables

A table made offline on the server (`PATCH /admin/tables/{t}` with `{"offline": true}`, owner
tables only) can be kept on the device. Ask for it when connecting:

```js
const db = await createClient(url, { pinned: ['notes.body'], offline: { tables: ['notes'] } })
const notes = db.local('notes')                 // throws not_offline for any other table

const row = await notes.insert({ title: 'Monday', body: 'only I can read this' })  // at once, no network
await notes.update(row.id, { body: 'changed on the train' })
await notes.delete(row.id)

const rows = await notes.select({
  where: { title: 'Monday' },                   // or { created_at: { gte: '2026-12-01' } }, or a function
  search: { body: 'read' },                     // or 'read' for any column but the key and owner;
                                                // case-insensitive, locked columns too
  order: ['created_at', 'desc'],
  limit: 50,
})
const stop = notes.subscribe(rows => render(rows), { order: 'title' })   // now, and on every change

db.sync.status   // { online, syncing, pending, lastSynced, keysOpen, stopped, user }
db.sync.on('error', e => console.warn(e.op, e.code))   // a write the server refused, dropped
db.sync.on('status', s => showPill(s))
await db.sync.now()                              // { data: status, error }
await db.auth.signOut()                          // error.code 'pending_writes' while writes wait
await db.auth.signOut({ discardPending: true })  // signs out and deletes the local copy
await db.close()                                 // stop syncing (scripts, tests)
```

- A subscription lasts until `stop()`: made before sign-in it is told the rows once the local
  copy opens; at sign-out or a switch of user it is told `[]`, then the new user's rows.
- Local calls do not reach the network: they resolve to rows, and a local mistake throws a
  `HaystashError` (`not_found`, `conflict`, `immutable_column`, `invalid_value`,
  `keys_closed`, `not_signed_in`). Primary keys are uuids made on the device unless given.
- What the app reads is the server's rows with the pending writes on top. A write the server
  refuses is dropped, `error` fires with `{ op: { id, table, kind, pk }, code, message,
  status }`, and the view is recomputed without it (and without later writes to a row whose
  insert was refused, code `depends_on_refused`). `row_gone`: the row was deleted elsewhere.
  Other `error` codes, with `op: null` or the write: `bad_cell` (a row from the server holds a
  value that is not a cell, or does not open: skipped, `table` and `pk` say which),
  `column_dropped` (a value for a column dropped meanwhile was taken out; the write still
  went), `op_expired` (a write sent over 29 days ago with no known outcome; not sent again),
  `storage_key_lost` (this device lost the key of its local copy; pending writes were deleted).
  Errors from before the first `error` listener are told to it.
- `{ locked: true }` is what a locked value reads as while the keys are closed; writing it back
  into a locked column throws `invalid_value`.
- Sync runs on start, after each local write, on `online` and focus, when the server pings a
  change (`GET /v1/changes/stream`), and every 45 s. One round: check the manifest (rewriting
  pending values of a column locked meanwhile into cells), push the outbox in order, pull each
  table. Writes are retried after network errors, `5xx`, `429` and `busy`; after `401` (the
  session ended) or `account_not_active` syncing stops (`status.stopped`) and everything is
  kept until the same user signs in again.
- With no network, `createClient` still starts (with the manifest it last accepted) and opens
  the stored session's local copy with the keys closed: ordinary columns read as usual, locked
  ones as `{ locked: true }` (`status.keysOpen === false`), and new locked values are written
  as Offline cells that only this user's keys open. When the server is back, the stored
  session resumes, the writes are pushed, and the Offline cells are settled into Device cells.
- Browsers keep the local copy in IndexedDB (and ask for persistent storage); Node keeps it in
  memory (`memoryLocalStore()`, one adapter can be given to two clients). One tab syncs, the
  others follow it. Sign-out deletes the user's local copy and outbox; so does an answer that
  this device is revoked.

### Backends

```js
import { createServiceClient, isLocked } from '@haystash/db'

const svc = createServiceClient('http://127.0.0.1:7400', process.env.HAYSTASH_SERVICE_KEY)
const { data } = await svc.from('entries').select('title, body').eq('title', 'Tuesday')
isLocked(data[0].body)                                            // true: a cell
await svc.from('entries').update({ body: 'from the backend' }).eq('title', 'Tuesday')
// error: { code: 'locked_column', status: 403 }

const t = await svc.auth.createTicket({ id: 'u_4182', email: 'grace@example.com' })
// data: { ticket }   or error.code: invalid_id, user_suspended, user_deleted
```
