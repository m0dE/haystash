# Haystash DB: technical contract

*The single source of truth for everyone building Haystash DB. Intent and scope are in
the design notes.
If code and this document disagree, fix one of them in the same change. "MUST" marks a
security rule that has a named test in §11.*

## 1. Layout

| Path | What |
|---|---|
| `crates/core/src/locked.rs` | Cell format and cell cryptography (§2), manifest body and device rules (§3). No I/O. |
| `crates/gate` | Key Gate. Gains imported users and the claim flow (§7). |
| `crates/sdk/src/account.rs` | Gate-only account client (no storage-node network): sign up, claim, sign in, unlock, recover, device approval. |
| `crates/db-wasm` → `packages/db/pkg` | Browser and Node bindings for `account` and `locked`. |
| `crates/db` | The server: package `haystash-db`, library plus binary `haystash-db` (§4 to §6). |
| `packages/db` | `@haystash/db`: the JavaScript client (§8). |
| `packages/cli` | `haystash` command-line tool: import and lock (§9). |
| `apps/console` | The console, static files (§10). |
| `apps/journal` | Example app: a private journal. |
| `scripts/pg-dev.sh`, `scripts/db-dev.sh`, `scripts/build-db-wasm.sh`, `scripts/test-db.sh` | Local Postgres, run everything, build bindings, run every test. |

One running `haystash-db` process is one project. It serves:

| Prefix | What |
|---|---|
| `/gate/*` | The Key Gate router, unchanged paths |
| `/v1/*` | Data API (§6.2) |
| `/admin/*` | Admin API (§6.3) |
| `/console/` | Console |
| `/sdk/` | The contents of `packages/db` (`db.js`, `pkg/`), so a page can `import` it with no build step |
| `/journal/` | Example app |
| `/health` | `{"ok":true}` |
| `/` | Redirects to `/console/` |

Configuration, by flag or environment variable:

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Postgres 14+ connection string. The role must own the database and be able to create roles. |
| `HAYSTASH_DATA_DIR` | `.haystash-db` | Holds `gate.db`, `gate.master.key`, `admin.token`, `service.key.hash`. Created with mode 0700; secrets 0600. |
| `PORT` | `7400` | Listen port. |
| `HAYSTASH_BIND` | `127.0.0.1` | Listen address. |
| `HAYSTASH_ORIGINS` | none | Comma-separated browser origins allowed to call `/v1` and `/gate` (CORS). `*` allows any. `/admin` never sends CORS headers. |
| `HAYSTASH_WEB_DIR` | repo root | Where `apps/` and `packages/` are found for static files. |

## 2. Cells

A **cell** is the text stored in a locked column for one row.

### 2.1 Forms

| Form | Text | Meaning |
|---|---|---|
| Device | `hs1.k.<epoch>.<b64>` | Encrypted on the owner's device under the column key. `b64` = base64url(iv ‖ ciphertext). |
| Sealed | `hs1.s.<epoch>.<b64>` | Sealed by the server to the owner's box public key during migration. `b64` = base64url(`box_seal` output). |
| Waiting | `hs0.<json>` | Plaintext that could not be sealed yet because its owner has no keys. Exists only while a column is `locking`. |
| Null | SQL `NULL` | No value. Never encrypted. |

`epoch` is a decimal `u32`. Version 1 always writes `1` and reads any value. base64url is
`core::encoding::b64` (URL-safe, no padding).

### 2.2 Plaintext

The plaintext of a cell is `crypto::pad(json)`, where `json` is the compact UTF-8 JSON encoding
of the value (any JSON value except `null`). `json` MUST be at most 1 MiB; larger values are
rejected before encryption.

### 2.3 Context

```
ctx(kind) = Transcript::new("haystash-cell:v1")
              .str(project).str(table).str(column).str(owner)
              .field(epoch as u32 big-endian).str(kind)        // kind is "k" or "s"
```

`project` is the instance's project id (§4.2). `table` and `column` are the SQL names. `owner`
is the row's `owner` value.

### 2.4 Keys and operations

- **Column key:** `root.derive("locked/v1/" + b64(Transcript::new("haystash-locked-key:v1").str(project).str(table).str(column).field(epoch BE)))`.
  Exposed as `UserKeys::locked_key(project, table, column, epoch) -> [u8; 32]`. It never
  leaves the device.
- **Device cell:** `crypto::seal(column_key, plaintext, aad = ctx("k"))`.
- **Sealed cell:** `crypto::box_seal(owner_box_public, plaintext, context = "cell|" + b64(ctx("s")))`.
- **Open:** a device opens a Device cell with the column key and a Sealed cell with the user's
  box key. Opening checks the form, the epoch field and the context. A cell MUST NOT open
  under another project, table, column or owner (L6).
- **Waiting cells** are opened by parsing the JSON after `hs0.`.

`core::locked` exposes, at least:

```rust
pub struct CellCtx<'a> { pub project: &'a str, pub table: &'a str, pub column: &'a str, pub owner: &'a str }
pub enum Origin { Device, Sealed, Waiting }
pub fn encrypt(keys: &UserKeys, ctx: &CellCtx, value: &serde_json::Value) -> Result<String>;
pub fn seal_for(owner_box_public: &[u8], ctx: &CellCtx, value: &serde_json::Value) -> Result<String>;
pub fn open(keys: &UserKeys, ctx: &CellCtx, cell: &str) -> Result<(serde_json::Value, Origin)>;
pub fn waiting(value: &serde_json::Value) -> Result<String>;   // "hs0.<json>"
pub fn form(cell: &str) -> Option<Origin>;                      // by prefix only
pub const CHECK_LOCKED: &str;   // Postgres regex for Device or Sealed
pub const CHECK_LOCKING: &str;  // Postgres regex for Device, Sealed or Waiting
```

`CHECK_LOCKED` is `^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$`. `CHECK_LOCKING` also accepts
`^hs0\.`.

### 2.5 Settling

When a device reads a Sealed or Waiting cell it re-encrypts the value as a Device cell and
writes it back through `POST /v1/settle/{table}` (§6.2). Settling is how migrated data ends up
under the column key. It is best-effort: a failed settle never fails the read.

### 2.6 What a cell does not protect

A locked column guarantees confidentiality against everyone without the owner's keys. It does
not guarantee integrity against the server: a server that can write the column can replace a
cell with a Sealed cell of its own choosing, or swap two of one owner's cells in the same
column. Document this; do not claim otherwise.

## 3. The manifest

The **manifest** is the list of locked columns. It is a `Claim` of kind `"manifest"` signed by
the Key Gate's signing key.

```jsonc
{
  "project": "p_…",
  "version": 7,                       // strictly increasing, starts at 1
  "at": 1796280000000,                // ms since epoch
  "columns": [                        // sorted by (table, column)
    { "table": "notes", "column": "body", "type": "text", "state": "locked", "since": 1796270000000 }
  ]
}
```

`state` is `"locking"` or `"locked"`. `type` is the column's logical type before locking (§4.4).
The server signs a new version whenever the set of locked columns or a state changes, and
keeps every version in `haystash.manifest`.

### 3.1 Device rules

A device keeps, in its local store, a **manifest state**: the gate key, the project id, the
highest version seen, and every `(table, column)` it has ever seen in a manifest. Given a
manifest from the server it MUST refuse (L5), with a distinct error for each:

1. **Bad signature:** the claim does not verify under the device's gate key. The gate key is
   the `gateKey` option if the app pinned one; otherwise the first key the device was shown
   (`GET /gate/info`), stored and never replaced.
2. **Wrong project:** `project` differs from the stored project id.
3. **Rollback:** `version` is lower than the highest version seen.
4. **Downgrade:** a `(table, column)` the device has seen is missing.
5. **Pin missing:** a `"table.column"` listed in the app's `pinned` option is missing.

When a check fails the client stops: no reads or writes are attempted for any table until the
app is reloaded with a valid manifest. These rules live in Rust (`core::locked::ManifestState`),
not in JavaScript.

### 3.2 Use

- **Write:** for every manifest column of the target table, a non-null value is replaced by a
  Device cell before the request is built. The client never sends plaintext for a column in
  its manifest.
- **Read:** for every manifest column, a non-null value is opened. A value that is not a cell
  is an error for that row, never returned as data.
- **Freshness:** every `/v1` response carries `x-haystash-manifest: <version>`. If it is higher
  than the client's, the client fetches and checks the new manifest before using the response.
  A write rejected with `409 manifest_stale` is retried once after a refresh.

## 4. Postgres

### 4.1 Roles

Created at startup if missing: `hs_user` and `hs_anon`, both `NOLOGIN`, with `USAGE` on schema
`public` and nothing on schema `haystash`. The server's own role is the owner.

A request runs in one transaction:

| Caller | Setup |
|---|---|
| Signed-in user | `SET LOCAL ROLE hs_user; SELECT set_config('hs.uid', $uid, true)` |
| No credentials | `SET LOCAL ROLE hs_anon` |
| Service key | owner role, no `SET ROLE` (row-level security does not apply to the owner) |

`statement_timeout` is 10 s for `hs_user` and `hs_anon`.

### 4.2 Metadata (schema `haystash`)

```sql
meta(key text primary key, value jsonb not null)            -- 'project_id' ("p_" + 16 random base32 chars), 'schema_version'
tables(name text primary key, access text not null)         -- 'private' | 'owner' | 'public_read'
columns(table_name text, column_name text, state text not null,   -- 'locking' | 'locked'
        logical_type text not null, since timestamptz not null, primary key(table_name, column_name))
manifest(version integer primary key, claim jsonb not null, created timestamptz not null default now())
```

A table in `public` with no row in `haystash.tables` is `private`.

### 4.3 Access modes

| Mode | Grants | Policies |
|---|---|---|
| `private` (default) | none to `hs_user` or `hs_anon` | row-level security enabled, no policies |
| `owner` | all four verbs to `hs_user` | one policy for all verbs: `owner = current_setting('hs.uid', true)` as both `USING` and `WITH CHECK` |
| `public_read` | `SELECT` to `hs_anon` and `hs_user`; write verbs to `hs_user` | `SELECT` policy `true` for both roles; write policies as in `owner` |

`owner` and `public_read` require a column `owner text not null`. Its default is set to
`current_setting('hs.uid', true)`. Changing a mode drops the server's policies and grants for
that table and recreates them, in one transaction. Row-level security is always enabled on
every table in `public` that the server knows about. A table with a locked column MUST be
`private` or `owner`.

A user MUST NOT be able to read or change another user's rows through the API or by assuming
`hs_user` directly (L3).

### 4.4 Locked columns in SQL

A locked column has SQL type `text` and a constraint named `hs_lock_<column>`:
`CHECK (<column> IS NULL OR <column> ~ CHECK_LOCKED)`, or `CHECK_LOCKING` while `locking`.
The original type is kept as `logical_type` (the `format_type` text, e.g. `integer`, `jsonb`).

For `hs_user` the `owner` policy's `WITH CHECK` additionally requires every locked column of
the table to be `NULL` or match `CHECK_LOCKED`, so a user can never store a Waiting cell or
plaintext, even while the column is `locking`.

Postgres MUST reject plaintext in a `locked` column for every role, including the owner role
(L2). A locked column or its table cannot be renamed, and a locked column cannot be unlocked;
the admin API refuses both.

## 5. Locking a column

`POST /admin/tables/{t}/columns/{c}/lock` with `{"dry_run": true}` returns a report and changes
nothing:

```jsonc
{
  "table": "notes", "column": "body", "type": "text",
  "rows_total": 1200, "rows_null": 40,
  "rows_sealable_now": 1100,      // owner has keys
  "rows_waiting": 60, "owners_waiting": 7,   // owner exists but has not signed in since import
  "blockers": [ { "code": "rows_without_owner", "count": 3, "detail": "…" } ]
}
```

Blockers: no single-column primary key; no `owner` column; access mode is `public_read`; rows
whose `owner` is null or matches no user or imported user; the column is the primary key, the
`owner` column, or already locked; the column has an index, default, foreign key or generated
expression (drop it first).

Without `dry_run`, and only when there are no blockers, in one transaction:

1. `ALTER TABLE … ALTER COLUMN c DROP NOT NULL`-preserving type change to `text`, converting
   each non-null value to a Waiting cell: `'hs0.' || to_jsonb(c)::text`.
2. Add the `CHECK_LOCKING` constraint, rebuild the table's policies (§4.4), insert the
   `haystash.columns` row with state `locking`, sign and store a new manifest.

Then the **sealer** runs: for each distinct owner with Waiting cells whose gate account is
active and has a box public key, replace each Waiting cell with `seal_for(owner key, …)`, in
batches of at most 500 rows per transaction. The sealer runs right after a lock starts, every
60 seconds while any column is `locking`, and for a user at the start of that user's first
`/v1` request after a lock started.

When a `locking` column has no Waiting cells left, the server swaps the constraint to
`CHECK_LOCKED`, sets state `locked` and signs a new manifest. After this, for every user who
had keys, the database holds no plaintext for that column (L4).

A column added to an empty table, or created with `locked: true`, goes straight to `locked`.

`POST /admin/tables/{t}/columns/{c}/purge` with `{"confirm": "<table>.<column>"}` sets the
remaining Waiting cells to `NULL` (refused if the column is `NOT NULL`), which completes the
lock. `POST /admin/tables/{t}/scrub` runs `VACUUM FULL` on the table, removing old row
versions that still hold plaintext from the table file. Backups and write-ahead logs are
outside the server's reach; the console and docs say so.

## 6. HTTP API

JSON in and out. Errors are `{"error": "<code>", "message": "<sentence>"}` with a fitting
status. Identifiers are validated against the catalog and always quoted; values are always
bound parameters. Request bodies are limited to 8 MiB.

### 6.1 Callers

| Credential | Header | Caller |
|---|---|---|
| Session | `authorization: Bearer <gate session>` | a signed-in user; suspended and deleted users are refused |
| Service key | `apikey: <key>` | the developer's backend. Format `hsk_<43 base64url chars>`; only its SHA-256 is stored. Created at first start and printed once. |
| Admin token | `x-admin-token: <token>` | the console and CLI. The same token the Key Gate uses. |
| None | | anonymous; reaches only `public_read` tables |

### 6.2 Data API

`GET /v1/manifest` → `{"project": "p_…", "gate_key": "<b64>", "claim": <Claim>}`. No
credentials needed.

`GET /v1/schema` → the tables the caller can reach:
`{"tables": {"notes": {"access": "owner", "pk": "id", "columns": [{"name": "body", "type": "text", "nullable": true, "locked": "locked"}]}}}`
(`locked` is `null`, `"locking"` or `"locked"`; `type` is the logical type).

`GET /v1/rows/{table}`. Query parameters:

| Parameter | Form |
|---|---|
| `select` | `*` (default) or a comma-separated column list |
| a column name | `<op>.<value>` with `op` in `eq neq gt gte lt lte like ilike`; `in.(a,b,c)`; `is.null`; `not.is.null`. Repeatable. |
| `order` | `col.asc` or `col.desc`, comma-separated |
| `limit` | default 100, maximum 1000 |
| `offset` | default 0 |

Returns `{"rows": [...]}`. Filtering or ordering on a locked column is `400 locked_column`.

`POST /v1/rows/{table}`: a row object or an array of up to 1000. Returns `201 {"rows": [...]}`.

`PATCH /v1/rows/{table}?<filters>`: an object of columns to set. `DELETE` likewise. Both need
at least one filter and return `{"rows": [...]}` (the rows affected).

Writes to locked columns: a value MUST be `null` or a Device cell from a session caller; the
server answers `409 manifest_stale` otherwise. A service-key caller may write only `null` to a
locked column (`403 locked_column`). The `owner` column cannot be changed by a session caller.

`POST /v1/settle/{table}`: `[{"pk": <value>, "set": {"<column>": "<Device cell>"}}]`, session
callers only. For each entry the server updates the row only if it belongs to the caller and
the stored cell is Sealed or Waiting. Returns `{"settled": <count>}`.

### 6.3 Admin API

All need the admin token. Allowed column types: `text integer bigint numeric boolean
timestamptz date jsonb uuid double precision`.

| Route | Purpose |
|---|---|
| `GET /admin/overview` | project id, Postgres version, counts of tables, locked and locking columns, Waiting cells, users, imported users not yet claimed, current manifest version |
| `GET /admin/tables` | every table in `public`: name, access, primary key, exact row count, columns (name, type, nullable, default, `lock`: `null` or `{state, since, waiting_rows, sealed_rows, device_rows}`) |
| `POST /admin/tables` | `{name, access?, columns: [{name, type, nullable?, locked?}], bare?}`. Unless `bare`, adds `id uuid primary key default gen_random_uuid()`, `owner text not null`, `created_at timestamptz not null default now()`. With `bare`, columns may also carry `primary_key: true`. |
| `GET /admin/tables/{t}` | one table, same shape |
| `DELETE /admin/tables/{t}` | body `{"confirm": "<name>"}` |
| `POST /admin/tables/{t}/columns`, `DELETE /admin/tables/{t}/columns/{c}` | add or drop a column |
| `PUT /admin/tables/{t}/access` | `{"access": …}` |
| `POST /admin/tables/{t}/columns/{c}/lock`, `…/purge`, `POST /admin/tables/{t}/scrub` | §5 |
| `GET /admin/tables/{t}/rows?limit&offset` | rows exactly as stored (`limit` ≤ 200), plus `total` |
| `POST /admin/tables/{t}/rows` | bulk insert (array, up to 5000) as the owner role, for imports. Locked columns accept only `null`. |
| `POST /admin/import/users` | `[{id, email, name?, password_hash}]` → `{imported, skipped: [{email, reason}]}` (§7) |
| `GET /admin/keys`, `POST /admin/keys/rotate` | service key suffix and creation time; rotation returns the new key once |
| `GET /admin/manifest` | current claim and the version history |

The Key Gate's own admin routes stay under `/gate/admin/*`.

## 7. Key Gate changes

1. **Imported users.** Table `imports(id, email unique, name, pw, created, failed_logins,
   locked_until)`. `Gate::import_users` accepts an id (`[A-Za-z0-9_-]{1,64}`), an email and a
   password hash in bcrypt (`$2a$`, `$2b$`, `$2y$`) or Argon2 PHC form. It skips, with a
   reason, any row whose id or email is already a user or an import, or whose hash is not
   recognised.
2. **Sign-in for an imported email.** `POST /login` verifies the password against the imported
   hash with the same failed-attempt lockout as users. Success returns
   `{"claim_required": true}` and no session. Failure returns the same generic 401 as any
   other failed sign-in.
3. **Claim.** `POST /signup` for an imported email MUST verify the password against the
   imported hash (generic 401 otherwise), skips the minimum-length and invite checks, uses the
   imported id as the user id, and deletes the import row in the same transaction. The rest is
   ordinary signup: the device generates the root key, the password is re-hashed with Argon2.
4. **For the server:** `Gate::box_public(user) -> Option<Vec<u8>>` (active users only),
   `Gate::sign_claim(kind, body) -> Claim`, `Gate::has_account(id) -> bool` (user or import),
   and `GET /admin/imports` (count and the first 200).
5. **Deletion guard.** A policy value `max_deletes_per_hour` (default 20). Admin user deletion
   beyond it answers 429 and logs a high-risk event.

A password MUST be required to claim an imported account, and an imported email MUST be
indistinguishable from an unknown one to a caller without the password (L7).

## 8. JavaScript client (`@haystash/db`)

No cryptography and no protocol decisions in JavaScript; it supplies fetch, storage and the
query builder. It works in browsers and in Node 22.

```js
import { createClient } from '@haystash/db'

const db = await createClient('https://db.example.com', {
  pinned: ['notes.body'],   // optional: refuse to run unless these are locked
  gateKey: '…',             // optional: pin the Key Gate's signing key
  storage, fetch,           // optional: defaults to encrypted browser storage and global fetch
})

const { user, recoveryCode } = await db.auth.signUp({ email, password, name })
const r = await db.auth.signIn({ email, password })
//  { status: 'signed_in', user, recoveryCode? }   recoveryCode is present the first time an imported user signs in
//  { status: 'new_device', requestApproval(), recover(recoveryCode) }
await db.auth.signOut()
db.auth.user                       // { id, email } or null
db.auth.onChange(fn)
await db.auth.pendingDevices()     // devices waiting for approval
await db.auth.approveDevice(id, code)
await db.auth.newRecoveryCode(password)

const { data, error } = await db.from('notes').select('*').eq('archived', false).order('created_at', { ascending: false }).limit(20)
await db.from('notes').insert({ title: 'Monday', body: 'only I can read this' })
await db.from('notes').update({ body: '…' }).eq('id', id)
await db.from('notes').delete().eq('id', id)
```

- Results are `{ data, error }`; nothing throws for an API error. `error` is
  `{ code, message, status }`.
- Builder methods: `select insert update delete eq neq gt gte lt lte like ilike in is order
  limit range single maybeSingle`.
- `requestApproval()` resolves to `{ code, done }`: `code` is shown on the new device and
  typed on a signed-in one; `done` resolves to the user once approved.
- Device factors are stored encrypted under a non-extractable WebCrypto key kept in IndexedDB
  (browser), or in the supplied `storage`.
- `createServiceClient(url, serviceKey)` is the same builder for backends. Locked values come
  back as cell strings; `isLocked(value)` tests for one.
- Ships `index.d.ts`.

## 9. Command-line tool (`haystash`)

Reads `HAYSTASH_URL` and `HAYSTASH_ADMIN_TOKEN`, or `--url` and `--admin-token`.

| Command | Does |
|---|---|
| `haystash status` | prints the overview |
| `haystash import postgres <source-url> [--tables a,b] [--owner table=column …]` | creates each table (`bare`), copies rows in batches; a mapped owner column is copied to `owner` as text |
| `haystash import mongodb <uri> --db <name> [--collections a,b] [--owner collection=field …]` | `_id` → `id text primary key`; top-level strings, numbers, booleans, dates and ObjectIds become columns; nested values become `jsonb` |
| `haystash import users --from <postgres-url\|mongodb-uri> --source <table> --id <f> --email <f> --hash <f> [--name <f>]` | sends users to `/admin/import/users` |
| `haystash lock <table>.<column> [--dry-run]` | runs §5 and prints the report or progress |
| `haystash access <table> <mode>` | sets the access mode |

Every import is re-runnable: existing tables are reported and skipped unless `--append`.

## 10. Console

Static files in `apps/console`: ES modules and CSS, no build step, no external requests (fonts
and icons are local or system). Light and dark. Keyboard reachable, visible focus, WCAG AA
contrast.

| Screen | Shows and does |
|---|---|
| Sign in | paste the admin token; kept for the tab's lifetime only |
| Overview | project id, what is locked, Waiting cells remaining, users, manifest version, a getting-started checklist |
| Tables | list with access mode and lock summary; create table |
| Table → Columns | each column's type and lock state; **Lock** opens the dry-run report, then confirms; progress while `locking`; purge and scrub with typed confirmation |
| Table → Data | "What the database holds": rows exactly as stored, with locked cells shown as ciphertext, not hidden |
| Table → Access | the three modes, each with a one-line consequence |
| Users | active users, devices, imported users waiting to sign in; suspend, sign out, revoke device, delete |
| Connect | URL, service key (rotate), a copy-paste quickstart for the client, import commands for the CLI |

Destructive actions need a typed confirmation. The console never offers "unlock".

## 11. Security properties and their tests

| # | Property | Where tested |
|---|---|---|
| L1 | After users write locked values, a full `pg_dump` plus the Key Gate database contain none of the plaintext | `crates/db/tests/properties.rs` |
| L2 | Postgres rejects plaintext in a locked column for every role | same |
| L3 | A user cannot read or change another user's rows, through the API or as `hs_user` directly | same |
| L4 | Locking a populated column leaves no plaintext for users with keys; Waiting cells only for unclaimed users; sealed after they claim; every value round-trips | same |
| L5 | A device refuses a manifest with a bad signature, another project, a lower version, a missing column or a missing pin | `crates/core` unit tests and `packages/db` tests |
| L6 | A cell does not open under another user, project, table or column; a modified cell does not open | `crates/core` property tests |
| L7 | An imported account cannot be claimed without its password, and cannot be told apart from an unknown email without it | `crates/gate` tests |
| L8 | A revoked device can no longer unlock; a suspended user is refused by `/v1` | `crates/db/tests/properties.rs` |

## 12. Conventions for builders

- Tests need Postgres: `scripts/pg-dev.sh start` prints a `DATABASE_URL` for a private
  cluster on port 54329. Never use any other Postgres or MongoDB instance on the machine.
- `cargo fmt --all --check` and `cargo clippy -p <crate> --all-targets -- -D warnings` pass
  for every crate touched.
- No new cryptographic dependencies outside `crates/core`, except `bcrypt` in `crates/gate`
  for verifying imported hashes.
- Secrets never appear in logs, error messages or test output.
