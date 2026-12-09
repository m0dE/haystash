# Haystash DB: technical contract

*The single source of truth for everyone building Haystash DB. Intent and scope are in
[`README.md`](README.md). If code and this document disagree, fix one of them in the same change. "MUST" marks a
security rule that has a named test in §11.*

## 1. Layout

| Path | What |
|---|---|
| `crates/core/src/locked/` | Cell format and cell cryptography (`cell.rs`, §2), whole rows (`row.rs`), manifest body and device rules (`manifest.rs`, §3). No I/O. |
| `crates/gate` | Key Gate. Gains imported users and the claim flow (§7). |
| `crates/sdk/src/account.rs` | Gate-only account client: sign up, claim, sign in, unlock, recover, device approval. |
| `crates/db-wasm` → `packages/db/pkg` | Browser and Node bindings for `account` and `locked`. |
| `crates/db` | The server: package `haystash-db`, library plus binary `haystash-db` (§4 to §6). |
| `packages/db` | `@haystash/db`: the JavaScript client (§8). |
| `packages/cli` | `haystash` command-line tool: import and lock (§9). |
| `apps/console` | The console, static files (§10). |
| `apps/site/demo` | Example app: a private journal (served at `/journal/`; also the website's live demo). |
| `apps/site/offline-demo` | Example app: notes on an offline table (served at `/offline-notes/`; the same files are the website's offline live demo at `/offline-demo/`). |
| `scripts/pg-dev.sh`, `scripts/db-dev.sh`, `scripts/build-db-wasm.sh`, `scripts/test-db.sh` | Local Postgres, run everything, build bindings, run every test. |

One running `haystash-db` process is one project. It serves:

| Prefix | What |
|---|---|
| `/gate/*`, `/gate/v1/*` | The Key Gate router, unchanged paths, mounted at both prefixes: clients built on `haystash-sdk` call `/gate/v1/…`, the console and CLI call `/gate/admin/…` |
| `/v1/*` | Data API (§6.2) |
| `/admin/*` | Admin API (§6.3) |
| `/console/` | Console |
| `/sdk/` | The contents of `packages/db` (`db.js`, `server.js`, `storage.js`, `offline.js`, `index.d.ts`, `pkg/`), so a page can `import` it with no build step. Sent with `access-control-allow-origin: *` (public files, no credentials), so an app on another origin can import it too. |
| `/journal/`, `/offline-notes/` | Example apps, served only when `HAYSTASH_EXAMPLES=1` (they share the console's origin, so they are off unless asked for). Sent with the same content security policy headers as the console. |
| `/health` | `{"ok":true}` |
| `/` | Redirects to `/console/` |

Configuration, by flag or environment variable:

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Postgres 15+ connection string. `sslmode=require` (or `verify-ca`, `verify-full`) in it makes the server use TLS to Postgres, checking the certificate against the system's trusted roots, or against the PEM file named by `sslrootcert` when that is given; hosted Postgres needs it. Without an `sslmode` (or with `disable`, `allow`, `prefer`) the connection is not encrypted, which is meant for a database on the same machine or private network. At start the server waits up to 60 s for Postgres to accept connections. The role must own the database and be able to create roles. |
| `HAYSTASH_DATA_DIR` | `.haystash-db` | Holds `gate.master.key`, `admin.token`, `service.key.hash`, `manifest.anchor` (the newest manifest version the Key Gate signed and its hash; §7). The Key Gate's tables are in Postgres (schema `hs_gate`, §7), so a backup is Postgres plus this directory, taken together with the server stopped. A `gate.db` left by a release that kept the Key Gate in SQLite is moved into Postgres once at start and renamed `gate.db.migrated` (§7). Created with mode 0700; secrets 0600. |
| `PORT` | `7400` | Listen port. |
| `HAYSTASH_BIND` | `127.0.0.1` | Listen address. |
| `HAYSTASH_ORIGINS` | none | Comma-separated browser origins allowed to call `/v1` and `/gate` (CORS). `*` allows any. `/admin` never sends CORS headers. |
| `HAYSTASH_WEB_DIR` | repo root | Where `apps/` and `packages/` are found for static files. |
| `HAYSTASH_EXAMPLES` | off | `1` serves the example apps at `/journal/` and `/offline-notes/`. For trying the product, not for production. |
| `HAYSTASH_TRUST_PROXY` | off | Set to `1` only behind a reverse proxy that sets `x-forwarded-for`: the per-address request limits then use the last address in that header (the one the proxy added; earlier entries are chosen by the client). IPv6 clients are counted per /64. |
| `HAYSTASH_RATE_PER_SEC` | unset | Requests per second allowed from one client address, for `/v1` and for the Key Gate alike, with a burst of twice that. Unset: 50 for `/v1` (burst 100) and the Key Gate's own default of 20. Must be above 0: the limit can be raised, not switched off. |
| `HAYSTASH_SIGNUPS_PER_HOUR` | 100 | Sign-ups one client address may start per hour (1 to 100000). |
| `HAYSTASH_PASSWORD_SIGNIN` | on | `off` when the app has its own sign-in and uses tickets (§7 item 17): `/gate/v1/signup` and `/gate/v1/login` then answer `403` with code `password_signin_off`. |
| `HAYSTASH_KEEPER` | off | `on` lets accounts keep a way into their keys with a Keeper (§7 item 19, §13). Off: the Key Gate's `/keeper` routes answer `403 keeper_off`. |
| `HAYSTASH_TOMBSTONE_DAYS` | 30 | How long deletions in offline tables are kept for devices to sync (1 to 3650 days, §6.4.3). |

## 2. Cells

A **cell** is the text stored in a locked column for one row.

### 2.1 Forms

| Form | Text | Meaning |
|---|---|---|
| Device | `hs1.k.<epoch>.<b64>` | Encrypted on the owner's device under the column key. `b64` = base64url(iv ‖ ciphertext). |
| Sealed | `hs1.s.<epoch>.<b64>` | Sealed by the server to the owner's box public key during migration. `b64` = base64url(`box_seal` output). |
| Offline | `hs1.o.<epoch>.<b64>` | Sealed by the owner's own device to the owner's own box public key, when it writes without the root key open (offline tables only, §6.4). `b64` = base64url(`box_seal` output). |
| Waiting | `hs0.<json>` | Plaintext that could not be sealed yet because its owner has no keys. Exists only while a column is `locking`. |
| Null | SQL `NULL` | No value. Never encrypted. |

`epoch` is a decimal `u32`. Version 1 always writes `1` and reads any value. base64url is
`core::encoding::b64` (URL-safe, no padding).

### 2.2 Plaintext

The plaintext of a cell is `crypto::pad(json)`, where `json` is the compact UTF-8 JSON encoding
of the value (any JSON value except `null`). `json` MUST be at most 1 MiB; larger values are
rejected before encryption.

How each logical type is represented, so that every value round-trips exactly (L4):

| Logical type | JSON inside the cell |
|---|---|
| `text`, `uuid`, `date`, `timestamptz` | string (dates and times as Postgres prints them in ISO 8601) |
| `integer`, `double precision` | number |
| `bigint`, `numeric` | string of digits, because JavaScript numbers lose precision |
| `boolean` | `true` or `false` |
| `jsonb` | any JSON value except `null` (a JSON `null` is stored as SQL `NULL`) |

`lock_row` refuses a value that does not fit its column's logical type, before any request is
made. The server cannot check this, because it cannot read the value.

### 2.3 Context

```
ctx(kind) = Transcript::new("haystash-cell:v1")
              .str(project).str(table).str(column).str(owner)
              .field(epoch as u32 big-endian).str(kind)        // kind is "k", "s" or "o"
```

`project` is the instance's project id (§4.2). `table` and `column` are the SQL names. `owner`
is the row's `owner` value.

### 2.4 Keys and operations

- **Column key:** `root.derive("locked/v1/" + b64(Transcript::new("haystash-locked-key:v1").str(project).str(table).str(column).field(epoch BE)))`.
  Exposed as `UserKeys::locked_key(project, table, column, epoch) -> [u8; 32]`. It never
  leaves the device.
- **Device cell:** `crypto::seal(column_key, plaintext, aad = ctx("k"))`.
- **Sealed cell:** `crypto::box_seal(owner_box_public, plaintext, context = "cell|" + b64(ctx("s")))`.
- **Offline cell:** `crypto::box_seal(own_box_public, plaintext, context = "cell|" + b64(ctx("o")))`.
  The device takes `own_box_public` from its own root key (stored at its last unlock), never
  from a server response, and `owner` from its stored session. A Sealed cell never opens as an
  Offline cell or the other way round (different context).
- **Open:** a device opens a Device cell with the column key and a Sealed or Offline cell with
  the user's box key. Opening checks the form, the epoch field and the context. A cell MUST NOT open
  under another project, table, column or owner (L6).
- **Waiting cells** are opened by parsing the JSON after `hs0.`.

`core::locked` exposes, at least:

```rust
pub struct CellCtx<'a> { pub project: &'a str, pub table: &'a str, pub column: &'a str, pub owner: &'a str }
pub enum Origin { Device, Sealed, Waiting, Offline }
pub fn encrypt(keys: &UserKeys, ctx: &CellCtx, value: &serde_json::Value) -> Result<String>;
pub fn seal_for(owner_box_public: &[u8], ctx: &CellCtx, value: &serde_json::Value) -> Result<String>;
pub fn seal_for_self(own_box_public: &[u8], ctx: &CellCtx, value: &serde_json::Value) -> Result<String>; // "hs1.o."
pub fn cell_digest(cell: &str) -> String;                       // lowercase hex SHA-256 of the cell text (§2.5)
pub fn open(keys: &UserKeys, ctx: &CellCtx, cell: &str) -> Result<(serde_json::Value, Origin)>;
pub fn waiting(value: &serde_json::Value) -> Result<String>;   // "hs0.<json>"
pub fn form(cell: &str) -> Option<Origin>;                      // by prefix only
pub const CHECK_LOCKED: &str;   // Postgres regex for Device or Sealed
pub const CHECK_LOCKING: &str;  // Postgres regex for Device, Sealed or Waiting
pub const CHECK_LOCKED_OFFLINE: &str;   // Device, Sealed or Offline (offline tables)
pub const CHECK_LOCKING_OFFLINE: &str;  // Device, Sealed, Offline or Waiting
```

`CHECK_LOCKED` is `^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$`. `CHECK_LOCKING` also accepts
`^hs0\.`. The `_OFFLINE` forms read `[kso]` for `[ks]`; a locked column of an offline table
has its constraint and policies in that form, every other locked column in the strict one (a
constraint in the wrong form for its table counts as altered, §4.4).

### 2.5 Settling

When a device reads a Sealed, Offline or Waiting cell it re-encrypts the value as a Device cell
and writes it back through `POST /v1/settle/{table}` (§6.2). Settling is how migrated data ends up
under the column key. It is best-effort: a failed settle never fails the read.

The row to settle is named by its primary key **as the server sent it**, taken from the row
before anything was opened, and the pairing is made in Rust, not in JavaScript. A device MUST
NOT settle, and MUST refuse to open the rows, when the column the server calls the primary key
is a manifest column: otherwise a server could name a locked column as the key and receive its
opened value back. The server for its part never reports a manifest column as a primary key
(such a table has `pk: null` and cannot be settled) and refuses a settle whose key column is
one.

Settling is **compare-and-swap**: each settled column carries `cell_digest` of the exact cell
the device opened, and the server replaces the stored cell only while it still has that digest.
A cell changed since the device read it (a newer write, another device's settle) is left alone.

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

`state` is `"locking"`, `"locked"` or `"dropped"`. `type` is the column's logical type before
locking (§4.4).

**The Key Gate owns the manifest.** It stores the current manifest in its own database, not
in Postgres, and is the only thing that signs one. A new version is made by `advance`
(`core::locked::advance`), which MUST enforce (L9):

- `version` is the previous version plus one, and `project` never changes;
- every column of the previous version is still present;
- a column's state only moves forward: new → `locking` or `locked`; `locking` → `locked` or
  `dropped`; `locked` → `dropped`; `dropped` never changes.
- `advance` refuses an empty change list and a change that leaves a state as it is, so callers
  skip no-ops themselves.

**After restoring a backup.** A restored Key Gate signs an older version than devices have
already seen, and they refuse it (§3.1), which is the rollback protection working. The operator
recovers with `skip` (`core::locked::skip(prev, by)`, `Gate::manifest_skip(project, by)`): the
same list, unchanged, signed at the previous version plus `by` (1 to 1,000,000). It cannot
drop a column or move a state, so L9 holds. The order matters: skip first, past the highest
version any device can have seen, then lock again every column that was locked after the
backup was taken (devices refuse a list that lacks one, rule 4, until it is back). Skipping
first means no version number is ever used for two different lists.

So a column, once listed, is listed forever. Dropping a locked column or its table leaves a
`dropped` entry, and that table and column name can never be used again. Nothing in Postgres
can roll the manifest back or shorten it. The server holds the current manifest in memory and
treats a column as locked if the manifest says so **or** the table carries its `hs_lock_`
constraint (§4.4).

### 3.1 Device rules

A device keeps, in its local store, a **manifest state**: the gate key, the project id, the
highest version seen, and every `(table, column)` it has ever seen in a manifest together with
the furthest state it has seen it in. Given a
manifest from the server it MUST refuse (L5), with a distinct error for each:

1. **Bad signature:** the claim does not verify under the device's gate key. The gate key is
   the `gateKey` option if the app pinned one; otherwise the first key the device was shown
   (`gate_key` in `GET /v1/manifest`), stored and never replaced.
2. **Wrong project:** `project` differs from the stored project id.
3. **Rollback:** `version` is lower than the highest version seen.
4. **Downgrade:** a `(table, column)` the device has seen is missing.
5. **Pin missing:** a `"table.column"` listed in the app's `pinned` option is missing or
   `dropped`.
6. **State moved backwards:** a column the device has seen is in an earlier state than the
   furthest one seen (`locked` back to `locking`, `dropped` back to anything), or in a state
   the device does not know.
7. **Two lists at one version:** a manifest whose version equals one the device has already
   accepted but whose contents differ. Like the other rules this refuses that manifest and
   stops the client until the app is reloaded; it leaves no lasting mark, so a later, higher
   version that covers everything the device has seen is accepted as usual. The refused list
   is signed by the gate, so the device still adds its columns and their states to what it
   has seen.

A response with `claim: null` (nothing locked yet) is not signed, so it is accepted only by a
device that has never accepted a manifest and whose app pins no columns: otherwise it is a
rollback (rule 3) or a missing pin (rule 5). The gate-key rule applies to it as to any other
response, and the project id is not stored from it.

The manifest state is keyed by the server's URL, not by user. It survives sign-out and is
shared by every user of that browser profile, and by every tab. Tabs MUST NOT overwrite each
other's knowledge: the stored state is only ever replaced by its **merge** with what a tab
knows (`ManifestState::merge`: same gate key and project or refuse; the higher version; the
union of columns, each at its furthest state), read, merged and written under one lock where
the platform has one (Web Locks in browsers). Before every check of a manifest and before every
write of rows, the client reads the stored state and merges it in, so a tab that was open
before a column was locked learns of the lock from the tab that saw it: if the merged state
knows anything the tab's manifest does not show (a higher version, a column the manifest
lacks, or a column in a further state), the tab fetches the manifest again before it sends
anything, and refuses to read or write until it holds one that covers all of it. A client with no persistent storage (a script,
a test) starts with no state each run, so it SHOULD pass `pinned`.

When a check fails the client stops: no reads or writes are attempted for any table until the
app is reloaded with a valid manifest. These rules live in Rust (`core::locked::ManifestState`),
not in JavaScript.

### 3.2 Use

- **Write:** for every `locking` or `locked` manifest column of the target table, a non-null
  value is replaced by a Device cell before the request is built. The client never sends
  plaintext for a column in its manifest, and never sends any value for a `dropped` one.
- **Precondition:** every write carries `x-haystash-manifest: <the client's version>`. The
  server compares it with the current version before it reads the body and answers
  `409 manifest_stale` if it is lower. Exception: a write carrying an operation id (§6.4.4) is
  first looked up as a possible replay, and refused only if it is not one.
- **Read:** for every manifest column, a non-null value is opened. A value that is not a cell
  is an error for that row, never returned as data.
- **Nothing opened is ever sent.** No value the device has opened may appear in a request the
  client builds on its own (settling, refreshing, retrying). A filter or an order on any
  manifest column, whatever its state, is refused before a request is built.
- **Freshness:** every `/v1` response carries `x-haystash-manifest: <version>`. If it is higher
  than the client's, the client fetches and checks the new manifest before using the response.
  A write rejected with `409 manifest_stale` is retried once after a refresh.
- **Known limit:** a write already in flight at the moment a column is locked can reach the
  server readable. It is refused and never stored.

## 4. Postgres

### 4.1 Roles

Created at startup if missing: this project's two API roles, `hs_user_<id>` and
`hs_anon_<id>`, where `<id>` is the 16 characters of the project id in lower case; both
`NOLOGIN`, with `USAGE` on schema `public` and nothing on schema `haystash`. The rest of this
document calls them `hs_user` and `hs_anon`. The server's own role is the owner. Roles are
shared by a whole Postgres cluster, so the names carry the project id: two projects on one
cluster never share an API role.

At startup the server also MUST:

- `REVOKE CONNECT, TEMPORARY ON DATABASE <this one> FROM PUBLIC`, so no other role on the
  cluster can connect to it unless the operator grants that;
- refuse to start when any role other than its own is a member of its API roles (the message
  names the role);
- take a Postgres advisory lock for the project on a connection it keeps, and refuse to start
  when another server already holds it: one server per database, enforced;
- move a database from the earlier shared names (`hs_user`, `hs_anon`) to its own roles:
  policies and grants are rebuilt for every managed table and the old roles lose their grants
  here.

On Postgres 15 a role with `CREATEROLE` can alter any non-superuser role on the cluster,
including this server's; the docs say not to share a Postgres 15 cluster with another such
role. From Postgres 16 this is no longer so.

A request runs in one transaction:

| Caller | Setup |
|---|---|
| Signed-in user | `SET LOCAL ROLE hs_user; SELECT set_config('hs.uid', $uid, true)` |
| No credentials | `SET LOCAL ROLE hs_anon` |
| Service key | owner role, no `SET ROLE` (row-level security does not apply to the owner) |

`statement_timeout` is 10 s for `hs_user`, 3 s for `hs_anon` and 60 s for requests made with
the service key. At start the server also revokes `CREATE` on schema `public` from `PUBLIC`. The server's role must be
able to `SET ROLE` to both; on Postgres 16 and later that needs `GRANT … WITH SET TRUE`, which
the server issues itself. The server MUST work when its role is an ordinary database owner
with `CREATEROLE`, not a superuser.

### 4.2 Metadata (schema `haystash`)

```sql
meta(key text primary key, value jsonb not null)            -- 'project_id' ("p_" + 16 random base32 chars), 'schema_version'
tables(name text primary key, access text not null)         -- 'private' | 'owner' | 'public_read'
```

Which columns are locked is not stored here: the manifest in the Key Gate is the only list
(§3). Offline tables keep their own state in schema `haystash_sync` (§6.4.2).

A table in `public` with no row in `haystash.tables` is `private`.

### 4.3 Access modes

| Mode | Grants | Policies |
|---|---|---|
| `private` (default) | none to `hs_user` or `hs_anon` | row-level security enabled, no policies |
| `owner` | all four verbs to `hs_user` | one policy for all verbs: `owner = current_setting('hs.uid', true)` as both `USING` and `WITH CHECK` |
| `public_read` | `SELECT` to `hs_anon` and `hs_user`; write verbs to `hs_user` | `SELECT` policy `true` for both roles; write policies as in `owner` |

`owner` and `public_read` require a column `owner text not null`. Its default is set to
`current_setting('hs.uid', true)`. Changing a mode drops the server's policies and grants for
that table and recreates them, in one transaction. Row-level security is enabled on every table
that has a row in `haystash.tables` or a locked column; the server changes no other table. A
request from a user or anonymous caller for a table whose row-level security is off is refused,
whatever its mode says. For `hs_user` the owner rule is also installed as a restrictive policy,
so a policy a developer adds by hand cannot widen access to other users' rows. A table with a locked column MUST be
`private` or `owner`.

A user MUST NOT be able to read or change another user's rows through the API or by assuming
`hs_user` directly (L3).

### 4.4 Locked columns in SQL

A locked column has SQL type `text`, is always nullable, and has a constraint named
`hs_lock_<column>`: `CHECK (<column> IS NULL OR <column> ~ CHECK_LOCKED)`, or `CHECK_LOCKING`
while `locking`. The original type is kept in the manifest as `type`, always one of the ten
names in §6.3 (`text integer bigint numeric boolean timestamptz date jsonb uuid double
precision`). The server maps Postgres's own spellings to them: `character varying`,
`character` and `citext` → `text`; `smallint` → `integer`; `real` → `double precision`;
`numeric(p,s)` → `numeric`; `json` → `jsonb`; `timestamp with time zone` → `timestamptz`. A
column of any other type cannot be locked (a §5 blocker: "convert it to a supported type
first"). The server records the original logical type as the SQL `COMMENT` on the
`hs_lock_` constraint, so an interrupted lock can be finished at startup (§5); every lock
constraint is created through one function that does both.

**A missing constraint is shown and stops schema changes.** Someone with direct access to
Postgres can drop an `hs_lock_` constraint. The manifest still lists the column, so the server
goes on refusing readable writes through the API, and it MUST also: build the access policies
from the columns the manifest lists as well as from the constraints it finds; report it
(`lock.constraint_ok: false` on the column and `policies_intact: false` on the table, §6.3);
and refuse every schema change on that table with `409 manifest_mismatch` until the constraint
is back (`POST /admin/tables/{t}/policies/repair` puts it back when every value in the column
is a cell or null, and otherwise says how many are not). When reconciling, the server adds to
the manifest only `hs_lock_` constraints on tables it manages (a row in `haystash.tables`); one
on any other table is logged and left alone.

The constraint is the last line of defence, not the first: the server checks every value bound
for a locked column itself and refuses a bad one before any SQL runs, for every caller, so that
a rejected plaintext value never reaches Postgres or its logs.

For `hs_user` the `owner` policy's `WITH CHECK` additionally requires every locked column of
the table to be `NULL` or match `CHECK_LOCKED`, so a user can never store a Waiting cell or
plaintext, even while the column is `locking`.

Postgres MUST reject plaintext in a `locked` column for every role, including the owner role
(L2). A locked column or its table cannot be renamed, and a locked column cannot be unlocked;
the admin API refuses both. Dropping one is allowed and retires its name (§3).

`hs.uid` is set by the server and nothing else can assume `hs_user`, which has no login. The
policies are not a defence against someone who can already run arbitrary SQL.

## 5. Locking a column

`POST /admin/tables/{t}/columns/{c}/lock` with `{"dry_run": true}` returns a report and changes
nothing:

```jsonc
{
  "table": "notes", "column": "body", "type": "text",
  "rows_total": 1200, "rows_null": 40,
  "rows_sealable_now": 1100,      // owner has keys
  "rows_waiting": 60, "owners_waiting": 7,   // owner exists but has not signed in since import
  "rows_owner_deleted": 2,        // owner's account was deleted: these values are removed
  "rows_owner_without_keys": 0,   // owner's account is active but has no keys on record (an anomaly: left alone and logged)
  "blockers": [ { "code": "rows_without_owner", "count": 3, "detail": "…" } ]
}
```

Blockers: no single-column primary key; no `owner` column; access mode is `public_read`; rows
whose `owner` is null or matches no user or imported user; the column is the primary key, the
`owner` column, or already locked; the column has an index, default, foreign key or generated
expression, or something else depends on it (drop it first); the column's type has no logical
type (§4.4); a value cannot be written as JSON without changing it (`NaN` or an infinity in
`numeric` or `double precision`, a `jsonb` number too large to keep exactly) or is larger than
1 MiB; the column's name is too long for its constraint name.

Without `dry_run`, and only when there are no blockers:

1. In one transaction, with the table locked `ACCESS EXCLUSIVE`: drop `NOT NULL` from the
   column, change its type to `text`, converting each non-null value to a Waiting cell
   (`'hs0.' || <json>`, with `bigint` and `numeric` as JSON strings and a JSON `null` in a
   `jsonb` column as SQL `NULL`, §2.2), add the `CHECK_LOCKING` constraint and rebuild the
   table's policies (§4.4).
2. Ask the Key Gate to advance the manifest with the column as `locking`. If the process stops
   between the two steps, startup repairs it: any `hs_lock_` constraint without a manifest
   entry is advanced then.

Then the **sealer** runs. For each distinct owner with Waiting cells:

- an account that has keys (active or suspended): replace each Waiting cell with
  `seal_for(owner key, …)`;
- a deleted account: set the cell to `NULL`;
- an imported account not yet claimed: leave it.

It works in batches of at most 500 rows per transaction, and every replacement is conditional:
`UPDATE … SET c = $new WHERE pk = $pk AND owner = $owner AND c = $old` (the server compares
a hash of the old cell, so the readable value is not sent back to Postgres), so a newer value
written by the user is never overwritten. The sealer runs right after a lock starts, every 60
seconds while any column is `locking`, and for a user whom an earlier pass left waiting (no
keys yet), at the start of that user's next `/v1` request once they have keys.

When a `locking` column has no Waiting cells left, the server, in one transaction holding an
`ACCESS EXCLUSIVE` lock on the table, checks again and swaps the constraint to `CHECK_LOCKED`,
then advances the manifest to `locked`. After this, for every user who had keys, the database
holds no plaintext for that column (L4).

A column added to an empty table, or created with `locked: true`, goes straight to `locked`.

`POST /admin/tables/{t}/columns/{c}/purge` with `{"confirm": "<table>.<column>"}` first runs a
sealer pass on the column, so every value whose owner has keys is sealed, then sets the
Waiting cells that are left (owners who never signed in) to `NULL`, which completes the lock. `POST /admin/tables/{t}/scrub` runs `VACUUM FULL` on the table, removing old row
versions that still hold plaintext from the table file. Backups and write-ahead logs are
outside the server's reach; the console and docs say so. A row version that another open
transaction can still see survives a scrub, so it may need to be run again.

Planner statistics are a copy too: when a lock starts, the column's statistics target is set
to 0 in the same `ALTER`, so Postgres keeps no sample values of it, and scrub is
`VACUUM (FULL, ANALYZE)`. A purge sets to `NULL` only the cells of the owners it looked up and
decided to remove; a user who gets keys while a purge runs keeps their values.

## 6. HTTP API

JSON in and out. Errors are `{"error": "<code>", "message": "<sentence>"}` with a fitting
status. Identifiers are validated against the catalog and always quoted; values are always
bound parameters. Request bodies are limited to 8 MiB.

Limits, so one caller cannot stall the rest: at most 50 filters per request and 500 values in
an `in` list (`400 too_many_filters`); a response larger than 32 MiB is refused
(`400 response_too_large`, "select fewer rows or columns"); a request that waits more than 5 s
for a database connection gets `503 busy`; `/v1` allows 50 requests per second per client
address with a burst of 100, and at most 8 `/v1` requests in flight at once per client address
(both `429 rate_limited`). `/v1` uses a pool of 16 database connections; the admin API and the
sealer have 4 of their own, so a busy data API cannot stall them. A table given `owner` or
`public_read` access gets an index on its `owner` column (`hs_owner_<table>`, skipped when
one already leads with `owner`). The index is built in the background without blocking the
table; a schema change run by hand on that table during the build can be stopped by Postgres
with `deadlock detected`, and running it again is the answer.

A unique, primary-key or foreign-key violation answers a signed-in or anonymous caller with
`409 conflict` and a sentence that names neither the constraint nor the value (the service key
and the admin API keep the detailed form). A signed-in caller cannot change a row's primary
key (`400 immutable_column`). Such constraints still tell a caller that some row, possibly
another user's, holds a value; the docs say so and recommend uniqueness per owner.

### 6.1 Callers

| Credential | Header | Caller |
|---|---|---|
| Session | `authorization: Bearer <gate session>` | a signed-in user; suspended and deleted users are refused |
| Service key | `apikey: <key>` | the developer's backend. Format `hsk_<43 base64url chars>`; only its SHA-256 is stored. Created at first start and printed once. |
| Admin token | `x-admin-token: <token>` | the console and CLI. The same token the Key Gate uses. |
| None | | anonymous; reaches only `public_read` tables |

### 6.2 Data API

`GET /v1/manifest` → `{"project": "p_…", "gate_key": "<b64>", "claim": <Claim>}`, read from
the Key Gate. No credentials needed. `claim` is `null` until the first column is locked.

`GET /v1/schema` → the tables the caller can reach:
`{"tables": {"notes": {"access": "owner", "pk": "id", "columns": [{"name": "body", "type": "text", "nullable": true, "locked": "locked"}]}}}`
(`locked` is `null`, `"locking"` or `"locked"`; `type` is the logical type). Each table also has
`"offline": true|false` (§6.4); columns starting `_hs_` are never listed.

`GET /v1/rows/{table}`. Query parameters:

| Parameter | Form |
|---|---|
| `select` | `*` (default) or a comma-separated column list |
| a column name | `<op>.<value>` with `op` in `eq neq gt gte lt lte like ilike`; `in.(a,b,c)`; `is.null`; `not.is.null`. Repeatable. |
| `order` | `col.asc` or `col.desc`, comma-separated |
| `limit` | default 100; a larger value than 1000 is lowered to 1000 |
| `offset` | default 0 |

Returns `{"rows": [...]}`. Filtering or ordering on a locked column is `400 locked_column`.

`POST /v1/rows/{table}`: a row object or an array of up to 1000. Returns `201 {"rows": [...]}`.

`PATCH /v1/rows/{table}?<filters>`: an object of columns to set. `DELETE` likewise. Both need
at least one filter and return `{"rows": [...]}` (the rows affected).

Writes to locked columns: a value MUST be `null` or a Device cell from a session caller; the
server answers `409 manifest_stale` otherwise, before running the write (after only the replay
lookup of a write carrying an operation id, §6.4.4). A service-key caller may write only `null` to a
locked column (`403 locked_column`). The `owner` column cannot be changed by a session caller.

`POST /v1/auth/ticket` (service key only): §7 item 17.

`POST /v1/settle/{table}`: `[{"pk": <value>, "set": {"<column>": {"cell": "<Device cell>", "was": "<cell_digest of the cell opened>"}}}]`,
session callers only. For each entry the server updates the row only if it belongs to the
caller, and each column only if its stored cell is Sealed, Offline or Waiting and its
`cell_digest` equals `was` (§2.5). Returns `{"settled": <rows changed>}`. A column given as a
bare string (the shape before compare-and-swap) is `400 invalid_cell`. `core::locked::open_row`
returns the `set` objects in this shape, so the client posts them as they are.

### 6.3 Admin API

All need the admin token. Allowed column types: `text integer bigint numeric boolean
timestamptz date jsonb uuid double precision`.

| Route | Purpose |
|---|---|
| `GET /admin/overview` | project id, Postgres version, counts of tables, locked and locking columns, Waiting cells, users, imported users not yet claimed, current manifest version |
| `GET /admin/tables` | every table in `public`: name, access, primary key, exact row count, columns (name, type, nullable, default, `lock`: `null` or `{state, since, waiting_rows, sealed_rows, device_rows, constraint_ok}`) |
| `POST /admin/tables` | `{name, access?, columns: [{name, type, nullable?, locked?}], bare?}`. Unless `bare`, adds `id uuid primary key default gen_random_uuid()`, `owner text not null`, `created_at timestamptz not null default now()`. With `bare`, columns may also carry `primary_key: true`. |
| `GET /admin/tables/{t}` | one table, same shape |
| `DELETE /admin/tables/{t}` | body `{"confirm": "<name>"}`. Locked columns become `dropped` in the manifest and the table name is retired. |
| `POST /admin/tables/{t}/columns`, `DELETE /admin/tables/{t}/columns/{c}` | add or drop a column. Dropping a locked column needs `{"confirm": "<table>.<column>"}` and retires the name. A retired name is refused with `409 name_retired`. |
| `PUT /admin/tables/{t}/access` | `{"access": …}` |
| `PATCH /admin/tables/{t}` | `{"offline": true \| false}`: offline tables (§6.4.1) |
| `POST /admin/tables/{t}/columns/{c}/lock`, `…/purge`, `POST /admin/tables/{t}/scrub` | §5 |
| `GET /admin/tables/{t}/rows?limit&offset` | rows exactly as stored (`limit` ≤ 200), plus `total` |
| `POST /admin/tables/{t}/rows` | bulk insert (array, up to 5000) as the owner role, for imports. Locked columns accept only `null`. Query options: `on_conflict=skip` leaves rows whose primary key already exists. On a table with an `owner` column, a row whose `owner` is not a user or imported user in the Key Gate is refused by default (`400 unknown_owner` with `{count, examples}` (up to five owner values), nothing inserted), because such a row later blocks every lock on the table; `unknown_owners=skip` leaves those rows out and `unknown_owners=allow` inserts them anyway. Returns `201 {inserted, existing, unknown_owner}`. A JSON `null` is always stored as SQL `NULL`, also in a `jsonb` column. |
| `POST /admin/import/users` | `[{id, email, name?, password_hash}]` → `{imported, skipped: [{email, reason}]}` (§7) |
| `GET /admin/keys`, `POST /admin/keys/rotate` | service key suffix and creation time; rotation returns the new key once |
| `GET /admin/manifest` | the current claim and its version |
| `POST /admin/manifest/skip` | `{"by": n, "confirm": "skip"}` → `{manifest_version}`. For use after restoring a backup (§3). Logged as high-risk. `400 invalid_skip` outside 1 to 1,000,000; `409 no_manifest` before the first lock. |
| `GET /admin/whoami` | `{project}`. Does no counting: the cheap way to check a token. |
| `POST /admin/tables/{t}/policies/repair` | installs the table's access rules again for its recorded mode and returns the `Table`. The explicit form of what setting the access mode again does. |

Response shapes (the console relies on these names):

- `GET /admin/overview` → `{project, postgres, tables, locked_columns, locking_columns, waiting_cells, users, imported_unclaimed, manifest_version, offline_tables, sync_lag}` (§6.4.2)
- `GET /admin/tables` → `{tables: [Table]}`; `GET /admin/tables/{t}` → `Table`, where
  `Table = {name, access, pk, row_count, policies_intact, offline, offline_building, columns: [{name, type, nullable, default, lock}]}`
  (`lock` also counts `offline_rows`, the Offline cells).
  `policies_intact` is `false` when the table's access policies no longer match what the server
  installed, when a locked column's constraint is missing (`constraint_ok: false`), or when a
  locked column has been made the primary key; `POST …/policies/repair` is the way back.
  `row_count`, the three row counts in `lock`, and the overview's `waiting_cells` are `null`
  when counting took longer than 10 s. `pk` is `null` when there is no single-column primary key; `type` is the logical type, or
  the Postgres spelling when there is none; `default` is the SQL text or `null`.
- Blocker `detail` sentences agree in number ("1 row has", "2 rows have").
- Lock report blockers are `{code, count, detail}` with `code` one of `no_primary_key`,
  `no_owner_column`, `access_public_read`, `rows_without_owner`, `column_is_primary_key`,
  `column_is_owner`, `already_locked`, `column_has_index`, `column_has_default`,
  `column_has_foreign_key`, `column_is_generated`, `unsupported_type`, `column_has_dependents`,
  `unrepresentable_values`, `value_too_large`, `column_name_too_long`. A lock request that is
  blocked answers `409 lock_blocked` with `{blockers, report}`.
- A lock that starts → `{state: "locking" | "locked", manifest_version}`.
  `POST …/purge` → `{sealed, purged, state, manifest_version}`, or `409 purge_incomplete` when
  values of active users who have no keys on record remain (they are never removed silently).
  With `{"dry_run": true}` (no `confirm` needed) nothing changes and the answer is
  `{to_seal, to_remove, kept_for_active_users}`: values that would be sealed first, values that
  would then be removed, and values that would make the purge answer `purge_incomplete`.
  `POST …/scrub` → `{scrubbed: true}`.
  Deleting a table or a locked column also returns `manifest_version`.
- `GET /admin/tables/{t}/rows` → `{rows, total}`
- `GET /admin/keys` → `{suffix, created}`; `POST /admin/keys/rotate` → `{key, created}`
- `GET /admin/manifest` → `{version, claim, manifest}` (`claim` is the signed claim as devices
  receive it, `null` before the first lock; `manifest` is its body, verified and decoded, for
  display)
- Error codes for bad input are `invalid_name`, `invalid_type`, `invalid_access`,
  `confirm_required`; an unknown table or column is `404 not_found`. Ten wrong admin tokens
  from one address make further wrong tokens from that address answer `429 rate_limited` for
  2 s. The correct token is always accepted, so someone guessing from a shared address cannot
  lock the admin out; the token's length (192 random bits when the server generates it),
  not this limit, is what protects it.

The Key Gate's own admin routes stay under `/gate/admin/*`.

### 6.4 Offline tables

> **Frozen (decided 2026-12-09).** Offline tables work and are tested. No new features until
> a user needs them; only fixes are accepted.

An `owner` table can be made **offline**: a device keeps the user's rows locally, writes while
offline, and syncs later. Row-level security stays the only access rule: the change feed runs
as `hs_user` with `hs.uid` set, exactly like `GET /v1/rows`. Design and reasons:
the design notes (its last section wins).

#### 6.4.1 Turning it on and off

`PATCH /admin/tables/{t}` with `{"offline": true}` or `{"offline": false}` → the `Table`
(§6.3). `Table` gains `offline` (`true` only once everything below is in place, the index
included) and `offline_building` (`true` while the index is still being built). `GET
/v1/schema` gives each table `"offline": true|false`, with the same meaning.

Turning it on is refused when:

| Status and code | When |
|---|---|
| `400 offline_needs_owner` | the access mode is not `owner` |
| `400 offline_needs_pk` | the primary key is not one column of type `uuid`, or is a manifest column |
| `400 offline_reserved_name` | the table is named `stream` (taken by `/v1/changes/stream`) |
| `400 offline_partitioned` | the table is partitioned or is a partition (`CREATE INDEX CONCURRENTLY` cannot build the sync index on it) |
| `409 offline_reserved_columns` | the table already has a column whose name starts with `_hs_` (and is not an offline table being switched on again) |
| `409 manifest_mismatch` | a lock constraint is missing or altered (§4.4) |

In one transaction holding `ACCESS EXCLUSIVE` on the table, turning it on:

1. adds `_hs_xid xid8 NOT NULL DEFAULT '0'` (a constant default: no table rewrite);
2. creates the triggers below;
3. records the table in `haystash_sync.state` with a new **generation** and the cluster's
   `system_identifier`;
4. widens each locked column's constraint to also accept Offline cells (`CHECK_LOCKED_OFFLINE`
   or `CHECK_LOCKING_OFFLINE`, §2.4), added `NOT VALID` (a wider check cannot fail a row that
   passed the narrower one, so the rows are not all checked while `ACCESS EXCLUSIVE` is held;
   Postgres checks new writes at once), and rebuilds the policies the same way.

Then, outside the transaction, each `NOT VALID` lock constraint is validated (`ALTER TABLE …
VALIDATE CONSTRAINT`, which takes `SHARE UPDATE EXCLUSIVE` and lets reads and writes go on), and
the index `hs_sync_<table>` on `(owner, _hs_xid, <pk>)` is built `CONCURRENTLY` (named like
`hs_owner_`, §6), both bounded to 5 s of waiting and otherwise left to the background builder.
The wider form `NOT VALID` on an offline table counts as the server's constraint (§4.4); any other
`NOT VALID` lock constraint does not. `offline` is reported `true` only once the constraints are
validated, that index is valid and the column and the four triggers are present. Sending `{"offline": true}` to a table that is already offline
installs the triggers, constraints, policies and index again (a repair).

Triggers (functions in schema `haystash_sync`, each with `SET search_path = pg_catalog,
pg_temp`):

| Trigger | When | Does |
|---|---|---|
| `hs_sync_stamp` | `BEFORE INSERT OR UPDATE`, each row | `NEW._hs_xid := pg_current_xact_id()` |
| `hs_sync_deleted` | `AFTER DELETE`, each row | tombstone for `(OLD.owner, OLD.<pk>)` |
| `hs_sync_moved` | `AFTER UPDATE`, each row, when `owner` or the key changed | tombstone for `(OLD.owner, OLD.<pk>)` (the service key moved the row away from its owner) |
| `hs_sync_truncate` | `BEFORE TRUNCATE`, each statement | new generation for the table; its tombstones deleted |

The tombstone and truncate functions are `SECURITY DEFINER` (owned by the server's role), so
`hs_user` needs no write access to `haystash_sync`. A tombstone is upserted on `(tbl, owner, pk)`
with `xid = pg_current_xact_id()` and `deleted_at = now()`.

Turning it off drops the triggers, the index, `_hs_xid`, the table's tombstones and its
`haystash_sync.state` row, narrows the constraints (checking every row) and policies back, all in
one transaction. It is refused with `409 offline_cells_remain` (`{count, columns}`: the rows, and
the locked columns holding one) while any locked column of the table holds an Offline cell. Each
settles when a device of the row's owner next unlocks and syncs. To give those values up instead,
write `null` to them: the service key may (`PATCH /v1/rows/{t}?<pk>=eq.<key>` with `{"<column>":
null}`), or SQL (`UPDATE … SET <column> = NULL WHERE left(<column>, 6) = 'hs1.o.'`); the message
says both.

While a table is offline: `PUT /admin/tables/{t}/access` to anything but `owner` is `409
offline_on`. The generation changes (so every cursor on the table answers `410`) on turning it
on, on adding or dropping a column, on starting a lock on one of its columns, and on `TRUNCATE`.

**Reserved names.** A column whose name starts with `_hs_` is never returned by `select=*` or by
any write, never accepted in a query, a filter or a write (`400 unknown_column`), never shown in
`GET /v1/schema` or the admin `Table`, and refused as a new table or column name (`400
invalid_name`).

#### 6.4.2 Postgres objects (schema `haystash_sync`)

```sql
tombstones(tbl text, owner text, pk text, xid xid8, deleted_at timestamptz,
           PRIMARY KEY (tbl, owner, pk))          -- index (tbl, owner, xid, pk)
state(tbl text PRIMARY KEY, generation bigint, watermark xid8 DEFAULT '0',
      sid text)                                     -- server only; sid: system_identifier
applied(owner text, op text, fingerprint text, status int2, body text, at timestamptz,
        PRIMARY KEY (owner, op))
generation                                          -- sequence: generations never repeat
```

`hs_user` has `USAGE` on the schema, `SELECT` on `tombstones` and `SELECT, INSERT` on
`applied`; row-level security is on for both, with a permissive and a restrictive policy
`owner = nullif(current_setting('hs.uid', true), '')`. `hs_anon` has nothing; `state` and the
sequence are the server's alone.

Every server connection runs with `idle_in_transaction_session_timeout = 60s`, set with `SET`
once connected and again after each pool reset (not as a startup option, which PgBouncer
refuses). `GET
/admin/overview` adds `sync_lag: {xids, oldest_transaction_seconds}`: how far the oldest running
transaction holds the change feed back (`xids` = `xmax - xmin` of a fresh snapshot;
`oldest_transaction_seconds` = the oldest open transaction this role can see in
`pg_stat_activity`, or `null`). A long or idle transaction anywhere in the cluster delays sync
(it never loses rows).

#### 6.4.3 `GET /v1/changes/{table}?since=<cursor>&limit=<n>`

Session callers only (`401` without credentials, `403 session_required` for the service key).
A table that is not offline, or not reachable, is `404 not_found`. `limit` is the number of
items (rows plus deleted keys) per page: default 500, at most 1000 (a larger value is lowered),
`0` or not a number is `400 invalid_query`, as is any other parameter. A page also stops after
about 4 MiB of rows (it always holds at least one item when there is one).

```jsonc
{ "rows": [ { "id": "…", "owner": "…", "title": "…", "body": "hs1.k.1.…" } ],
  "deleted": [ "<pk>", … ],      // keys as text
  "cursor": "<opaque>",           // pass as since= next time
  "more": false,                  // true: call again at once with the new cursor
  "full": false }                 // true: these pages are a full sync (see below)
```

Rows are shaped like `GET /v1/rows` (`select=*`): locked columns as cells, `_hs_*` columns
removed. Apply `rows` first, then `deleted`.

How the server finds changes, in one `REPEATABLE READ` transaction as `hs_user` with `hs.uid`
set (row-level security filters both rows and tombstones):

1. `h = pg_snapshot_xmin(pg_current_snapshot())`: every transaction with an xid below `h` has
   finished, so no row can later appear with an `_hs_xid` below `h`.
2. A **range** `[lo, h)`: rows with `lo <= _hs_xid < h` in `(_hs_xid, pk)` order, then
   tombstones of this table with `lo <= xid < h` in `(xid, pk)` order, leaving out a tombstone
   whose key exists again as this user's row (`owner` tested explicitly, not only by row-level
   security) in the same snapshot.
3. A range is finished across as many pages as it takes (`more: true`), with the same `h`,
   before the next one starts at `lo = h`.

**Full sync.** Without `since` every row the user has is sent, in `(_hs_xid, pk)` order, and no
tombstones; every page says `full: true`. The range after it starts at the first page's `h`, so
anything written during the full sync arrives again (devices upsert). When the last page arrives (`more: false`) the device drops every
local row of the table it did not receive in this full sync, except rows with pending outbox
operations. A full sync interrupted part-way is started again without `since`.

**Cursor.** Opaque: base64url of an AEAD box sealed under a key derived from the server's own
secret (`gate.master.key`), with associated data binding it to the project, the user and the
table. It carries: the cluster's `system_identifier`, its timeline (on the primary, from the
name of the WAL file being written, which changes at promotion, not at the next checkpoint;
on a standby, `pg_control_checkpoint()`), the table's generation,
the phase (rows, tombstones or idle), the range `lo` and `h`, the position `(xid, pk)` inside
the phase, and whether it is a full sync. The server answers `410 resync_required` (and the
device starts a full sync) when:

- the cursor does not open (another user, another table, another server key, altered or
  garbage);
- the `system_identifier`, timeline or generation differ from the current ones (a restored or
  different database, a schema change, `TRUNCATE`, offline turned off and on);
- its `h` is above the current `pg_snapshot_xmax` (the database went back in time);
- its `lo` is below the table's **watermark** (tombstones it may still need were purged), except
  during a full sync, which needs no tombstones.

**Restores.** `haystash_sync.state` is ordinary data, so a logical dump restored into another
cluster brings back a generation and a watermark from that cluster's transaction counter. Before
each page, when the table's stored `sid` is not the current cluster's `system_identifier`, or its
watermark is above the current `pg_snapshot_xmax` (impossible in this cluster), the server gives
the table a new generation, sets its watermark to 0 and `sid` to the current cluster, and deletes
its tombstones: every device's next call answers `410` once and its full sync then goes on
normally. A state with no `sid` (written before it was recorded) only gets it recorded.

**Retention.** Tombstones are kept 30 days (`HAYSTASH_TOMBSTONE_DAYS`); the hourly maintenance
pass deletes older ones and raises the table's watermark above the newest xid it deleted. It
also deletes `applied` entries older than 30 days, tombstones and `applied` entries of deleted
accounts, and tombstones of tables that are no longer offline. Dropping a table or turning
offline off deletes its tombstones and state.

#### 6.4.4 Writes from an outbox

The data API (`POST`, `PATCH`, `DELETE /v1/rows/{table}`) is the only write path; every rule of
§6.2 applies. Additions:

- **Operation id.** A session caller may send `x-haystash-op: <id>` (1 to 64 characters from
  `A-Z a-z 0-9 _ -`; anything else is `400 invalid_op`; the service key may not send one, `400
  invalid_op`). In the same transaction as the write, the server records `(owner, op)` in
  `haystash_sync.applied` with a fingerprint of the request (method, table, query string, body)
  and its outcome. A request with an op id already recorded is not run again: it gets the
  recorded status with header `x-haystash-replayed: 1`, and the body `{"rows": []}` for a
  success (no copy of row data is kept) or the recorded error body (`row_gone`); if its
  fingerprint differs it is `409 op_reused`. Only successful outcomes and `row_gone` are
  recorded; a refused write rolls back, so its retry runs again and is refused again.
  Concurrent requests with one op id take turns. The recorded outcome is looked up before the
  manifest precondition (§3.2) and the value checks: a retry of an applied operation made
  against an older manifest gets its recorded answer, not `409 manifest_stale` (after which the
  device would rewrite it and get `409 op_reused`); one not recorded is then refused as usual.
- **`404 row_gone`.** On an offline table, a `PATCH` or `DELETE` carrying an op id that matches
  no row answers `404 row_gone` (recorded like any outcome). Without an op id, or on another
  table, it is `200 {"rows": []}` as before.
- **Offline cells.** A session caller may write an Offline cell (`hs1.o.…`) to a locked column
  of an offline table; the row is always the caller's own (the owner rule). On a table that is
  not offline it is `400 not_offline`; from the service key, `403 locked_column` as for any
  value but `null`.

What a device does with each answer:

| Answer | Device |
|---|---|
| 2xx | applied: apply the returned rows to the local base (none on a replay; the pull brings them), drop from the outbox |
| `404 row_gone` | drop, report, remove the row locally |
| network error, 5xx, `429`, `503 busy`, `409 busy`, `503 gate_unavailable` | keep, retry later |
| `409 manifest_stale` | refresh the manifest (§3.2, rewriting pending values of newly locked columns into cells), retry once |
| `401 unauthorized` (session ended), `403 account_not_active` | stop syncing, keep everything |
| any other 4xx (`400`, `403`, `409 conflict`, `409 op_reused`, …) | drop and report; drop the operations that depend on a refused insert |

After a write commits on an offline table, the server pings (§6.4.5) the open streams of the
owners of the rows written (a session caller: itself; the service key: each returned row's
`owner`) that follow that table. Writes not made through `/v1` (SQL, the sealer, the admin bulk
insert) send no ping; devices also poll.

#### 6.4.5 `GET /v1/changes/stream?tables=a,b`

Server-sent events over an ordinary `fetch` with the `Authorization` header (never a token in
the URL). Session callers only (`401`, `403 session_required`). `tables` lists 1 to 20 offline
tables the caller can reach; any other is `404 not_found`, an empty or missing list `400
invalid_query`. Answer `200`, `content-type: text/event-stream`, `cache-control: no-cache`.

```
event: ready
data: {}

event: changed
data: {"table":"notes"}

: keep-alive

event: closed
data: {"code":"account_not_active"}
```

- `ready` once, when the stream is registered: a write that commits after it is pinged.
- `changed` names a table only: no row, key or owner. On it, the device pulls that table.
- A comment line every 25 s keeps proxies from closing the connection.
- Every 60 s the server checks the session again as `/v1` does (§6.1); when it is no longer
  valid it sends `closed` with the code `/v1` would answer (`unauthorized`,
  `account_not_active`, …) and ends the stream. A stopping server sends `closed` with
  `server_stopping`.
- Limits: 2 open streams per session, 4 per client address, 1000 per server; beyond them
  `429 rate_limited`. Streams count against the per-address request rate but not against the
  8 `/v1` requests in flight, and hold no database connection while open.

Pings are in-process: one server per database (§4.1) makes every `/v1` write go through it.
A missed ping costs only latency: devices also pull every 45 s (with jitter), on focus and on
`online`.

## 7. Key Gate changes

**Storage.** The Key Gate's tables live in the project's own Postgres database, in schema
`hs_gate`, created at start (with `hs_gate.meta` holding `schema_version`). Access to the
schema and its tables is revoked from `PUBLIC`, and the API roles (§4.1) are never granted it:
only the server's own role reaches them. Every secret the gate holds there (device and recovery
key halves, wrapped shares) is encrypted under the master key, which stays in
`gate.master.key` in the data directory and never enters Postgres, so a dump of the database
alone opens nothing. `hs_gate.meta` holds the gate's public signing key (derived from the master
key); a start with another master key is refused. The gate's reads and writes take turns, one
at a time per server, as they did in SQLite; a wait for its turn or a connection longer than
10 s, or a statement longer than 15 s, answers 503 `gate_unavailable`. At start the gate refuses
a schema it does not own wholly (another owner of the schema or anything in it, or any right or
default privilege for another role) and the reserved names `public`, `haystash`,
`information_schema` and `pg_*`. A request to the gate with a NUL character in its path, query or a
JSON string answers 400 (Postgres text cannot hold one).

**Integrity against SQL access** (schema version 2). Keys derived from the master key with
HKDF: `gate-token-hash` (session tokens and tickets are stored as HMAC of their SHA-256),
`gate-invite-hash` (invite codes stored as HMAC), `gate-row-mac` and `gate-event-mac`. Column
`mac` of users (id, status, password, keys, entry; not email), devices, sessions, tickets,
policy and wraps (user, kind, ref) holds an HMAC over the row's fields; a row whose MAC does
not match is refused and logged as an integrity error. Events keep their public SHA-256 chain
and add an HMAC of (user, hash); the chain and the MACs are checked before `/events` signs a
head. Passwords (`users.pw`, `imports.pw`) are sealed under the master key, bound to the table
and id. The manifest has a rollback anchor outside Postgres (`ManifestAnchor`: the data
directory's `manifest.anchor`, or the host's store): it is written after each new version
before the caller is answered, and the gate refuses to start, or to serve or extend the
manifest, while the newest stored version is older than it, or the same version with another
claim. Not covered: deleted rows, an old copy of a whole row put back, the attempt counters,
and the pending and imports tables. (The `grants` and `mailbox` tables are left from the removed
sharing features; nothing reads or writes them.)

**Moving from `gate.db`.** A release before this one kept these tables in `gate.db` in the data
directory. At start, if `gate.db` is there, the server copies all of it into `hs_gate` in one
transaction (refused if `hs_gate` already holds data, or if the file's secrets do not open under
`gate.master.key`), checks the row counts, and renames the file `gate.db.migrated`. A failed move
changes nothing and stops the start. Sessions from before device-bound sessions end with the
move (their users sign in again). `gate.db.migrated` still holds the sealed secrets: keep it
with the backups or delete it.

1. **Imported users.** Table `imports(id, email unique, name, pw, created)`.
   `Gate::import_users` accepts an id (`[A-Za-z0-9_-]{1,64}`), an email and a password hash in
   bcrypt (`$2a$`, `$2b$`, `$2y$`) or Argon2 PHC form. It skips, with a reason, any row whose
   id or email (compared in lower case) is already a user or an import, or whose hash is not
   recognised.
2. **Failed attempts are counted per email, whether or not the email exists.** Table
   `attempts(email_hash, fails, locked_until)`. `/login` and claim attempts at `/signup` share
   it. A locked email answers 429 whether or not it belongs to anyone. Every path that checks
   a password does one hash verification, using a dummy hash when there is nothing to check
   against. Because an imported hash can cost more to verify than the gate's own, imports are
   capped (bcrypt cost at most 12; Argon2 at most 64 MiB and 4 passes) and every response that
   reports a failed or absent password check, including `claim_required`, is held until at
   least 500 ms after the request began. Successful ordinary sign-ins are not delayed.
3. **Sign-in for an imported email.** `POST /login` verifies the password against the imported
   hash. Success returns `{"claim_required": true}` and no session. Failure returns the same
   generic 401 as any other failed sign-in.
4. **Claim.** `POST /signup` for an imported email whose password verifies against the
   imported hash is a claim: it skips the minimum-length and invite checks and uses the
   imported id as the user id. The rest is ordinary signup: the device generates the root key,
   the password is re-hashed with Argon2. The import row is deleted when `/signup/complete`
   makes the account active, in that transaction. Until then the claim can be repeated: a
   repeat with the right password discards the unfinished account and starts again.
5. **A claim whose password does not verify is handled exactly as a signup for an email that
   already has an account**: the same checks in the same order with the same answers (400 for
   a short password, 403 on an invite-only instance, otherwise the existing 409).
6. **The manifest (§3).** Stored in `hs_gate.manifest`.
   `Gate::manifest() -> Option<Claim>` and
   `Gate::manifest_advance(project, changes: &[ManifestColumn]) -> Result<Claim, String>`,
   which applies `core::locked::advance`, signs the result and stores it, in one transaction.
7. **For the server:** `Gate::box_public(user) -> Option<Vec<u8>>` (accounts with keys that
   are not deleted), `Gate::account_state(id) -> AccountState` (`Active`, `Suspended`,
   `Pending`, `Imported`, `Deleted`, `Unknown`), and `GET /admin/imports` (count and the first
   200).
8. **Deletion guard.** A policy value `max_deletes_per_hour` (default 20). Admin deletion of
   users or imports beyond it answers 429 and logs a high-risk event. The admin API can set it
   only between 0 and `GateConfig::max_deletes_ceiling`, which is fixed at start (`haystash-db` sets it to 20), so
   a stolen admin token cannot lift its own limit. Every policy change is logged as high-risk.
9. **Deleting an import.** `DELETE /admin/imports/:id` wipes the stored hash and marks the
   import deleted: `account_state` then reports `Deleted`, and the id and email cannot be
   claimed or imported again.

An imported account MUST NOT be claimable without its password; guesses MUST be limited by the
same lockout as sign-in; and without the password an imported email MUST look like an unknown
email at `/login` and like an existing account at `/signup` (L7).

10. **A sign-up that loses a response can be finished.** Sign-up and claim take two requests.
    `/signup/complete` accepts an identical repeat (same device, same wraps) with the same
    answer, so a client that did not hear the answer can send it again. `/signup` for an email
    held by an unfinished (`pending`) ordinary sign-up starts over, replacing the unfinished
    row, when the password matches it or the unfinished row is more than 15 minutes old; a
    claim can already be repeated (item 4). A client that cannot confirm `/signup/complete`
    after retrying keeps the device's factors and gives the app the recovery code with an
    `unconfirmed` error; the person then signs in (the account was created) or signs up again
    (it was not).

11. **Sessions belong to devices.** A session records the device it was unlocked or enrolled
    on. Revoking a device (by its user or by an admin) ends that device's sessions at once, so
    its next request to the Key Gate or `/v1` answers 401. Other devices stay signed in.
    One session, one device: a session that already belongs to a device cannot unlock a
    different device or enrol a new one (`403`, nothing released); sign in again for that.
    The check and the release happen under one lock, so a revocation cannot land between
    them. Sessions that existed before a Key Gate gained this rule are ended when it upgrades.
12. **Error codes.** Besides the sentence in `error`, the Key Gate's error body carries a
    stable `code` where a client must tell cases apart: `email_taken` (sign-up),
    `device_revoked` and `device_incomplete` (unlock), `session_expired` (any call with a
    session that has ended). Other errors carry no code and are told apart by status.
13. **Listing users.** `GET /admin/users?q&limit&offset` (limit at most 500, default 500)
    returns `{users, total}`, where `total` counts every user matching `q`.
14. **An unfinished sign-up cannot be finished by a later sign-in.** `/login` refuses an
    account whose sign-up was never completed with the same answer as a wrong password, so
    only the session that `/signup` (or a restart of it, item 10) issued can complete it.
15. **Password checks are limited and their timing does not depend on load.** At most one
    password check per CPU core runs at a time; further checks wait in a queue of at most 8 per
    core, and a request that finds the queue full answers `429` whatever the email. One client
    address holds at most 2 places (running or queued) at a time; a third request from it
    answers the same `429` at once, so one address cannot fill the queue and keep everyone
    else from signing in. (Many addresses still can; that needs proof of work or an upstream
    filter, and the docs say so.) An
    unknown email, and a wrong guess at an ordinary account, are checked against a dummy hash
    of the same algorithm and cost as the costliest imported hash on record, or the Key Gate's
    own Argon2 dummy when that is costlier or there are no imports. The Key Gate measures how
    long the hashing itself takes (not waiting for a place or for its database); when the
    longest such time passes 80% of the floor it logs a warning and uses twice that time as
    the floor, never more than 2 s, until it restarts. The 500 ms floor of item 2 is counted from the
    moment a request's check starts, not from its arrival, so time spent queueing is the same
    for every kind of email. This is what keeps L7 true while someone is loading the server.
16. **Unfinished sign-ups do not pile up.** An account whose sign-up was never completed is
    removed after 24 hours with its device and sessions. One client address may start at most 100 sign-ups per hour
    (`429`; `HAYSTASH_SIGNUPS_PER_HOUR`, 1 to 100000, changes it: many people behind one
    shared address may need more). There is no email verification in this version; the docs say so.
17. **Sign-in by the app (tickets).** An app that has its own sign-in keeps it. The Key Gate
    then does not check a password; it accepts a **ticket** that the app's backend obtained
    for a user it has signed in itself. A ticket says who the user is and nothing more: it
    never releases or replaces a key. Devices, approval of a new device and the recovery code
    work exactly as with a password.
    - **Mint.** `POST /v1/auth/ticket` with the service key, body `{id, email?, name?}` →
      `201 {ticket, expires_in: 60}`. `id` is the app's own user id (`[A-Za-z0-9_-]{1,64}`)
      and is the Haystash user id (the value in `owner` columns). An id the Key Gate has never
      seen is recorded as a user who has no keys yet (exactly an imported user without a
      password: a known owner whose values wait). `400 invalid_id`; `403 user_suspended`;
      `409 user_deleted` for an id that was deleted (ids are not reused). A ticket is 256
      random bits, kept only as a SHA-256 hash, good for 60 seconds and for one use; at most
      5 unused tickets per user (the oldest is dropped). Any other caller gets
      `403 service_key_required`. The backend mints only for ids it assigned itself and only
      for the person its own session proves: ids the Key Gate made (`u_…`) and app ids share
      one namespace, so an id a user could choose must never be minted for.
    - **Email and name are for display only** (the console's user list). They are optional,
      are never used to sign in, and never make a mint fail. An account that has no password
      takes the email and name of each mint that gives them; if that email is held by another
      account without a password, that account loses it (the backend is the authority on its
      own users' emails); if it is held by an account with a password (it is that account's
      sign-in name), the mint leaves the email as it was. An account that has a password is
      never changed by a mint. An account with no email is stored under the reserved form
      `id:<user id>`, which is not a valid email, so nobody can sign up with it. A display
      email is never a lookup key: the directory finds only accounts that have a password.
      When an account without a password is deleted its email goes back to `id:<user id>`.
    - **Redeem.** `POST /gate/v1/ticket {ticket}`. Unknown, used or expired tickets all
      answer the same `401` (tickets are looked up by hash, so timing tells nothing);
      `403` for a suspended account; redemption is limited per client address. A ticket is
      consumed in the same step that reads it.
      - The account has keys → `{user_id, enrolled: true, session}`: an ordinary session that
        belongs to no device yet, as after `/login`. Then: unlock with the device's stored
        factors, or the new-device path (approval or recovery code).
      - The account has no keys yet (never signed in, imported, or an enrolment that was not
        finished) → `{user_id, enrolled: false, enroll}`: a one-time enrolment pass, good for
        5 minutes. No session exists for an account without keys.
    - **First device.** `POST /gate/v1/enroll {enroll, sign_pub, box_pub, entry, device:
      {name, key}}` → the answer of `/signup`; then `/signup/complete` as for any sign-up (the
      recovery code is made on the device and shown once). The device makes the root key. The
      directory entry names the account as `id:<user id>`. For an imported user this is the
      claim (item 4): the import row is consumed and its password hash, if any, discarded. An
      unfinished enrolment is started again by a fresh ticket; an ordinary password sign-up
      that is still in progress is never replaced this way (`409`).
    - **A session that belongs to no device** (after a ticket or after `/login`, before the
      device has unlocked or enrolled) cannot revoke a device:
      `403 device_required`. So neither a ticket nor a password alone can lock a user's
      devices out.
    - **Where a password was asked again** (a new recovery code): a fresh ticket for the same
      user is redeemed instead, and its session ended at once.
    - **Passwords.** An account made through tickets has no password; `/login` answers it
      exactly as an unknown email and records nothing against it. An account that has a
      password can also be signed in with a ticket. `HAYSTASH_PASSWORD_SIGNIN=off` turns
      `/signup` and `/login` off altogether (`403 password_signin_off`).
    - **Importing such users.** `POST /admin/import/users` accepts `{id, email?, name?}`
      without `password_hash` when the row carries `"external": true`.
    - **What the platform can and cannot do with this.** The backend can mint a ticket for
      any user, so it can act as any user for readable data (it already can, with the service
      key), enrol the first device of a user who has never signed in (that user then finds
      the account taken and cannot get in: visible, not silent), and start a request for
      approval that the real user would have to approve by typing a code. It cannot unlock a
      device's keys without that device, cannot open a recovery wrap without the code, and
      so cannot read anything a user's own device has locked. The docs state this.
18. **Passkeys: more ways to open an account's keys.** The recovery code is one sealed copy
    of the way into a user's keys (the recovery wrap). An account can hold more such copies,
    each opened by a different secret that only the user can produce. Table
    `wraps(id, user_id, kind, ref, name, wrap, secret, created, last_used)`, unique on
    `(user_id, kind, ref)`; `secret` is the gate's half, stored as the recovery secret is.
    A **passkey** wrap (`kind = 'passkey'`, `ref` = the WebAuthn credential id, base64url) is
    opened by the 32 bytes the passkey's PRF extension gives for a fixed salt, together with
    the gate's half: `Wrap::Passkey { prf, gate_secret, user, credential }` in `crates/core`,
    built as `Wrap::Recovery` is, under its own label, with the credential id in its context.
    The Key Gate never checks a WebAuthn signature: the passkey is a source of key material,
    not a sign-in, and a wrap is useless without the PRF output.
    - `GET /gate/v1/passkeys` (any live session of the account) →
      `{passkeys: [{id, name, created, last_used}]}`; `id` is the credential id.
    - `POST /gate/v1/wraps/new` (a session that belongs to a device) → `{gate_secret, ticket}`:
      a fresh half and the gate's sealed copy of it bound to this user, as `/recovery/new`.
    - `POST /gate/v1/passkeys {proof}` (a session that belongs to a device). `proof` is a claim
      of kind `wrap` signed by the user's key: `{user, kind: "passkey", ref, name, wrap,
      ticket, ts}`, fresh as a recovery replacement is. → `201 {id}`. `409 passkey_exists`
      for a credential already recorded; `400 too_many_passkeys` beyond 10 per account;
      `name` 1 to 80 bytes. Logged `passkey_added`.
    - `POST /gate/v1/passkeys/open {id}` (any live session of the account) →
      `{gate_secret, wrap}`; `404 no_such_passkey`. It counts against the account's
      recoveries per day with `/recover` and `/keeper/open`, sets `last_used`, and is logged
      `passkey_recovery_started` (risk medium).
    - `DELETE /gate/v1/passkeys/{id}` (a session that belongs to a device). Logged
      `passkey_removed`.
    - Deleting an account removes its wraps. `/me` adds `passkeys` (a count) and `keeper`
      (true when a Keeper wrap is set).
19. **A Keeper wrap (off unless `HAYSTASH_KEEPER=on`).** One more copy of the way into an
    account's keys (`kind = 'keeper'`, `ref = ''`, at most one per account), opened by a
    secret that a separate service, the Keeper (§13), gives to whoever proves the user's
    Google or Apple sign-in to it: `Wrap::Keeper { keeper_secret, gate_secret, user }`. With
    it a new device needs nothing from the user but that sign-in. This is a weaker promise
    than the rest of this document, and it is stated here in full. For an account that has a
    Keeper wrap, each of these can open the account's keys on their own:
    - whoever controls the person's Google or Apple account;
    - **the app's backend, if it acts dishonestly**: it runs the app's Google or Apple
      sign-in, so it can ask the issuer for a token with a nonce of its own choosing the next
      time the person signs in (or silently while they are signed in to the issuer), take
      `K` from the Keeper with it, and get the wrap and the gate's half with a ticket. What
      the nonce stops is narrower: a token that an honest app's page obtained is of no use to
      anyone who merely copies it (from the backend's logs, a database, the network);
    - whoever runs the Keeper, together with any way to get a session for the person (the
      service key, a stolen ticket), unless the Keeper is sealed (§13), and then whoever can
      change the program that runs sealed.
    One more consequence reaches every account of an app whose client is configured with a
    Keeper, including accounts that never set a Keeper wrap: a dishonest backend working with
    the server can answer a new device's `useKeeper` with a wrap it forged around keys of its
    own choosing (a new device has nothing to check the account's real keys against), and
    everything that device then writes is readable by them. A passkey or recovery-code wrap
    cannot be forged this way. An app that configures a Keeper accepts this for all its
    users.
    What it still protects against: a copy of the database or a backup, a database
    administrator, and a stolen service key on their own. The only trace of a Keeper
    recovery is the `keeper_recovery_started` event in the account's log. It exists per
    account, only where the app asked for it.
    - `GET /gate/v1/keeper` (any live session) → `{set}`.
    - `PUT /gate/v1/keeper {proof}` (a session that belongs to a device): a `wrap` claim with
      `kind: "keeper"`, `ref: ""`; replaces the one before. Logged `keeper_set`.
    - `POST /gate/v1/keeper/open` (any live session) → `{gate_secret, wrap}`;
      `404 keeper_not_set`; counted and logged as a recovery (`keeper_recovery_started`).
    - `DELETE /gate/v1/keeper` (a session that belongs to a device). Logged `keeper_removed`.
    - With the setting off every one of these answers `403 keeper_off`, and `/me` reports
      `keeper: false`.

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

const { data, error } = await db.auth.signUp({ email, password, name })
//  data: { user, recoveryCode }
const r = await db.auth.signIn({ email, password })
//  r.data: { status: 'signed_in', user, recoveryCode? }   recoveryCode is present the first time an imported user signs in
//       or { status: 'new_device', requestApproval(), recover(recoveryCode) }
await db.auth.signOut()
db.auth.user                       // { id, email } or null
db.auth.onChange(fn)
await db.auth.pendingDevices()     // data: devices waiting for approval
await db.auth.approveDevice(id, code)
await db.auth.newRecoveryCode(password)   // data: { recoveryCode }

const { data, error } = await db.from('notes').select('*').eq('archived', false).order('created_at', { ascending: false }).limit(20)
await db.from('notes').insert({ title: 'Monday', body: 'only I can read this' })
await db.from('notes').update({ body: '…' }).eq('id', id)
await db.from('notes').delete().eq('id', id)
```

- Every call that reaches the network, queries and `db.auth` methods alike (and `recover`,
  `requestApproval` and its `done`), resolves to `{ data, error }`; nothing throws for an API
  error. Only a programming mistake (a missing argument) throws. `createClient` itself rejects
  when the manifest is refused, since there is no client to return.
- One exception to "one of `data` and `error`": when an account was created or claimed on the
  server but the device could not save its factors, `signUp`/`signIn`/`newRecoveryCode` return
  the recovery code in `data` together with a `storage_failed` error, so the code can still be
  shown. The same holds for a sign-up or claim whose last step could not be confirmed
  (`unconfirmed`, §7 item 10): the code is returned, nobody is signed in, and the person signs
  in to continue. An error on a write that was already stored carries `stored: true`.
- Every request has a timeout (`timeoutMs`, default 30 s, at most 10 minutes), reported as a
  `network` error.
- **Order of auth calls.** `signUp`, `signIn`, `recover`, `requestApproval`, `resume` and
  `newRecoveryCode` run one at a time, in the order called. `signOut` takes effect at once:
  it clears the signed-in user and the stored session, and any auth call started before it
  ends as `cancelled` and signs nobody in (a recovery code the server already issued is still
  returned with it). `resume` does nothing when a user is already
  signed in. Signing in as another user signs the previous one out first. `error` is
  `{ code, message, status }`.
- Builder methods: `select insert update delete eq neq gt gte lt lte like ilike in is order
  limit range single maybeSingle`.
- `requestApproval()` resolves to `{ code, done }`: `code` is shown on the new device and
  typed on a signed-in one; `done` resolves to the user once approved.
- **Signing in with the app's own sign-in.**
  `db.auth.signInWithTicket({ userId, ticket })` takes the place of `signUp` and `signIn`
  (§7 item 17). `userId` is the app's id for the person it signed in; the client refuses
  (`wrong_user`) when the server names anyone else, and keeps this device's factors under that
  id, never under anything the server sends. It resolves like `signIn`:
  `{ data: { user, recoveryCode? } }` (`recoveryCode` is present the first time, when this
  device became the account's first) or
  `{ data: { status: 'new_device', requestApproval(), recover(code) } }`. `user` is
  `{ id, email: null }` (the app already knows its user's email). A device that holds factors
  for `userId` never enrols over them: an answer of `enrolled: false` is then refused, with one
  exception: a record the device itself marked unconfirmed (its first enrolment never heard
  the server's last answer) may be replaced, when every record it holds for that user carries
  that mark, and it holds fewer than three such records (so a server that keeps answering as if
  the last step failed cannot push a real record out of the five a device keeps; a marked
  record is never dropped for room). The mark is the device's own and is cleared when the
  record unlocks. Factors the
  device holds for the same user id under an email (an account that also has a password) are
  offered too. `userId` must match `[A-Za-z0-9_-]{1,64}`; `signUp` and `signIn` refuse an
  email that starts with `id:`. A ticket
  works once, so the client does not spend the session on factors the server already lists as
  revoked: it asks `/me` first and treats those as refused; if the unlock is refused all the
  same (`device_revoked`), the app asks its backend for a new ticket and calls again.
  `newRecoveryCode({ ticket })` for accounts without a password. A stored session resumes as
  usual, so a ticket is needed only when there is none; when the app signs a person out it
  calls `signOut()`. On the backend:
  `service.auth.createTicket({ id, email?, name? })` → `{ data: { ticket }, error }`.
- **Passkeys first, the recovery code second** (§7 item 18). A passkey takes the place of
  the recovery code for a person whose browser can do it: one fingerprint or face prompt when
  it is set up, one on a new device, nothing to write down.
  - `db.auth.passkeys.supported()` → `Promise<boolean>`: WebAuthn is there and the browser
    does not say the PRF extension is missing.
  - `db.auth.addPasskey({ name })` (signed in; call it from a click) →
    `{ data: { id }, error }`. It creates a passkey (discoverable, user verification
    required, PRF asked for, the account's known passkeys excluded; WebAuthn user id = the
    user id; user name = the email the person signed in with, or `name` for an account without
    one, so that the browser's passkey chooser tells two accounts of one person apart; display
    name = `name`), then asks that passkey once more for the
    PRF output for the fixed salt and seals the wrap with **that** answer, so what is stored
    is known to open with what a later sign-in will get. Errors: `passkey_unsupported` (no
    WebAuthn, or the passkey has no PRF), `passkey_cancelled`, `passkey_exists`,
    `not_signed_in`. Success means the server accepted the wrap; a server that lies about
    that, or drops it later, leaves the person without this way back (no worse than a server
    that deletes data), which is why an app keeps offering a second way. If a step after the
    passkey was made fails, the passkey stays on the device, unused.
  - No request goes to the server between the click and the browser's prompt (browsers
    refuse a prompt that does not follow a click closely): the credential ids to exclude or
    allow are the ones the client already holds from sign-in or its last listing, at most 10,
    each `[A-Za-z0-9_-]{1,1400}`; anything else the server lists is ignored.
  - `db.auth.listPasskeys()` → `{ data: [{ id, name, created, lastUsed }] }`;
    `db.auth.removePasskey(id)`.
  - A `new_device` result carries `hasPasskey` and `usePasskey()` beside `recover(code)` and
    `requestApproval()`; `usePasskey()` resolves like `recover`. Errors: `no_passkey`,
    `passkey_cancelled`, `passkey_failed` (the passkey answered but the wrap did not open).
  - The salt and the challenge come from Rust (the challenge is random and checked by nobody).
    The PRF output goes from the browser straight into Rust and is never stored, logged or
    sent. Credential ids the server lists only narrow which passkey the browser offers; a
    wrap opens only for the user and credential it was sealed for.
  - `createClient(url, { passkeys: { rpId, rpName } })` are optional (the browser's default
    relying party is the page's host; a passkey works only on that host). Every origin that
    may use the same `rpId` (sibling subdomains of a parent-domain `rpId`, related origins)
    can get the passkey's answer with one prompt: never share an `rpId` with an origin
    trusted less than the app. `{ credentials }`
    replaces `navigator.credentials` (for tests). Outside a browser every passkey call is
    `passkey_unsupported`.
  - First sign-in still returns `recoveryCode`. An app offers the passkey first and shows
    the code only when the passkey is unsupported or declined; a code that is never shown is
    simply never used. `newRecoveryCode` gives a new one later.
- **The Keeper** (§7 item 19, §13; only for apps that sign people in with Google or Apple and
  accept the weaker promise). `createClient(url, { keeper: { url } })`: the Keeper's address
  comes from the app's code, never from the server.
  - `db.auth.keeperNonce()` → `Promise<string>`: makes a one-time key in Rust and returns the
    nonce the app must pass to its Google or Apple sign-in, so the id token that comes back
    is good for this page only.
  - `db.auth.setKeeper({ idToken })` (signed in) stores the Keeper wrap;
    `db.auth.removeKeeper()` removes it.
  - A `new_device` result carries `hasKeeper` and `useKeeper({ idToken })`, which resolves
    like `recover`. After a free check that the account has a Keeper wrap (`GET /keeper`), the
    Keeper is asked first and the Key Gate's `/keeper/open` second, so a refused token spends
    none of the day's recoveries, and no token is sent when there is nothing to open. The one-time key is dropped after a success. Errors: `keeper_off`, `keeper_not_set`, `keeper_refused` (the Keeper did
    not accept the token), `keeper_failed`, `keeper_unconfigured`.
- **The approval code is made on the new device and half of it is a secret.** It is the
  80-bit code computed from the new device's own public keys, followed by 40 random bits the
  server never sees (six groups of four characters in all). The new device never shows a code
  the server sent, and refuses when the server's copy of the first part differs. The approving
  device checks the first part against the keys the server lists, then seals the user's root
  key with the secret part, the user id and the request id bound in. The new device opens only
  a root sealed with its own secret, and gives up on that request after one that is not (the
  person starts again). So a server can neither swap in a device of its own nor hand the new
  device a root key it knows.
- **A server's word alone never deletes a device's factors.** When the server says a device is
  revoked, or names another user for it, the client reports `new_device` but keeps the stored
  factors until the person has finished recovery or approval; only then are they replaced.
  Recovery stores the new factors under the email the person typed, never one the server sent. A sign-in answer that says the
  account must be claimed or signed up again is refused when the device already holds factors
  for that email. When the person explicitly signs up again with such an email, the new
  factors become current and every earlier record that differs in any way is kept aside (the
  five most recent); at sign-in the client uses whichever kept record belongs to the user id
  the sign-in names, so an account that still exists stays reachable from this device.
- Device factors are stored encrypted under a non-extractable WebCrypto key kept in IndexedDB
  (browser), or in the supplied `storage`.
- **Staying signed in.** With `persistSession: true` (the default in browsers; off elsewhere)
  the session token is kept in the same encrypted storage, and `createClient` resumes it: the
  device asks the Key Gate to unlock with its stored factors, with no password. The user's keys
  are never stored; a resumed session still needs the Key Gate, so signing the user out,
  suspending them or revoking the device from the server ends it. If the resume is refused the
  stored session is deleted and `db.auth.user` is `null`. `signOut` deletes it.
- `is(column, null)` sends `is.null`; `not(column, 'is', null)` sends `not.is.null` (the only
  `not` form in this version). `in` values containing `,` `(` `)` or `"` are refused by the
  client (`bad_filter`). `update` and `delete` without a filter are refused before any request.
- **When the session ends on the server** (signed out by an admin, suspended, device revoked,
  expired): the call that discovers it returns `unauthorized` (401), and the client signs
  itself out: `db.auth.user` becomes `null`, the stored session is deleted and `onChange(null)`
  fires once. Every source of this (Key Gate or `/v1`) gives the same code.
- **A revoked device** is not stuck: at the next `signIn` with the right password the client
  answers `new_device`, so the person can recover or be approved again. The stored factors are
  kept until that has finished (see "A server's word alone never deletes a device's factors").
- **Seeing what the server stores.** `select(...).includeStored()` adds `stored` to the result:
  the same rows, in the same order, exactly as the server sent them (cells unopened), from the
  same response. For showing users or developers what a breach would expose.
- `error.code` is one of a documented list (typed in `index.d.ts`, explained in the README);
  messages are for developers, not for showing to users. The default `deviceName` in a browser
  names the browser and system ("Chrome on Linux").
- A read that returns a value the device cannot open (not a cell, wrong key, damaged) fails as
  a whole with `bad_cell`; no partial rows are returned.
- `createServiceClient(url, serviceKey)` is the same builder for backends. Locked values come
  back as cell strings; `isLocked(value)` tests for one.
- Ships `index.d.ts`.

### 8.1 Offline tables (client)

> **Frozen (decided 2026-12-09).** Offline tables work and are tested. No new features until
> a user needs them; only fixes are accepted.

The device half of §6.4. Design and reasons:
the design notes (its last section wins). Strict
mode only: locked values open only with the root key from a normal unlock, held in memory
only; the Key Gate's `offline_grace_minutes` is ignored.

```js
const db = await createClient(url, { offline: { tables: ['notes'], store?, pollMs?, stream? } })
const notes = db.local('notes')        // not_offline unless listed and offline in GET /v1/schema
await notes.insert(row | rows)         // resolves at once to the row(s) as they now read
await notes.update(id, values)
await notes.delete(id)
await notes.select({ where, search, order, limit, offset })
const stop = notes.subscribe(rows => …, query)
db.sync.status                         // { online, syncing, pending, lastSynced, keysOpen, stopped, user }
db.sync.on('status' | 'change' | 'error', fn)
await db.sync.now()                    // { data: status, error }
await db.auth.signOut({ discardPending })
await db.close()
```

**Local copy.** A `LocalStore` adapter (`open(ns)` → `get`, `list` in key order, `write(ops)`
all or nothing, `wipe`): IndexedDB in browsers (`indexedDbLocalStore`, one object store keyed
`[ns, store, key]`), memory in Node (`memoryLocalStore`). `ns` is `<server URL>|<user id>`;
stores are `row:<table>` (key: the primary key as text), `outbox` (key: time, counter, tab) and
`meta` (`schema`, `box`, `cursor:<table>`, `locked:<table>`). Every value is a record sealed in
Rust by `core::local::local_seal` under the **device storage key**: a random 32-byte key per
server and user, made in Rust and kept in the client's `storage` (encrypted under the
non-extractable WebCrypto key in browsers) as `haystash-db/v1/<server>/local/<user>`. A record
is `0x01 ‖ iv ‖ AES-256-GCM(pad(json))` with additional data
`Transcript("haystash-local-rec:v1").str(project).str(user).str(store).str(key)`; `project` is
the server's URL (a project with nothing locked has no signed project id). A record that does
not open is dropped (a row: its table is pulled again; an outbox entry: reported with
`storage_unreadable`). A store whose key is missing is wiped before a new key is made, under the
Web Lock `haystash-db/local-key|<server>|<user>` with the key read again inside it (so two tabs
end with one key); pending writes it held are reported first as one `storage_key_lost` error. A
`storage` that keeps nothing across reloads (`memoryStorage`) with a store that does
(`store.persistent`, IndexedDB) is refused with a `TypeError`; with no `store` given such a
storage gets `memoryLocalStore`. One
transaction holds a local write and its outbox entry, and a pulled page and its cursor.
`navigator.storage.persist()` is asked for; a browser may still evict the copy (then it is
pulled again; pending writes are lost).

**What a record holds.** Rows as the server sent them (locked columns as cells). Outbox entries
`{ id, table, kind, pk, values, locked, tried }`: `values` has every locked value already a cell,
made when the write was: a Device cell while the keys are open, an Offline cell (§2.4) when they
are not, sealed to the box public key that Rust took from the user's own root at the last
unlock and stored as the `meta` record `box` (never a key from a server); `owner` in the cell
context is the local copy's user. No plaintext of a locked column is ever stored or queued.
Ordinary columns are stored as values, inside the sealed records.

**What the app reads.** The base (the server's rows) with the pending outbox applied in order on
top, every locked value opened in Rust (`openLocal`): while the keys are closed (an offline
start, signed out) a non-null locked value reads as `{ "locked": true }` and a value that is
not a cell is `bad_cell`. Opened values live in memory only and are opened again after each
unlock or lock. `where`, `search` and `order` run over that view, locked columns included once
open; strings compare by code unit, which may differ from Postgres collation.

**Writes.** `insert` makes a uuid primary key unless given; `update` and `delete` need a row the
view has (`not_found`); the key and `owner` cannot change (`immutable_column`); `_hs_` columns
are refused. Each write is one outbox entry with an operation id (`crypto.randomUUID()`).

**A round** (one at a time; push and pull never run together; only when signed in as the copy's
user, resuming the stored session first if there is one):

1. Fetch and check the manifest (§3.1). Every pending value of a column the manifest lists
   that is not a cell in its entry (`locked`) is rewritten into one (k, or o with the keys
   closed), whatever the device knew before; a value of a column listed `dropped` is taken out
   and reported (`column_dropped`), and the entry is still sent. For a column listed now but not
   at the last round (`locked:<table>`) the table's base and cursor are dropped so it is pulled
   again.
2. Fetch `GET /v1/schema` once per sign-in (primary keys, `offline`).
3. Push. Entries not yet sent that touch one row are coalesced first (an update into the insert
   or update before it, an insert and its delete into nothing); an entry is marked `tried` and
   stored before it is sent, and a tried entry is never merged. Each goes out with
   `x-haystash-op: <id>` and the answer is handled as in §6.4.4: applied (its rows become the
   base, after the same check as a pulled page; a replay, answered with no rows, reads the row
   by key from `GET /v1/rows` as it is now and stores that, never the write as sent, so it
   cannot roll back a newer row; if that read fails the entry stays and is replayed again),
   `row_gone` and other 4xx dropped and reported (with the
   entries that depend on a
   refused insert, code `depends_on_refused`), `manifest_stale` → step 1 and one retry, retry
   later on network errors, `5xx`, `429`, `busy`, `gate_unavailable` (the pull still runs),
   stop on `401` and `account_not_active`. A tried entry first sent more than 29 days ago (the
   server keeps operation ids 30) is dropped and reported as `op_expired`.
4. Pull each table from its cursor (§6.4.3), page by page; Rust checks every locked value of a
   page is a cell form (no `hs0.` waiting cell unless the column is `locking`) before the page
   is stored. A row that fails is not stored and is reported (`bad_cell`, with `table` and
   `pk`); the rest of the page and the cursor are. Settling opens rows one at a time: a row
   whose cells do not open is reported the same way and skipped.
   `410` starts a full sync; a full sync drops, after its last page only, base rows not
   received and with no pending entry, except rows a write of the same round returned: those
   may be above the sync's range (a pull lags writes by the oldest running transaction) and
   are read again by key instead. A full sync interrupted part-way starts again.

Rounds run at start, after a local write (50 ms later), on `online`, `focus` and a visible tab,
on a stream `ready` or `changed` event, after a failure (backoff from 2 s to 5 min), and every
`pollMs` (45 s by default) with ±20 % jitter. After each unlock every base row is opened again
and its Offline and Sealed cells settled (compare-and-swap, §2.5).

**Stream.** `GET /v1/changes/stream` with `fetch` and the `Authorization` header, read as
server-sent events by the tab that syncs, while signed in; reconnects with backoff (1 s to
5 min; 1 min after `429`). `closed` with `unauthorized` ends the session as a `401` does.

**Starting offline.** With the `offline` option the last manifest response accepted is kept in
`storage` (`haystash-db/v1/<server>/offline/manifest`). When `GET /v1/manifest` cannot be
reached, `createClient` applies the kept one (checked against the stored state as any other)
instead of rejecting, resumes nothing, and opens the local copy of the stored session's user
(`persistSession`) with the keys closed.

**Keep and wipe.** `signOut()` is refused with `pending_writes` while the outbox is not empty,
unless `{ discardPending: true }`; it then signs out at once and deletes the user's records, the
storage key and the outbox, and tells other tabs, which drop their keys and rows. A device the
Key Gate calls revoked (`device_revoked` at a resume, or a sign-in answered `new_device` with
the stored factors refused) has that user's local copy deleted. A `401` from `/v1` or the
stream, `account_not_active`, or signing in as another user keeps everything; syncing resumes
when the same user signs in again. A deleted account answers `account_not_active` and is kept
too (the device cannot tell it from a suspension).

**Tabs.** In browsers with Web Locks one tab per server and user holds the lock
`haystash-db/sync|<server>|<user>` and syncs; the others write to the shared store and hear
`BroadcastChannel` messages (`outbox`, `changed`, `synced`, `signout`, and `beat` after each
poll) to reload. A tab that becomes visible takes the lock over (`steal`) when it has heard
nothing for three poll intervals; the tab it was taken from stops syncing and streaming at once
and asks for the lock again. Without Web Locks (Node) every client syncs on its own.

**Subscriptions and errors.** Subscriptions are kept by table name: one made before a local copy
opens is told its rows once it does; a sign-out or a switch of user tells every subscriber `[]`,
then the new user's rows. `error` events fired before the app's first `error` listener (at
start) are kept (up to 100) and told to it. `{ "locked": true }` in a locked column is refused
on write (`invalid_value`); in an ordinary jsonb column it is data.

**Rust** (`crates/db-wasm`, `offline.rs`): `localOpen(user, storedKey?)`, `localClose`,
`localSeal(store, key, json)`, `localUnseal(store, key, bytes)`, `localBoxRecord()`,
`localUseBoxRecord(bytes)`, `localKeysOpen()`, `lockLocal(table, rows)`, `openLocal(table,
rows, settle)`, `manifestColumns(table)`, `manifestStates(table)`, `localCheck(table, rows)`
(the indexes of rows holding a value that is not a cell). `resume` answers `device_revoked` (in place of
`session_refused`) when the gate says the device is revoked.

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

Rules the importer follows:

- **Ids are text, written one way.** A MongoDB ObjectId becomes its 24-character lowercase hex
  string everywhere: in `id`, in an owner mapping, and in `import users --id`. A string that
  already holds 24 hex characters is lowercased the same way, so the two spellings of one id
  match.
- **`--skip-unknown-owners`** (row imports with an owner mapping): rows whose owner is not a
  user or an imported user in the Key Gate are left out and counted in the summary. Without
  it the server refuses the batch (§6.3) and the tool stops and says how many rows, with up to
  five example owners, and the ways forward: import the users first, pass this flag, or pass
  `--allow-unknown-owners` to import them anyway (the lock dry run later reports those rows as
  `rows_without_owner`).
  This is how an app moves only the rows of users who can hold keys, and keeps serving the
  others from its old database.
- **`import users` skips, and says why:** a row with an empty hash (an account that signs in
  some other way), a hash the Key Gate refuses (§7), an id or email already present. Running
  it again, or against a second source, never replaces an earlier import, so import the
  source whose passwords should win first.
- **`import users --where <sql>`** (Postgres source) **or `--filter <json>`** (MongoDB source)
  limits which accounts are read, for example to leave out erased accounts or accounts that
  use a second factor the Key Gate cannot check at claim time.
- **`import users --external`** imports accounts without password hashes, for apps that sign
  users in themselves (§7 item 17): every row is kept, and none needs a hash.
- A source database URL may also come from `HAYSTASH_SOURCE_URL` or `--source-url-file`, so a
  password need not appear in the process list; `--where` runs as a single statement; the tool
  never follows a redirect; names from a source are printed with control characters escaped.
- The summary printed at the end names every table or collection with rows read, written and
  skipped, and never prints a password hash.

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
| L3 | A user cannot read or change another user's rows through the API; as `hs_user` with one user's id set, another user's rows are invisible and unwritable | same |
| L4 | Locking a populated column leaves no plaintext for users with keys; Waiting cells only for imported users who have not signed in yet; sealed after they claim; a deleted user's are removed; every value of every allowed type round-trips exactly | same |
| L5 | A device refuses a manifest with a bad signature, another project, a lower version, a missing column or a missing pin | `crates/core` unit tests and `packages/db` tests |
| L6 | A cell does not open under another user, project, table or column; a modified cell does not open | `crates/core` property tests |
| L7 | An imported account cannot be claimed without its password; guesses are locked out; without the password it looks like an unknown email at sign-in and like an existing account at sign-up | `crates/gate` tests |
| L8 | A revoked device can no longer unlock; a suspended user is refused by `/v1` | `crates/db/tests/properties.rs` |
| L9 | The Key Gate never signs a manifest that drops a column, moves a state backwards or reuses a version, whatever Postgres contains | `crates/core` and `crates/gate` tests |
| O1 | A user's change feed never contains another user's rows or tombstones, also as `hs_user` directly | `crates/db/tests/offline.rs` |
| O2 | The cursor never misses a row, including one written by a transaction that commits after a later one | same |
| O3 | Deleted rows reach the device; a purged range answers `410` and a full sync converges | same (server half) |
| O9 | Pings carry no row data and reach only the rows' owners' streams | same |
| O10 | The server accepts an Offline cell only on an offline table, only from a session (the row's owner); it opens only with that owner's box key | same, and `crates/core` |
| O11 | Settling is compare-and-swap: a cell changed since it was read is not replaced | same |
| O12 | A cursor survives nothing it should not: tampering, another user or table, a generation change, a restore (another `system_identifier`) all answer `410` | same |
| O13 | A replayed operation is applied once and answered with its first outcome | same |

## 12. Conventions for builders

- Tests need Postgres: `scripts/pg-dev.sh start` prints a `DATABASE_URL` for a private
  cluster on port 54329. Never use any other Postgres or MongoDB instance on the machine.
- `cargo fmt --all --check` and `cargo clippy -p <crate> --all-targets -- -D warnings` pass
  for every crate touched.
- No new cryptographic dependencies outside `crates/core`, except `bcrypt` in `crates/gate`
  for verifying imported hashes.
- Secrets never appear in logs, error messages or test output.

## 13. The Keeper (optional; not sealed in this version)

> **Frozen (decided 2026-12-09).** The Keeper works and is tested, and stays off by default. No
> new features until a user needs it; only fixes are accepted.

A small separate service, `haystash-keeper` (`crates/keeper`), for §7 item 19. It holds one
master key and no other state. It is meant to run inside sealed hardware (an enclave) operated
apart from the database; **this version runs as an ordinary process, where its operator can
derive every secret it gives out**, and says so at every start. What sealing still needs is
listed at the end.

- `POST /v1/secret {id_token, key}` → `{sealed}`. `key` is a one-time box public key
  (base64). The id token must be signed by a configured issuer (RS256 or ES256 only, chosen
  by the issuer's published key, never by the token), name a configured audience, be
  unexpired (60 s leeway), carry a `sub`, and carry
  `nonce = base64url(SHA-256("haystash-keeper-nonce:v1" || key))`. So a token is good only
  for whoever made `key`: a copy of a token that an honest page obtained opens nothing (a
  backend that runs the sign-in itself can still obtain a token for its own key: §7 item
  19). The answer is
  `K = HMAC-SHA256(master, transcript("haystash-keeper:v1", issuer, app, sub))` sealed to
  `key` (`box_seal`, context `haystash-keeper-secret:v1`). Any token failure is the one
  answer `401 invalid_token`; `400 invalid_request`; `429` beyond 30 requests a minute per
  address; `503 issuer_unavailable` when the issuer's keys cannot be fetched.
- `GET /v1/info` → `{sealed: false, issuers}`; `GET /health`.
- Issuer keys are fetched over HTTPS from the issuer's `jwks_uri`, kept for an hour, and
  fetched again for an unknown key id at most once a minute.
- Settings: `KEEPER_PORT` (7500), `KEEPER_BIND` (127.0.0.1), `KEEPER_MASTER_KEY_FILE`
  (required, no default, so a start from the wrong folder cannot quietly make a new key; made
  at first start, mode 600), `KEEPER_ISSUERS` (JSON: `[{"app", "preset": "google" | "apple",
  "audiences": [...]}]` or `[{"app", "issuer", "jwks_uri", "audiences"}]`; required),
  `KEEPER_ORIGINS` (browser origins allowed to call it), `KEEPER_TRUST_PROXY` (`1`: take the
  client address from `x-forwarded-for`, as the database server's setting of that kind does).
- `app` (`[a-z0-9-]{1,32}`, required) names the app an entry belongs to, and `K` is derived
  from it, not from the audience the token names: an app's web, iPhone and Android client ids
  go in one entry's `audiences` and give one `K`, so a wrap set on one platform opens on
  another. `issuer` in the derivation is the entry's one canonical issuer string
  (`https://accounts.google.com` for the Google preset). Within one issuer an audience may
  appear in only one entry (else the Keeper refuses to start), and a token naming audiences
  of two entries is refused. The order of entries never changes `K`.
- `K` for an identity never changes. Setting the wrap again does not shut out a `K` that
  leaked; removing the wrap does.
- Signatures are checked with `ring`, which the workspace already builds for TLS; this is the
  one place outside `crates/core` that checks a signature (core has no RSA).
- Tokens, `K` and the master key never appear in logs or errors.
- **Not built, and needed before this may be called sealed:** an enclave image; the master
  key released only to that image by the cloud's key service on the strength of the
  enclave's attestation; TLS that ends inside the enclave (so the host cannot feed it false
  issuer keys); a published, reproducible build; and a check by the client, or by outside
  auditors, of the attestation.

