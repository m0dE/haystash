# haystash

The command-line tool for Haystash DB. It copies an existing Postgres or MongoDB database, and
its users (with their password hashes, or without them when your app signs users in itself),
into Haystash DB, and locks columns.

Locking a column means its values are encrypted on each user's device with keys the server
never holds. This tool is how you get your existing data there first: import the users, import
the tables with who owns each row, then lock the personal columns.

It never changes your source database: it only reads it.

## Install

Node 22 or later.

```sh
cd packages/cli && npm install
npm link            # optional: puts `haystash` on your PATH
```

Or run it in place: `node packages/cli/bin/haystash.js …`.

It connects only to the URLs you give it. It sends no telemetry and checks for no updates.

## Connecting

```sh
export HAYSTASH_URL=https://db.example.com
export HAYSTASH_ADMIN_TOKEN=…        # from <data dir>/admin.token on the server
```

`--url` and `--admin-token` work too, but a token given as a flag ends up in your shell
history, so the tool warns about it. It also warns when the URL is plain `http` to a machine
other than your own, because the token would cross the network unencrypted.

The tool never follows a redirect: a server that answers with one gets an error naming the
problem, and the token is not sent on to wherever the redirect points. Use the server's final
URL (for example `https://` rather than `http://`).

The admin token can do everything, so keep it out of scripts you share. The tool never prints
it, never prints a source password, and never prints a password hash. Names and values read
from a source database are printed with control characters written as `\uXXXX`, so a hostile
table or field name cannot send escape sequences to your terminal.

### Hosted projects

A project on the hosted service has no admin token you can see. Instead, create a CLI token
for the project in the dashboard and point the tool at the project's CLI route:

```sh
export HAYSTASH_URL=https://<site>/api/cli/<project ref>
export HAYSTASH_CLI_TOKEN=…          # shown once in the dashboard when you create it
```

The tool sends it in the `x-haystash-cli-token` header. Every command works the same as
against your own server. A CLI token only reaches that one project's admin API; revoke it in
the dashboard when you no longer need it. There is no `--cli-token` flag (it would land in
your shell history).

Set either `HAYSTASH_ADMIN_TOKEN` (or `--admin-token`) or `HAYSTASH_CLI_TOKEN`, not both: with
both set the tool stops before sending anything. The same rules as above apply: the CLI token
is never printed, and a redirect is an error, so the token is never sent on to another host.

### The source database

An import reads its source URL from, in this order: the argument (`import postgres <url>`,
`import mongodb <uri>`, `import users --from <url>`), the file named by `--source-url-file
<path>` (one line holding the URL), or `HAYSTASH_SOURCE_URL`. A password in an argument ends up
in your shell history and in the process list (`ps`), so the tool warns about it; prefer the
other two:

```sh
export HAYSTASH_SOURCE_URL='postgres://app:secret@db.internal:5432/app'
haystash import users --source accounts --id id --email email --hash password_hash
haystash import postgres --tables notes --owner notes=user_id
```

Giving both an argument and `--source-url-file` is refused.

## The six commands

Each example below was run for real against a local test server; host names, ports and database names are replaced with readable placeholders.
Every command also takes `--json` to print its result as JSON.

### `haystash status`

```
$ haystash status
Haystash DB at http://127.0.0.1:7400
  Connection:        http to this machine
  Project:           p_J066AZKSQ7NX1HQ3
  Postgres:          15.18
  Tables:            2
  Locked columns:    0 locked, 1 still locking (2 values waiting)
  Users:             0
  Imported users:    2 not signed in yet
  Manifest version:  1
```

`Connection` says whether the admin token travels over `https`, over `http` on this machine,
or over plain `http` to another host (then it crosses the network unencrypted). Counts the
server could not finish within 10 s are printed as "not counted".

### `haystash import users`

Run this first, so the rows you import next have owners the Key Gate knows.

```
$ haystash import users --from postgres://app@db.internal:5432/app --source accounts \
    --id id --email email --hash password_hash --name display_name --where "deleted_at IS NULL"
Users from postgres://db.internal:5432/app (accounts)
  Read: 3   Sent to the Key Gate: 2   Imported: 2
  Skipped:
    1  empty password hash: the account signs in another way and cannot be claimed with a password (use --external if your app signs users in itself)  e.g. cat@example.com
  Imported users get their keys when they first sign in with their old password.
```

- `--from` is a `postgres://` URL or a `mongodb://` URI (with `--db` or the database in the
  URI path), or leave it out and use `HAYSTASH_SOURCE_URL` or `--source-url-file` (see
  [The source database](#the-source-database)). `--source` is the table or collection.
- `--where <sql>` (Postgres) or `--filter <json>` (MongoDB, Extended JSON) limits which
  accounts are read, e.g. to leave out erased accounts or accounts with a second factor the
  Key Gate cannot check. The `--where` query runs in a read-only transaction and is sent as
  one statement (Postgres's extended protocol), so a condition such as
  `true); COMMIT; DELETE FROM accounts; --` is refused rather than run.
- Accepted hashes: bcrypt (`$2a$`, `$2b$`, `$2y$`, cost up to 12) and Argon2 (up to 64 MiB and
  4 passes). The Key Gate checks this, not the tool.
- Skipped, with the reason, grouped and counted: an empty hash (an account that signs in with
  Google, Discord, a passkey…), a hash the Key Gate does not accept, an id or email already
  there. Running it again, or from a second source, never replaces an earlier import, so import
  the source whose passwords should win first.
- Users are sent 1000 at a time.

When an imported user first signs in with their old password, their account is claimed: they
get keys and a recovery code, keeping their old id.

#### `--external`: your app signs its users in itself

If your app keeps its own sign-in (Google, Discord, or passwords it checks itself) and signs
people in to Haystash with one-time tickets from its backend, no password hash needs to leave
your old system. Import the accounts with `--external`:

```
$ haystash import users --from postgres://app@db.internal:5432/app --source accounts \
    --id id --email email --name display_name --external
```

(This example has not been run against a server yet, so no output is shown: the server's side
of `external` rows was still being built when it was written.)

- Each row is sent as `{id, email, name, external: true}`. No hash is read. `--hash` is
  refused together with `--external`: choose one.
- `--email` and `--name` are optional, and a row without an email is kept. The email and name
  are only shown in the console's user list; nobody signs in with them.
- A row without an id is still skipped.
- `--dry-run`, `--where` and `--filter` work as above.
- When such a user is first signed in through your app, their device gets their keys and they
  are shown a recovery code. See `docs/db/README.md`, "Your app keeps its own sign-in".

Without `--external`, a row with an empty hash is skipped, and the reason says to use
`--external` if your app signs users in itself.

### `haystash import postgres`

```
$ haystash import postgres postgres://app@db.internal:5432/app --tables notes --owner notes=user_id --dry-run
Dry run: reading postgres://db.internal:5432/app. Nothing is created or changed.

notes  ←  public.notes
  source     column   type         null         notes
  id         id       bigint       primary key  default nextval('notes_id_seq'::regclass) not copied
  user_id    user_id  text         no
  title      title    text         no
  body       body     text         yes
  created    created  timestamptz  no           timestamp without time zone: values read as UTC; default now() not copied
  tags       tags     jsonb        yes          text[] copied as a JSON array
  (user_id)  owner    text         no           added: the value of user_id, as text

Source        Target  Result   Read  Written  Already there  Skipped
public.notes  notes   planned     0        0              0        0
```

Without `--dry-run`, and with `--skip-unknown-owners`, on every table of the schema:

```
Source           Target    Result   Read  Written  Already there  Skipped
public.accounts  accounts  created     4        4              0        0
public.notes     notes     created     4        3              0        1
public.pairs     pairs     refused     0        0              0        0

accounts:
  - password_hash looks like a column of password hashes: imported rows are readable by your backend and the admin API. Leave them out with --skip-columns, and use haystash import users for passwords

notes:
  - skipped 1: owner is not a user or imported user in the Key Gate (--skip-unknown-owners)

pairs:
  - Refused: public.pairs has a composite primary key (a, b). Haystash needs a single-column key to lock anything, and importing it with a made-up key would change the shape of the data; give the table a single-column key in the source (or skip it)

Next:
  haystash access notes owner
  haystash lock notes.<column> --dry-run
```

Options: `--tables a,b` (default: every table in the schema), `--schema <name>` (default
`public`), `--owner table=column` (repeatable), `--skip-unknown-owners`,
`--allow-unknown-owners`, `--access owner`, `--skip-columns table.column,…`, `--append`,
`--dry-run`, `--source-url-file <path>`.

### `haystash import mongodb`

```
$ haystash import mongodb mongodb://db.internal:27017/app --collections notes --owner notes=userId
Importing from mongodb://db.internal:27017/app

notes  ←  notes
  source    column    type              null         notes
  _id       id        text              primary key  _id as text (ObjectIds as 24-character lowercase hex)
  at        at        timestamptz       yes
  meta      meta      jsonb             yes
  stars     stars     double precision  yes          numbers of several kinds (double, int)
  tag.list  tag_list  jsonb             yes          renamed to tag_list: not a valid name (letters, digits and _ only, not starting with a digit)
  title     title     text              yes
  userId    userId    text              yes          ObjectIds written as 24-character hex
  (userId)  owner     text              no           added: the value of userId, as text

Source  Target  Result   Read  Written  Already there  Skipped
notes   notes   created     2        2              0        0
```

Options: `--db <name>` (or the database in the URI path), `--collections a,b` (default:
every collection except `system.*`), and the same `--owner`, `--skip-unknown-owners`, `--allow-unknown-owners`,
`--access owner`, `--skip-columns`, `--append`, `--dry-run` as for Postgres.

Every document is read twice: once to decide each field's column type (all documents, not a
sample), once to copy them.

### `haystash lock <table>.<column>`

```
$ haystash lock notes.body --dry-run
Locking notes.body (text)
  3 rows; 1 is empty (NULL) and will stay empty.
  0 values will be sealed right away: their owners have keys.
  2 values will wait for a first sign-in by 2 users (imported, not signed in yet).
    Until then the database still holds them readable, marked as waiting.

No blockers.
To lock it: haystash lock notes.body
```

Without `--dry-run` it shows the same report, asks you to type `notes.body` (or pass `--yes`),
starts the lock and follows it:

```
$ haystash lock notes.body
…
Locking cannot be undone. Type notes.body to lock it: notes.body
notes.body is locking: 0 values sealed, 2 waiting for their owners' first sign-in.
The column becomes locked when the last of those users signs in. To finish sooner, purge the waiting values in the console (they are deleted).
The waiting values stay readable in the database until each owner next signs in; see progress with haystash status.
```

Asking to lock a column that is still `locking` says so, with its counts, rather than calling
it locked:

```
  - the column is already locking; a locked column is never converted twice
    What to do: nothing; notes.body is still locking (0 sealed, 2 waiting): it becomes locked when the last waiting owner signs in. Follow it with haystash status. [already_locked]
```

When every owner already has keys, it waits until the column is `locked`. `--no-wait` returns
as soon as the lock has started. A blocker (rows with no known owner, values that cannot be
stored exactly, an index on the column, …) is printed with what to do about it, and nothing
changes.

Exit codes: 0 when the column is locked or locking, 2 when there are blockers, 1 on an error.

### `haystash access <table> <mode>`

```
$ haystash access notes owner
notes: access is now owner.
Each signed-in user can read and change only the rows whose owner is their id.
```

Modes: `private` (only your backend and the admin API), `owner` (each user their own rows),
`public_read` (everyone reads, users change their own rows). `owner` and `public_read` need a
not-null `owner` column.

## How types are mapped

Haystash has ten column types: `text integer bigint numeric boolean timestamptz date jsonb uuid
double precision`.

### From Postgres

| Source type | Haystash type | |
|---|---|---|
| `text`, `varchar(n)`, `char(n)`, `citext` | `text` | `char(n)` keeps its padding |
| `smallint`, `integer` | `integer` | |
| `bigint` | `bigint` | exact, also beyond 2^53 |
| `numeric(p,s)` | `numeric` | exact |
| `real`, `double precision` | `double precision` | NaN and infinities kept |
| `boolean`, `date`, `uuid` | the same | |
| `timestamptz` | `timestamptz` | microseconds kept |
| `timestamp` (without time zone) | `timestamptz` | read as UTC; noted |
| `json`, `jsonb` | `jsonb` | numbers kept exactly; `json` is normalised by Postgres |
| an array of any of these, or of an enum | `jsonb` | a JSON array; noted |
| an enum | `text` | the label; noted |
| a domain | its base type | noted |
| anything else (`bytea`, `interval`, `time`, geometric, network, range, `money`, `xml`, …) | refused | the table is refused, naming each column; `--skip-columns table.column` leaves it out |

Values are read as Postgres prints them and parsed again by Haystash's Postgres, so nothing
passes through a JavaScript number or date.

`NOT NULL` is kept, and a single-column primary key. Not copied: defaults (including serial
and identity sequences), other unique constraints, indexes, foreign keys, check constraints,
generated expressions (their values are copied), triggers, views. Each dropped default is
noted.

A table without a primary key, or with a composite one, is refused: Haystash needs a
single-column key to lock anything, and a re-run needs one to recognise rows already copied.

### From MongoDB

| Field holds (in every document) | Haystash type |
|---|---|
| `_id` | `id text primary key` |
| strings, ObjectIds | `text` (ObjectIds as 24-character lowercase hex) |
| booleans | `boolean` |
| whole numbers within ±2^53, `Long` | `bigint` |
| any fraction, or a whole number beyond ±2^53 | `double precision` |
| `Decimal128`, or fractions together with `Long`s beyond ±2^53 | `numeric` (exact) |
| `Date` | `timestamptz` |
| UUID (Binary subtype 4) | `uuid` |
| documents, arrays | `jsonb` |
| several of these kinds (say strings and numbers) | `jsonb`, noted |
| other Binary, Timestamp, regular expressions, code, MinKey, MaxKey, DBRef | refused; `--skip-columns collection.field` leaves it out |

A missing field, or `null`, is `NULL`.

Inside `jsonb` values: an ObjectId becomes its hex string, a Date its ISO 8601 string (UTC,
milliseconds), `Long` and `Decimal128` exact JSON numbers (a `Decimal128` NaN or infinity a
string), a NaN or infinite double the string `"NaN"`, `"Infinity"` or `"-Infinity"`, a UUID its
string, other Binary a base64 string, and anything else its MongoDB Extended JSON (relaxed)
form.

`_id`: an ObjectId becomes its hex; a string of 24 hex characters is lowercased; a number its
digits. A collection whose `_id` is a document is refused.

### Names

Table and column names must be letters, digits and `_`, not start with a digit, and be at most
55 bytes. Names that already are keep their spelling. Others are renamed by one rule: every
other character becomes `_`, a leading digit gets a `_` in front, the result is cut to 55
bytes. A name equal to one already taken, ignoring case, gets `_2`, `_3`, …: valid names are
given out first, in code-point order, then renamed ones. Two fields never merge into one column.
For MongoDB, `id` is taken by `_id`, so a field called `id` becomes `id_2`. Every rename is
printed.

## Owners

`--owner table=column` copies that column's value, as text, into a column `owner` that the
tool adds (the original column stays). This is the user id the row belongs to; it must match
the ids given to `import users --id`. ObjectIds, and strings of 24 hex characters, are written
as lowercase hex in both places, so they match.

If the source already has a column called `owner`, map that one (`--owner table=owner`); a
mapping to another column is refused rather than overwrite it.

`owner` is `NOT NULL` unless some rows have no owner value. Access stays `private` unless you
pass `--access owner`; the summary prints the `haystash access` command to run (not when you
`--append` to a table whose access is already `owner`).

A row whose owner is not a user or an imported user in the Key Gate (or that has no owner
value) would block every lock on its table, so by default the server refuses the batch that
holds it. The tool then stops before changing anything further (no more batches, no later
tables, no access change) and says what to do:

```
Stopped at posts: rows 1–5 (in read order) include 2 whose owner is not a user or imported user in the Key Gate, for example "stranger", (no owner).
Such rows would block every lock on the table, so the server refused them and nothing more was imported or changed.
Two ways forward:
  - import those users first (haystash import users …), then run the same command with --append;
  - or leave such rows out: run the same command with --skip-unknown-owners --append.
```

The count is for the refused batch (up to 5000 rows); later rows have not been checked yet.
The table itself was created, so run again with `--append`.

`--skip-unknown-owners` leaves out rows whose owner is not a user or an imported user in the
Key Gate, and counts them. The server checks each batch's owners against the Key Gate
(`unknown_owners=skip`), so it works however many users there are; rows with no owner value
at all are left out by the tool before sending. Use it to move only the rows of users who can
hold keys, and keep serving the others from your old database.

`--allow-unknown-owners` imports such rows anyway (`unknown_owners=allow`), with a warning:
each of them blocks locking any column of the table (the lock dry run reports them as
`rows_without_owner`) until the user is imported or the row is deleted.

## What is skipped, and why

Everything skipped is counted, with its reason, in the summary:

- tables that already exist in Haystash DB (unless `--append`);
- tables refused: no primary key, a composite key, a column with no Haystash type, an
  `owner` column that is not the mapped one;
- rows whose owner is unknown, with `--skip-unknown-owners`;
- a MongoDB document that changed between the two reads so that it no longer fits the
  columns (import again with `--append` to add it);
- a row larger than the server takes in one request (8 MiB);
- users without a password hash (unless `--external`), and users the Key Gate refuses.

A JSON `null` stored as a whole `jsonb` value becomes SQL `NULL`: Haystash stores every JSON
`null` that way. The summary says how many there were.

The tool also warns when a table you import has a column that looks like password hashes: it
would be copied as readable data.

## Running it again

Every import can be run again. A table that already exists is reported and left alone. With
`--append`, rows whose primary key is already there are left as they are (never updated) and
counted as "already there"; the others are added. The server skips them itself
(`on_conflict=skip`), so a re-run costs one request per batch, like the first run. `--append`
is refused for a table with a locked column (new values cannot be imported into it as
plaintext), or whose columns no longer match the source.

`import users` can be run again: users already imported are skipped.

## Limits

- Rows are read with a cursor and sent at most 5000 rows or 4 MiB per request. A failed batch
  names the table and the row range (in read order), never the values.
- Imports of large tables are slow on purpose: one request at a time.
- The tool does not create indexes, defaults or foreign keys; add what your app needs in
  Postgres after the import (not on columns you will lock).
- Postgres sources: one schema at a time; partitions are read through their parent table.
- MongoDB sources: views are not imported; an `_id` that is a document is refused.
- Locking cannot be undone, and a value is protected only from the moment it is sealed. Values
  that wait for a user's first sign-in stay readable in the database until then; old copies can
  remain in the table file until a scrub, and in backups made before.

## Tests

```sh
cargo build -p haystash-db
scripts/pg-dev.sh start
node --test packages/cli/test/
```

The tests start their own Haystash DB servers, use fresh databases on the `pg-dev.sh` Postgres
(port 54329) and start a private `mongod` on a free port; everything is removed afterwards.
