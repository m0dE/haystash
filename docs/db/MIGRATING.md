# Migrating an existing app

*This page is for a developer moving an existing app's data into Haystash DB: from Postgres or
MongoDB, with existing users (with their password hashes, or signed in by your app itself),
then locking columns on live data. It
walks through each step with the commands and what they print, explains every blocker the dry
run can report, and says what can and cannot be undone. a private pilot assessment is a worked
assessment of a real app; read it first if you are unsure what fits.*

Every command on this page was run against a real server, with a small Postgres source (four
accounts, five notes) and a small MongoDB source started for the purpose. Host names and
database names are replaced with readable placeholders; the counts are real.

## Before you start: what fits

A column fits if **only the row's owner ever needs to read it**, and your server never needs to
filter, sort, search, join or process it. Each row must have an owner, and that owner must be a
user who can sign in to Haystash: with a password, or through your app's own sign-in (tickets).

| Fits | Does not fit (in this version) |
|---|---|
| A user's private notes, journal, health log, saved addresses, settings only they see | Email addresses used for sign-in or lookups; anything a backend job, webhook, moderator or admin reads; values two users share (messages); balances or counts the server computes; anything you search |

Users who sign in only with Google, Discord, a passkey or another provider have no password
hash to import. If your app keeps its own sign-in, import everyone without hashes instead and
sign them in with tickets ([Apps with their own sign-in](#apps-with-their-own-sign-in)).
Otherwise they cannot get keys, and a lock will not start while they own rows in the column:
you can leave their rows behind (`--skip-unknown-owners`) and keep serving them from the old
database.

## The steps

```
 old database ──read only──▶ haystash import users ──▶ Key Gate: imported users (old hashes)
                     └─────▶ haystash import postgres|mongodb --owner t=col ──▶ Postgres tables
                                                                                    │
            haystash access t owner ◀───────────────────────────────────────────────┘
            haystash lock t.col --dry-run      (fix blockers, repeat)
            haystash lock t.col                (values wait for their owners)
            users sign in with their old password: keys made, values sealed
              (or, with --external, through your app with a ticket)
            purge what is left (optional), then scrub the table
```

The importer is `packages/cli` (`haystash`); its reference is
[`packages/cli/README.md`](../../packages/cli/README.md). It only reads your source database,
with one caveat: the text of `--where` runs inside the tool's query as a single statement, so
it cannot add a second statement, but a function it calls runs with the source role's rights.
Use a source role that can only read.

```sh
cd packages/cli && npm install       # once; or: npm link to put `haystash` on your PATH
export HAYSTASH_URL=http://127.0.0.1:7400
export HAYSTASH_ADMIN_TOKEN=$(cat .haystash-db/dev/admin.token)
alias haystash="node $PWD/bin/haystash.js"
```

The examples below give the source database's URL as an argument, for readability. A URL with
a password in it then shows in the process list and in your shell history (the tool warns).
Instead, leave the argument out and set `HAYSTASH_SOURCE_URL`, or pass `--source-url-file
<path>` naming a file that holds the URL. The tool never follows a redirect from the Haystash
server, so the admin token is not sent elsewhere: use the server's final URL. Names read from
the source are printed with control characters escaped.

## Users and their passwords

Import users first, so the rows you import next have owners the Key Gate knows.

```
$ haystash import users --from postgres://app@db.internal:5432/app --source accounts \
    --id id --email email --hash password_hash --name display_name --where "deleted_at IS NULL"
Users from postgres://db.internal:5432/app (accounts)
  Read: 3   Sent to the Key Gate: 2   Imported: 2
  Skipped:
    1  empty password hash: the account signs in another way and cannot be claimed with a password (use --external if your app signs users in itself)  e.g. oauth@example.com
  Imported users get their keys when they first sign in with their old password.
```

From MongoDB (`--from mongodb://…`, `--db` or the database in the URI), the fields work the same;
an ObjectId `_id` becomes its 24-character lowercase hex string, here and in every owner column:

```
$ haystash import users --from mongodb://db.internal:27017/shop --source users \
    --id _id --email email --hash passwordHash --name username
Users from mongodb://db.internal:27017/shop (users)
  Read: 2   Sent to the Key Gate: 1   Imported: 1
  Skipped:
    1  empty password hash: the account signs in another way and cannot be claimed with a password (use --external if your app signs users in itself)  e.g. sam@example.com
```

**Accepted hashes:** bcrypt (`$2a$`, `$2b$`, `$2y$`) up to cost 12, and Argon2 in PHC form
(`$argon2id$…`) up to 64 MiB and 4 passes. Anything else is skipped with a reason. The same
call through the admin API shows each reason:

```
$ curl -s -X POST $HAYSTASH_URL/admin/import/users -H "x-admin-token: $HAYSTASH_ADMIN_TOKEN" \
    -H 'content-type: application/json' -d '[ … four users … ]'
{"imported":0,"skipped":[
  {"email":"kai@example.com","reason":"password hash too costly to verify (bcrypt cost above 12, or Argon2 above 64 MiB or 4 passes)"},
  {"email":"md5@example.com","reason":"unrecognised password hash"},
  {"email":"x@example.com","reason":"invalid id"},
  {"email":"grace@example.com","reason":"email belongs to an existing user"}]}
```

Ids may be letters, digits, `_` and `-`, up to 64 characters. Emails are compared in lower case.

**Claiming.** An imported user's first sign-in with their old password claims the account: the
device makes their keys, the password is re-hashed with Argon2, the old hash is deleted, and the
user keeps their old id. The client returns a recovery code that the app must show once:

```js
const r = await db.auth.signIn({ email: 'grace@example.com', password: 'her old password' })
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)
// r.data: { status: 'signed_in', user: { email: 'grace@example.com', id: 'u_grace' }, recoveryCode: '…' }
```

What to expect:

- A costly old hash makes that first sign-in slower: the Key Gate verifies it once. Later
  sign-ins use the Key Gate's own hash.
- Every failed sign-in, and the answer that tells the client a claim is needed, takes at least
  500 ms, so an imported email cannot be told from an unknown one by timing (L7).
- Eight failed attempts for one email, sign-ins and claims together, lock that email for ten
  minutes, whether or not it exists.
- Whoever claims first creates the keys. If the old system had a second factor, Haystash does
  not check it at claim; leave such accounts out with `--where` or `--filter` until it does.
- Run `import users` again, or from a second source, and accounts already there are skipped,
  never replaced: import the source whose passwords should win first.
- An import can be deleted in the console (**Users**) or with `DELETE /gate/admin/imports/{id}`:
  its hash is wiped, its rows count as belonging to a deleted account, and its id and email
  cannot be imported again.

## Apps with their own sign-in

If your app signs people in itself (Google, Discord, or passwords it checks itself) and you
want to keep it that way, no password hash has to leave your old system. Your app keeps its
sign-in; after it, your backend gets a one-time ticket for that user and the browser signs in
to Haystash with it ([README](README.md#your-app-keeps-its-own-sign-in)). The route:

1. **Import the users without hashes:**

   ```
   $ haystash import users --from postgres://app@db.internal:5432/app --source accounts \
       --id id --email email --name display_name --external
   ```

   Every row with an id is sent as `{id, email, name, external: true}`. No hash is read
   (`--hash` together with `--external` is refused: choose one), and a row without an email is
   kept. The ids must be the ones your app uses for its users: they become the Haystash user
   ids, and your backend will mint tickets with them. `--dry-run`, `--where` and `--filter`
   work as above. (This command is shown without output: it had not been run against a server
   when this page was written.)
2. **Import the rows,** with `--owner table=column` pointing at the same ids (next sections).
3. **Lock the columns** (dry run first, as below). Values wait, readable, for their owners.
4. **Mint tickets.** Add the backend route and the browser call from the
   [README](README.md#your-app-keeps-its-own-sign-in). A user's first sign-in through your app
   makes their keys on that device and shows them a recovery code once; their waiting values
   are then sealed to them, as for a password claim.

Differences from the password route:

- Nothing from your old system can sign anyone in to Haystash: there are no imported hashes to
  steal or guess against, and the claim is whatever your own sign-in checks (including a
  second factor, if yours has one).
- Your backend, and anyone with the service key, can mint a ticket for any user. Mint only for
  the user your own session proves, and read [Security](SECURITY.md#sign-in-by-your-app-tickets)
  before you go live.
- To close the server's own password sign-up and sign-in, set `HAYSTASH_PASSWORD_SIGNIN=off`
  ([Self-hosting](SELF_HOSTING.md#settings)).
- The email and name are only shown in the console's user list. An account without an email is
  listed as "no email".

## Tables from Postgres

Look first; `--dry-run` creates nothing:

```
$ haystash import postgres postgres://app@db.internal:5432/app --tables memos --owner memos=user_id --dry-run
Dry run: reading postgres://db.internal:5432/app. Nothing is created or changed.

memos  ←  public.memos
  source     column   type         null         notes
  id         id       bigint       primary key  default nextval('notes_id_seq'::regclass) not copied
  user_id    user_id  text         no
  title      title    text         no
  body       body     text         yes
  created    created  timestamptz  no           timestamp without time zone: values read as UTC; default now() not copied
  (user_id)  owner    text         no           added: the value of user_id, as text
```

Then import, leaving out rows whose owner was not imported, and give users access to their own
rows. Without `--skip-unknown-owners`, the server refuses a batch that holds rows whose owner
the Key Gate does not know, because such rows later block every lock on the table: the tool
stops, says how many rows and gives up to five example owners. Import those users first and
run again with `--append`, or pass `--skip-unknown-owners`, or pass `--allow-unknown-owners`
to import them anyway (the lock dry run then reports them as `rows_without_owner`).

```
$ haystash import postgres postgres://app@db.internal:5432/app --tables memos --owner memos=user_id \
    --access owner --skip-unknown-owners
Source        Target  Result   Read  Written  Already there  Skipped
public.memos  memos   created     5        4              0        1

memos:
  - skipped 1: owner is not a user or imported user in the Key Gate (--skip-unknown-owners)
  - access set to owner

Next:
  haystash lock memos.<column> --dry-run
```

`--owner memos=user_id` copies `user_id` into a new `owner` column as text; `user_id` stays.
Types are mapped as in the [importer's table](../../packages/cli/README.md#how-types-are-mapped);
tables without a single-column primary key are refused.

Worth one line each:

- **Imported tables get no column defaults.** Sequences, `now()` and other defaults are not
  copied; add the ones your app needs in Postgres afterwards (never on a column you will lock).
- **The `owner` column's nullability is fixed when the table is created.** It is `NOT NULL`
  unless some source rows had no owner. `owner` access needs it `NOT NULL`, so clean the source
  or use `--skip-unknown-owners`.
- **Indexes, foreign keys, unique and check constraints, triggers and views are not copied.**

## Tables from MongoDB

```
$ haystash import mongodb mongodb://db.internal:27017/shop --collections addresses \
    --owner addresses=userId --skip-unknown-owners --access owner
addresses  ←  addresses
  source     column     type         null         notes
  _id        id         text         primary key  _id as text (ObjectIds as 24-character lowercase hex)
  city       city       text         yes
  createdAt  createdAt  timestamptz  yes
  street     street     text         yes
  tags       tags       jsonb        yes
  userId     userId     text         yes          ObjectIds written as 24-character hex
  (userId)   owner      text         no           added: the value of userId, as text

Source     Target     Result   Read  Written  Already there  Skipped
addresses  addresses  created     2        1              0        1

addresses:
  - skipped 1: owner is not a user or imported user in the Key Gate (--skip-unknown-owners)
  - 2 documents scanned to choose column types
  - access set to owner
```

Every document is read to choose each field's type, then read again to copy it. Field names
are kept (`userId`, `createdAt`); nested documents and arrays become `jsonb`.

## Locking a column on live data

### The dry run

```
$ haystash lock memos.body --dry-run
Locking memos.body (text)
  4 rows; 1 is empty (NULL) and will stay empty.
  0 values will be sealed right away: their owners have keys.
  3 values will wait for a first sign-in by 2 users (imported, not signed in yet).
    Until then the database still holds them readable, marked as waiting.

No blockers.
To lock it: haystash lock memos.body
```

The same report from the admin API (`POST /admin/tables/memos/columns/body/lock` with
`{"dry_run": true}`):

```json
{"table":"memos","column":"body","type":"text","rows_total":4,"rows_null":1,"rows_sealable_now":0,
 "rows_waiting":3,"owners_waiting":2,"rows_owner_deleted":0,"rows_owner_without_keys":0,"blockers":[]}
```

| Field | Meaning |
|---|---|
| `rows_null` | Empty values: they stay `NULL`. |
| `rows_sealable_now` | Owners have keys: sealed within about a minute. |
| `rows_waiting`, `owners_waiting` | Owners were imported and have not signed in: their values stay readable, marked as Waiting, until each signs in or you purge. |
| `rows_owner_deleted` | Owners' accounts were deleted: these values are set to `NULL`. |
| `rows_owner_without_keys` | Active accounts with no keys on record. Should be 0; if not, those values are left alone and purge refuses. |

### The dry run, blocker by blocker

A blocked dry run prints each blocker with a fix, and exits with code 2:

```
$ haystash lock memos.body --dry-run          # imported with --allow-unknown-owners
…
The lock cannot start: 1 blocker.
  - 1 rows have an owner that is empty or matches no user or imported user; import those users, change the rows' owner, or delete the rows first (1)
    What to do: Import the missing users (haystash import users …), re-import the table with --skip-unknown-owners, or delete those rows. [rows_without_owner]
```

| Code | What it means | What to do |
|---|---|---|
| `no_primary_key` | The table has no single-column primary key. | Give it one in the source and import again. |
| `no_owner_column` | No `owner` column. | Import again with `--owner <table>=<column>`. |
| `access_public_read` | The table is `public_read`. | `haystash access <table> owner` (or `private`). |
| `rows_without_owner` | Rows whose `owner` is empty or is not a user or imported user (possible only with `--allow-unknown-owners`, or rows added another way). | Import those users, re-import the table with `--skip-unknown-owners`, or delete those rows. |
| `column_is_primary_key` | You asked to lock the primary key. | Lock another column. |
| `column_is_owner` | You asked to lock `owner`. | Lock another column. |
| `already_locked` | The column is already locked or locking. Starting a lock twice is refused, not ignored. | Nothing. |
| `column_has_index` | An index uses the column. | Drop the index in Postgres. |
| `column_has_default` | The column has a default. | Drop the default in Postgres. |
| `column_has_foreign_key` | A foreign key uses the column. | Drop it in Postgres. |
| `column_is_generated` | A generated column. | It cannot be locked. |
| `column_has_dependents` | A view, constraint or policy depends on the column. | Drop it first. |
| `unsupported_type` | The type is not one of the ten. | Convert the column first (for example `bytea` or `interval` to `text`). |
| `unrepresentable_values` | `NaN` or an infinity in `numeric` or `double precision`, or a `jsonb` number too large to keep exactly. | Set those values to `NULL` or a finite value. |
| `value_too_large` | A value over 1 MiB as JSON. | Shorten it or set it to `NULL`. |
| `column_name_too_long` | The name is too long for its constraint name (`hs_lock_<column>` must fit Postgres's 63 bytes). | Import again with a shorter name. |

For example, an index on `title`:

```
$ haystash lock memos.title --dry-run
…
The lock cannot start: 1 blocker.
  - the column is used by index memos_title; drop or change it first (1)
    What to do: Drop the index on this column first (in Postgres). [column_has_index]
```

### Starting the lock

```
$ haystash lock memos.body --yes
…
memos.body is locking: 0 values sealed, 3 waiting for their owners' first sign-in.
The column becomes locked when the last of those users signs in. To finish sooner, purge the waiting values in the console (they are deleted).
```

Without `--yes` it asks you to type `memos.body`. The current version of the tool adds one line
after these: "The waiting values stay readable in the database until each owner next signs in;
see progress with haystash status." From now on every device encrypts new values for the
column. What Postgres holds at this moment:

```
  owner  |   title   |                body
---------+-----------+-------------------------------------
 u_grace | Groceries | hs0."eggs, flour"
 u_grace | Doctor    | hs0."blood test on Friday"
 u_linus | Ideas     |
 u_linus | Passwords | hs0."the wifi one is on the fridge"
```

These are Waiting cells: still readable. When Grace first signs in with her old password and the
app reads the table, her values are sealed before the read, and the client settles them to Device
cells after it:

```
 u_grace | Groceries | hs1.s.1.H5asjWDrE2BL…
 u_grace | Doctor    | hs1.s.1.sAMnFf8CWTwW…
```

Follow progress in the console (the column shows sealed and waiting counts) or with
`haystash status`:

```
  Locked columns:    4 locked, 1 still locking (1 value waiting)
  Imported users:    1 not signed in yet
```

### Finishing: purge and scrub

If some users will never come back, purge the column. It seals what it can first, then deletes
the values still waiting. A dry run first says how many values would be sealed, how many
removed, and how many belong to active users with no keys on record (which would stop the
purge), and changes nothing:

```
$ curl -s -X POST $HAYSTASH_URL/admin/tables/memos/columns/body/purge -H "x-admin-token: $HAYSTASH_ADMIN_TOKEN" \
    -H 'content-type: application/json' -d '{"dry_run":true}'
{"to_seal":0,"to_remove":2,"kept_for_active_users":0}
```

Then the purge itself:

```
$ curl -s -X POST $HAYSTASH_URL/admin/tables/memos/columns/title/purge -H "x-admin-token: $HAYSTASH_ADMIN_TOKEN" \
    -H 'content-type: application/json' -d '{"confirm":"memos.title"}'
{"manifest_version":6,"purged":2,"sealed":0,"state":"locked"}
```

In the console it is **Purge waiting values**, with the same typed confirmation. Without
`confirm` the answer is `400 confirm_required`. If an active user has values but no keys on
record, purge answers `409 purge_incomplete` and removes nothing of theirs. A user who signs in
while the purge runs keeps their values. The purge holds the table exclusively while it looks
up the remaining owners: on a very large table, run it when the app is quiet. The tool has no
`purge` or `scrub` command yet; use the console or the admin API.

Then scrub the table, so the old row versions that still hold the earlier plaintext are removed
from its file:

```
$ curl -s -X POST $HAYSTASH_URL/admin/tables/memos/scrub -H "x-admin-token: $HAYSTASH_ADMIN_TOKEN"
{"scrubbed":true}
```

Scrub rewrites the table and rebuilds its planner statistics (`VACUUM (FULL, ANALYZE)`): it
needs free disk about the table's size, locks the table while it runs, and may need a second
run if another transaction was open. It does not reach your backups, replicas or write-ahead
logs. Expire those yourself.

## Running an import again

| You run again | What happens |
|---|---|
| `import users` | Users already there are skipped (`id already imported`, `email belongs to an existing user`). |
| `import postgres` / `import mongodb` on a table that exists | Reported as `exists` and skipped. |
| The same with `--append` | Rows whose primary key is already there are left as they are; others are added. Refused for a table with a locked column ("new values cannot be imported into it as plaintext"). |
| `haystash lock` on a column already locking or locked | Refused (`already_locked`, exit code 2), not ignored. For a column still locking, the tool says how many values are sealed and waiting. |

```
Source        Target  Result  Read  Written  Already there  Skipped
public.memos  memos   exists     0        0              0        0

memos:
  - memos already exists in Haystash DB: skipped (re-run with --append to add the rows it is missing)
```

## Undoing things

There is no unlock. What you can undo depends on how far you got:

| Point | How to go back |
|---|---|
| After the dry run | Nothing changed. |
| After importing, before locking | Delete the table (console, or `DELETE /admin/tables/{t}` with `{"confirm": "<t>"}`) and import again. Your source database was only read. |
| After the lock started (locking or locked) | The column cannot be unlocked. You can drop the column or the table; its name is then retired for good (`409 name_retired`), so import again under another name. Values already sealed are lost with it. |
| Users imported | Delete each import (console **Users**). Its id and email cannot be imported again. |

The safe pattern is to keep the old database serving the app until the Haystash copy is checked,
and to try the whole procedure on a copy first.

## One admin token

There is one admin token, with full power: it creates and deletes tables, imports users, locks,
purges and rotates the service key. The importer reads it from `HAYSTASH_ADMIN_TOKEN` (a token
given with `--admin-token` ends up in your shell history; the tool warns). Run imports from a
machine you trust, over `https` or on the server itself.

## A worked assessment

a private pilot assessment applies all of this to a real app on MongoDB: which collections fit
(few), how its bcrypt hashes import, the exact pilot commands, and what the app would need from
Haystash next.
