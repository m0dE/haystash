# Concepts

*This page explains how Haystash DB works, for a developer who wants to build on it and for a
reviewer who wants to check the design before reading the code. It covers locked columns, what
the database stores, the signed list of locked columns, keys and devices, access modes, the lock
procedure, and what a locked column cannot do. The exact rules are in [SPEC.md](SPEC.md); this
page links to the sections.*

## Locked columns

A table is ordinary Postgres. Any column whose values are personal can be **locked**. From then
on:

- **Writing:** the user's device encrypts the value before the request is built. The client
  never sends plaintext for a locked column.
- **Reading:** the server returns the stored text; the device decrypts it. The app gets plain
  values, as with any other column.
- **Who can read it:** only the row's **owner**, on any of their devices. Every table with a
  locked column has an `owner` column holding a user id.
- **Who cannot:** the server, the Postgres administrator, a backup, your backend (it sees the
  stored text), other users, and you as the database owner.

A locked column is stored as `text` and is always nullable. Postgres checks every value with a
constraint named `hs_lock_<column>`, so a value that is not ciphertext is refused even from the
role that owns the table ([SPEC §4.4](SPEC.md#44-locked-columns-in-sql)).

```
 device                                   server                     Postgres
 ──────────────────────────────           ────────────────────       ──────────────────────────
 { body: "only I can read this" }
   │ encrypt with the column key
   ▼
 { body: "hs1.k.1.E92Q…" }  ──── POST ───▶ checks it is a cell ────▶ CHECK (body ~ '^hs1\.[ks]…')
                                                                     stores "hs1.k.1.E92Q…"
```

## What the database stores: cells

The text stored in a locked column for one row is a **cell**. It has one of three forms
([SPEC §2.1](SPEC.md#21-forms)):

| Form | Looks like | Made by | Opened with |
|---|---|---|---|
| Device | `hs1.k.1.E92QpQnk…` | The owner's device, on every write | The column key, derived on the device |
| Sealed | `hs1.s.1.H5asjWDr…` | The server, while locking a column that already had values | The owner's private box key, on the device |
| Waiting | `hs0."eggs, flour"` | The server, for a value whose owner has no keys yet | Nothing: it is plaintext, marked. It exists only while a column is `locking`. |

An empty value is SQL `NULL`; nothing is encrypted for it.

A cell is bound to its project, table, column and owner. Copied into another row, column or
project, or changed by one character, it does not open (guarantee L6 in [Security](SECURITY.md)).

When a device reads a Sealed or Waiting cell, it re-encrypts the value as a Device cell and
writes it back in the background (**settling**). The row is named by its primary key as the
server sent it, and the client asks for the key itself when the app's read leaves it out.
Settling sends only the new cell, never an opened value. A table whose primary key is a locked
column cannot be settled, and the client refuses to open its rows.

Values are padded before encryption, so a cell's length shows a size range, not the exact
length. In one run, a short text was a 387-character Device cell and a 1,880-character Sealed
cell. Plan for locked columns taking more space than the values they hold.

### How each type is stored

The value inside a cell is JSON ([SPEC §2.2](SPEC.md#22-plaintext)). A column keeps its type:
the device checks it before writing and returns the right JavaScript type when reading. Ten
types can be locked: `text integer bigint numeric boolean timestamptz date jsonb uuid double precision`.
Postgres's other spellings map to these: `varchar`, `char(n)` and `citext` are `text`,
`smallint` is `integer`, `real` is `double precision`, `numeric(p,s)` is `numeric`, `json` is
`jsonb`.

What changes when an existing column is locked, as seen in a run:

| Before | After |
|---|---|
| `bigint`, `numeric` | Strings of digits (`"9007199254740993"`, `"12.50"`), so JavaScript does not round them. Unlocked `bigint` columns come back as JSON numbers. |
| `-0` in a `double precision` column | `0` |
| `real` | A `double precision` value with the precision the `real` had (`0.1` stays `0.1`) |
| `json` | Parsed JSON: key order and spacing are not kept (`{"b": 1,  "a": [1, 2]}` comes back as `{"a":[1,2],"b":1}`) |
| `char(5)` value `'ab'` | `'ab   '`: the padding is kept |
| A JSON `null` in a `jsonb` column | SQL `NULL` |
| `NaN` or an infinity in `numeric` or `double precision`, a `jsonb` number too large to keep exactly | The lock is refused until you change those values (blocker `unrepresentable_values`) |

## The list of locked columns

The server keeps a **manifest**: the list of every column that is locked, or was. It is signed
by the Key Gate (the part of the server that handles sign-in and keys) and stored in the Key
Gate's own database, not in Postgres ([SPEC §3](SPEC.md#3-the-manifest)).

```jsonc
{ "project": "p_P9QV4RM7QTFATC4T", "version": 1, "at": 1796308935991,
  "columns": [ { "table": "notes", "column": "body", "type": "text", "state": "locked", "since": 1796308935991 } ] }
```

Each change makes a new version. A column's state only moves forward: `locking` → `locked` →
`dropped`. A column, once listed, is listed forever: dropping a locked column, or its table,
leaves a `dropped` entry, and that name can never be used again (`409 name_retired`). The Key
Gate refuses to sign any version that breaks these rules (L9).

**Why devices refuse to go backwards.** Every device remembers the highest version it has seen
and every column it has seen. It refuses a manifest, and then stops sending or reading anything,
if the manifest:

1. is not signed by the Key Gate key it first saw (or the one the app pinned with `gateKey`);
2. is for another project;
3. has a lower version than one it has seen;
4. leaves out a column it has seen;
5. leaves out, or marks `dropped`, a column the app pinned with `pinned`;
6. shows a column in an earlier state than the device has seen (`locked` back to `locking`);
7. differs from a list the device has already accepted at the same version.

This is what stops a compromised database, or a compromised server, from turning a lock off
for devices: a server that stops listing `notes.body` would get plaintext from devices that
believed it. A device that has never seen the manifest (a new browser, a script with no storage)
has nothing to compare with, which is why apps should **pin** their locked columns in code:

```js
const db = await createClient(url, { pinned: ['notes.body'] })
```

The device's record is kept per server address, survives sign-out, and is shared by every user
and every tab of that browser profile. Tabs never overwrite each other's record: each stores
only a merge of what it knows with what is stored, and before every request a tab reads the
stored record and fetches the list again if another tab has seen more.

**What this means in practice.**

- Resetting a development server (a new data directory at the same address) makes browsers that
  used it refuse the new one: its manifest is for another project, or older. Clear the site's
  data in that browser. This is the protection working, not a bug.
- Restoring the server from an older backup does the same for every device that saw a newer
  manifest (`manifest_rollback`). The operator can recover: sign the same list at a higher
  version (`POST /admin/manifest/skip`) and lock again what was locked after the backup. See
  [Self-hosting](SELF_HOSTING.md#restoring-a-backup).

## Keys, devices and the recovery code

Each user has a **root key**, made on their device when they sign up. Every column key is
derived from it on the device, per project, table and column; it never leaves the device.

The root key leaves a device only wrapped, under two factors held by different parties: the
device's own secret plus the Key Gate's secret for that device, or the user's recovery code plus
the Key Gate's recovery secret (passkeys and the Keeper work the same way; see
[Ways into an account's keys](#ways-into-an-accounts-keys)). Neither the Key Gate nor a device
alone can unwrap it. What each party can and cannot do is in [Security](SECURITY.md).

| Situation | What happens |
|---|---|
| Sign up | The device makes the keys. The user gets a **recovery code**, shown once. |
| Sign in on a device used before | The device unlocks with its stored secret and the Key Gate's share. |
| Sign in on a new device | The password (or the app's ticket, below) is right, but the answer is `new_device`. The user either types a code shown on the new device into a device that is already signed in (**approval**), or enters the recovery code (**recovery**). The approval code is made on the new device, and half of it is a secret the server never sees, so the server cannot approve a device of its own or hand the new device a root key it knows. |
| Lost recovery code | A signed-in device makes a new one with the password, or with a fresh ticket for an account without one (`newRecoveryCode`); the old one stops working. |
| Sign in on a new device, with a passkey | The answer is `new_device`, and the person picks their passkey in the browser's prompt (one fingerprint or face check). Nothing to type. |
| Lost every device, every passkey and the recovery code (and no Keeper) | The locked values are gone. Nobody, including you, can get them back. |
| A device is revoked (by its user, or by you in the console) | Its sessions end at once: its next request to the Key Gate or `/v1` is refused (`401`). The user's other devices stay signed in. Signing in again on the revoked device answers `new_device`. The device keeps its stored factors until recovery or approval has finished, so a server that lies about a revocation cannot make it lose them. |
| A user is suspended, signed out by you, or deleted | Their sessions end; `/v1` refuses them. |

**Sessions belong to devices** ([SPEC §7, item 11](SPEC.md#7-key-gate-changes)): a session
records the device it was unlocked or enrolled on, so revoking the device ends it. The Key
Gate's error body carries a stable `code` where a client must tell cases apart:
`email_taken`, `device_revoked`, `device_incomplete`, `session_expired` (item 12),
`password_signin_off` (item 17), `passkey_exists`, `too_many_passkeys`, `no_such_passkey`
(item 18), `keeper_off`, `keeper_not_set` (item 19).

### Ways into an account's keys

Signing in (with a password, or a ticket from your app) says who the person is; it opens no
key. The keys then open in one of these ways. Each one needs the Key Gate's half as well, so
the Key Gate alone opens nothing, and neither does the other half alone.

1. **This device.** A device used before keeps its own secret (in the browser, encrypted under
   a key the page cannot read out). With the Key Gate's share for that device it opens the
   keys, with no prompt. *Who has to be trusted:* the device and whoever can use it. Someone
   who picks up the person's unlocked laptop, with the session still stored, is that person to
   Haystash until the device is revoked.
2. **Another device approving.** The new device shows a code; the person types it on a device
   that is already signed in, which then seals the keys to the new device. *Who has to be
   trusted:* the person, to type the code only for a device they are holding, and the
   approving device. The server cannot slip in a device of its own: half of the code is a
   secret it never sees.
3. **A passkey.** The person's passkey (kept by Apple, Google, a password manager or a
   security key) gives a secret answer after a fingerprint or face check, and that answer
   opens a copy of the keys the Key Gate keeps. Nothing to write down. *Who has to be
   trusted:* the passkey provider, and whoever controls the person's account with it: with
   the passkey and a session for the account, they open the keys. A passkey works only on the
   app's own web address. See [Security](SECURITY.md#passkeys).
4. **The recovery code.** A code shown once, at the first sign-in, opening another copy. *Who
   has to be trusted:* wherever the person keeps it. Whoever finds it, and can sign in as the
   person, opens the keys. An app that offers a passkey first shows the code only when a
   passkey is not possible or the person declines it.
5. **The Keeper, only if the app turned it on.** A separate service gives a secret to whoever
   proves the person's Google or Apple sign-in, and that secret opens one more copy. A new
   device then needs nothing but that sign-in. *Who has to be trusted:* much more than for the
   others; this is a much weaker promise than a passkey or the recovery code. Each of these
   can open the keys on their own: whoever controls the person's Google or Apple account; the
   app's backend, if it acts dishonestly (it runs the Google or Apple sign-in, so it can get a
   token for a key of its own, then fetch the copy with a ticket); and whoever runs the
   Keeper, with any way to get a session for the person (the service key, a stolen ticket).
   This version of the Keeper is not sealed: its operator can work out every secret it gives
   out. It still protects against a copy of the database or a backup, a database
   administrator, a stolen service key on its own, and a token merely copied from logs or the
   network. The only trace of its use is a `keeper_recovery_started` event in the account's
   log. It is off by default (`HAYSTASH_KEEPER`), and on only for accounts where the app
   stored a Keeper copy; an app should turn it on only if it accepts all this. See
   [Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default).

Opening a copy with a passkey, the recovery code or the Keeper counts against one shared
limit of recoveries per account per day (5 by default). A person who loses every way that
applies to them loses their locked values for good.

Imported users (from another system, with their old password hashes) have no keys until they
first sign in. That first sign-in **claims** the account: the device makes the keys and the user
gets a recovery code. See [Migrating](MIGRATING.md#users-and-their-passwords).

### Sign-in by your app (tickets)

An app that already signs its users in (Google, Discord, its own passwords) can keep doing so
([SPEC §7, item 17](SPEC.md#7-key-gate-changes)). After its own login check, the app's backend
asks the server, with the service key, for a **ticket** for that user. The browser gives the
ticket to the client, which hands it to the Key Gate in place of a password.

**A ticket says who the user is, and nothing more.** It opens no key and replaces none. It is
good for 60 seconds and for one use; the Key Gate keeps only a hash of it. The user id in it is
the app's own id for that person, and is the value in `owner` columns.

**What holds the keys does not change.** The same things as with a password (see
[Ways into an account's keys](#ways-into-an-accounts-keys)):

- the **device**: its own stored secret plus the Key Gate's share for that device;
- the **recovery code**: the code plus the Key Gate's recovery secret;
- an **approval**: a code shown on the new device and typed on one that is already signed in;
- a **passkey**, and, where the app turned it on, the **Keeper**.

So a ticket on a device used before unlocks with that device's stored secret; on a new device
it gets the answer `new_device`, and the person uses their passkey, approves it or types their
recovery code, as after a password sign-in.

**The first sign-in.** When the account has no keys yet (a user the Key Gate has never seen,
or one imported with `haystash import users --external`), the ticket does not give a session.
It gives a one-time enrolment pass, good for five minutes. With it, the device makes the
user's root key, the device is enrolled as the account's first, and the person is shown a
recovery code once, exactly as at a sign-up. For an imported user this is the claim: their
waiting values are then sealed to them. If that first sign-in is not finished, the next
ticket starts it again.

**Passwords.** An account made through tickets has no password, and the password sign-in
treats it as an unknown email. An account that has a password can also sign in with a ticket.
`HAYSTASH_PASSWORD_SIGNIN=off` closes the password sign-up and sign-in altogether.

The email and name the backend sends with a ticket are for the console's user list only. An
account without an email is listed under `id:<user id>`, which the console shows as "no
email".

What this lets the backend do, and what it cannot, is in
[Security](SECURITY.md#sign-in-by-your-app-tickets).

## Access modes

Each table has one of three modes. Postgres enforces them with row-level security policies the
server writes ([SPEC §4.3](SPEC.md#43-access-modes)).

| Mode | Signed-in users | Visitors (no sign-in) | Your backend (service key) |
|---|---|---|---|
| `private` (default) | Nothing | Nothing | Every row |
| `owner` | Read and change only rows whose `owner` is their id | Nothing | Every row |
| `public_read` | Read every row; change only their own | Read every row | Every row |

- A new table is `private`: unreachable from browsers until you choose a mode.
- `owner` and `public_read` need a column `owner text not null`. Its default is the signed-in
  user's id, so the app does not have to send it; a user cannot change it.
- A table with a locked column must be `private` or `owner`.
- A table the API cannot reach looks like a table that does not exist (`404 not_found`).
- A policy you add by hand cannot widen a user's access to other users' rows: the server's owner
  rule is also installed as a restrictive policy. If you change the server's policies, or a
  lock constraint, by hand, the table shows `policies_intact: false` and the console offers
  **Repair** (`POST /admin/tables/{t}/policies/repair`).
- Each project has its own two Postgres roles for these requests, `hs_user_<id>` and
  `hs_anon_<id>`, so two projects on one Postgres cluster never share one.

## Locking a column

You lock a column in the console, with `haystash lock <table>.<column>`, or with
`POST /admin/tables/{t}/columns/{c}/lock`. Locking cannot be undone.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> DryRun: Lock
    DryRun --> [*]: blockers (nothing changes)
    DryRun --> Converting: confirm
    Converting --> Locking: values become Waiting cells, manifest says "locking"
    Locking --> Locking: sealer seals values of owners with keys
    Locking --> Locked: no Waiting cells left
    Locking --> Locked: purge (Waiting cells set to NULL)
    Locked --> [*]: scrub the table (optional, recommended)
```

1. **Dry run.** A report of what would happen, and nothing changes: how many rows, how many are
   empty, how many will be sealed now (their owner has keys), how many will wait (their owner
   was imported and has not signed in), how many belong to deleted accounts (those values are
   removed), and the **blockers** that stop the lock. Each blocker is explained in
   [Migrating](MIGRATING.md#the-dry-run-blocker-by-blocker).
2. **Converting.** In one transaction, with the table locked against all other use: the column
   becomes `text`, each value becomes a Waiting cell, the check constraint is added, and the
   table's policies are rebuilt. Then the Key Gate signs a manifest with the column as `locking`.
   From this moment devices encrypt every new value.
3. **Sealing.** The server replaces each Waiting cell whose owner has keys with a Sealed cell, in
   batches of at most 500 rows. It runs right after the lock starts, every 60 seconds while any
   column is locking, and at the start of a waiting user's next request once they have keys. It
   never overwrites a newer value the user wrote meanwhile.
4. **Waiting users.** Values of imported users who have not signed in stay as Waiting cells:
   readable in the database, marked, and counted in the console. Each is sealed after that user's
   first sign-in.
5. **Finish.** When no Waiting cell is left, the server tightens the constraint to accept only
   Device and Sealed cells and signs a manifest with the column `locked`. An empty column, or one
   created locked, goes straight to `locked`.
6. **Purge (optional).** To finish without waiting, purge the column: the server first seals
   everything it can, then sets the remaining Waiting cells to `NULL`. **Those values are
   deleted.** A dry run (`{"dry_run": true}`) says how many would be sealed and removed, and
   changes nothing. If an active user has values but no keys on record (an anomaly), purge
   refuses with `purge_incomplete` rather than delete them. A user who signs in while a purge
   runs keeps their values. Purge holds the table exclusively while it looks up the remaining
   owners, which on a very large table takes a while.
7. **Scrub (recommended).** Postgres keeps old versions of updated rows in the table file until
   it reuses the space, so the plaintext from before the lock can still be on disk. Scrub runs
   `VACUUM (FULL, ANALYZE)` on the table, which rewrites it and rebuilds its planner
   statistics (Postgres keeps no statistics samples of a locked column). It needs free disk about the size of the table,
   locks the table while it runs, and may need running again if another transaction was open. It
   cannot reach backups, replicas, or write-ahead logs made before.

After the lock, a value is protected from the moment it was sealed or written by a device. The
honest claim is "unreadable to the server since this date"; the manifest records the date
(`since`).

## What a locked column cannot do

| You cannot | Because | Do instead |
|---|---|---|
| Filter, order or search on it (`eq`, `like`, `order`…) | The server cannot read it (`400 locked_column`; the client refuses before sending) | Filter on other columns; filter on the device after reading |
| Join on it, index it, give it a default, a foreign key or a unique constraint | The same; these block a lock (drop them first) | Keep keys and relations in readable columns |
| Lock the primary key or the `owner` column | Every cell is bound to its owner; rows must stay addressable | Lock the other columns |
| Make the table `public_read` | Only the owner can open a locked value | Use `owner` |
| Change a row's `owner` | A cell opens only for the owner it was made for | Delete the row and insert a new one as the new owner |
| Read it, or write a value, with the service key | Your backend has no user's keys (`403 locked_column` for a non-null value) | Have the user's device write it; the backend may write `null` |
| Rename it, or its table | The name is part of every cell and of the manifest | Drop and recreate; the old name is retired |
| Unlock it | Locking is one-way by design | Drop the column (its name is retired) |
| Share it with another user | Not built in this version | — |
| Trust it against the server | A server that can write the column can swap a user's cells or put in one of its own ([SPEC §2.6](SPEC.md#26-what-a-cell-does-not-protect)) | Treat locked values as confidential, not as tamper-proof |

## Offline tables

> **Frozen (decided 2026-12-09).** Offline tables work and are tested. No new features until
> a user needs them; only fixes are accepted.

An app can ask to keep a user's rows of some tables on the device, so that they can be read and
changed with no network and are synced when it is back. It is optional, per table, and only
for tables where each row belongs to one user (`owner` access).

| What | How it works | Why |
|---|---|---|
| Turning it on | The admin makes a table offline (console or `PATCH /admin/tables/{t}`); the app lists it in `offline.tables` | Nothing changes for tables left as they are |
| Which rows a device gets | Exactly the rows the user could read anyway: the server asks Postgres with the same access rules as for any read | One set of rules, so a device never receives another user's rows |
| Writing | At once on the device; each write waits in an outbox and is sent in order when there is a network, under an id, so a write whose answer was lost is never applied twice | Fast, works offline, no duplicates |
| Two edits of one row | The last one to reach the server wins, field by field; a write the server refuses is dropped and the app is told | Simple and predictable |
| What is kept on the device | The rows as the server holds them: locked columns stay encrypted, and each record as a whole is encrypted again under a key of this device | A copied browser profile shows no values, ordinary columns included |
| Locked columns with no network | Readable while the app stays open after an unlock. After a restart with no network they show as locked until the device reaches the server; new values are sealed so that only the user's keys open them | Opening private values always needs the Key Gate, so revoking a device still works |
| Search and sort | Done on the device, locked columns included once they are open | The server can never do this for locked columns |
| Signing out, a revoked device | The local copy and outbox are deleted (sign-out waits if writes are pending, unless the app says to drop them) | Nothing is left behind for the next person |
| A session that expired | Everything is kept and sent after the same user signs in again | No work is lost |

Limits: the device's encryption protects against copied files and casual inspection, not
against malicious software running as the user in the same browser profile. A device that never
comes back online cannot be told it was revoked. Ordering on the device may differ slightly from
Postgres for text.

## The service key

The service key (`apikey: hsk_…`) is for your backend. It reaches every row of every table,
whatever the access mode: it runs as the database's owning role, which row-level security does
not apply to. For locked columns it sees only cells, and it can write only `null` to them.
`createServiceClient` in the JavaScript client uses it; `isLocked(value)` tells a cell from a
plain value.

The server prints the service key once, at its first start, and keeps only its hash. Rotate it
in the console (**Connect**) or with `POST /admin/keys/rotate`; the old key stops working at
once. It is separate from the **admin token**, which runs the console and admin API and cannot
read or write rows through `/v1`.
