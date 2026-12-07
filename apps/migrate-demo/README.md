# Move an existing app to Haystash DB and lock its private columns

*A runnable walkthrough for a developer who already has an app, users and data. A small game
community on MongoDB moves to Haystash DB: its players keep their passwords, and the private
parts of their profiles end up encrypted on their own devices.*

The app is **Lanternfall**, a made-up online game with a community site. It has two MongoDB
collections:

| Collection | Fields |
|---|---|
| `users` | `email`, `passwordHash` (bcrypt), `username`. Dee signs in with Discord, so hers is empty. |
| `profiles` | Public: `displayName`, `level`, `bio`. Private, only the player should see them: `realName`, `birthDate`, `privateNotes`. |

## The story

**Before.** The app checks passwords itself and reads profiles straight from MongoDB. Everything
is plain text: anyone with database access, a dump or a backup reads every player's real name,
birthday and private notes.

**The move.** The `haystash` tool (`packages/cli`) reads MongoDB and never writes to it.

1. The players go to the Key Gate with their bcrypt hashes: same id (the old `_id` as hex), same
   email, same password. Dee has no hash and is skipped.
2. `profiles` becomes a Postgres table, each row owned by its player. Dee's row is skipped, as
   she cannot sign in to Haystash this way; the old app keeps serving her.
3. Access is set to `owner`: each signed-in player reaches only their own row.
4. `realName`, `birthDate` and `privateNotes` are locked: a dry run first, then the lock.
   Nobody has keys yet, so every value **waits** for its owner, still readable in Postgres and
   marked `hs0.`.

**After.** Ada signs in with her **old password**. That first sign-in claims her account: her
device makes her keys, she gets a recovery code, and the Key Gate swaps her bcrypt hash for its
own. The server seals her waiting values to her; when her app reads them, the client opens
them and writes them back encrypted under her device's key (`hs1.k.`). From then on Postgres
holds only ciphertext for her. Bo and Cy wait until they sign in.

## Run it

You need what the [Haystash DB quickstart](../../docs/db/README.md#try-it-in-five-minutes)
needs (Rust, Node 22, Postgres 15 or later), plus `mongod`.

```sh
# Once
(cd packages/cli && npm ci) && (cd apps/migrate-demo && npm ci)

# Terminal 1: a Haystash DB server just for this (its own database, data directory and port)
PORT=7450 HAYSTASH_DEV_DB=haystash_migrate HAYSTASH_DATA_DIR=.haystash-db/migrate scripts/db-dev.sh

# Terminal 2: the old app's MongoDB, on a spare port with a throwaway data directory
mongod --port 27027 --bind_ip 127.0.0.1 --dbpath "$(mktemp -d)" --quiet

# Terminal 3
cd apps/migrate-demo
node seed.mjs          # fill MongoDB: 4 players, 4 profiles
node before.mjs        # the old app signs Ada in; what MongoDB holds
node migrate.mjs       # import users and profiles, set access, lock the private columns
node after.mjs ada     # Ada signs in with her old password; what Postgres holds before and after
node after.mjs bo      # the same for Bo (cy is the third player who can sign in)
```

The scripts read `MONGO_URL` (default `mongodb://127.0.0.1:27027/lanternfall`), `HAYSTASH_URL`
(default `http://127.0.0.1:7450`), `HAYSTASH_ADMIN_TOKEN` (default: read from
`HAYSTASH_DATA_DIR`, `.haystash-db/migrate`), and `HAYSTASH_PG_URL`, only to show what Postgres
holds (default `postgres://haystash_server@127.0.0.1:54329/haystash_migrate`). `after.mjs` keeps
each player's device in `.state/<player>.json`, so running it again is the same device. Delete
that file after a first sign-in and the player is on a "new device" that needs the recovery code,
as in a real app.

`migrate.mjs` runs once. Run again, it stops before sending anything, because the table is
already there and a lock cannot be undone. To start over, stop the server, then from the
repository root drop its database and remove its data directory and the device files, start the
server again and run `seed.mjs` and `migrate.mjs`:

```sh
psql postgres://haystash@127.0.0.1:54329/postgres -c 'DROP DATABASE haystash_migrate WITH (FORCE)'
rm -rf .haystash-db/migrate apps/migrate-demo/.state
```

## What you see

From a real run. After `migrate.mjs`, the counts the console shows:

```
Locked columns:    0 locked, 3 still locking (8 values waiting)
Imported users:    3 not signed in yet

column        state    on devices  sealed  waiting
birthDate     locking  0           0       3
privateNotes  locking  0           0       2        (Bo's notes are empty: they stay NULL)
realName      locking  0           0       3
```

`after.mjs ada`, cut short:

```
== What Postgres holds now
owner                     displayName  realName                birthDate                        privateNotes
6b16c3c6505d308cc37903c3  Ada Quill    hs0."Ada Okafor-Lind"   hs0."1994-03-12T00:00:00+00:00"  hs0."Moved flats in May; please never sh…

== ada@lanternfall.example signs in with the password from the old app
  status: signed_in   user id: 6b16c3c6505d308cc37903c3 (the old MongoDB _id)
  First sign-in since the move: the account was claimed. …

== The app reads the player's profile
  What the app sees (opened on this device):
    {"birthDate":"1994-03-12T00:00:00+00:00","displayName":"Ada Quill","level":31,"privateNotes":"Moved flats…","realName":"Ada Okafor-Lind"}
  What the server sent for the same row:
    {"displayName":"Ada Quill","level":31,"realName":"hs1.s.1.NE6gQ1lJ…","birthDate":"hs1.s.1.uUBeL6PQ…",…}

== The old password still works
  sign out, sign in again with the same password: signed_in

== What Postgres holds now
6b16c3c6505d308cc37903c3  Ada Quill    hs1.k.1.9aPtN_uloyOO…   hs1.k.1.Koxv-YOF6-7q…   hs1.k.1.UvJVOMjrvK83…
6b16c3c6505d308cc37903c4  Bo Wren      hs0."Bodil Wrenfield"   hs0."2001-11-02T00:…    NULL
```

The three cell kinds ([Concepts](../../docs/db/CONCEPTS.md#what-the-database-stores-cells)):
`hs0."…"` **Waiting**, plain text marked as waiting; `hs1.s.…` **Sealed** by the server to the
owner's public key; `hs1.k.…` **Device**, encrypted on the owner's device. Only the owner's
device opens the last two. A value settles to a Device cell when the owner's app reads it, so
a column the app never selects stays Sealed (still unreadable to the server).

## What changes in the app's code

`old-app.mjs` and `new-app.mjs` are the two versions. Reading a profile, before:

```js
// MongoDB: the app checks the password and filters by user itself
const user = await db.collection('users').findOne({ email })
if (!user || !(await bcrypt.compare(password, user.passwordHash))) return null
const profile = await db.collection('profiles').findOne({ userId: user._id })
```

After:

```js
import { createClient } from '@haystash/db'

const db = await createClient(HAYSTASH_URL, {
  pinned: ['profiles.realName', 'profiles.birthDate', 'profiles.privateNotes'],  // refuse to run unless locked
})
const r = await db.auth.signIn({ email, password })        // the same password as before
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)    // the first sign-in after the move only
const { data: profile } = await db.from('profiles')
  .select('displayName, level, realName, birthDate, privateNotes')
  .single()                                                // owner access: only their own row
```

What else changes:

- **Sign-in moves to the Key Gate.** The app no longer stores or checks password hashes. The
  first sign-in returns a recovery code the app must show once. On a new device, `signIn`
  answers `new_device`: the player approves it from another device or types the recovery code
  ([API](../../docs/db/API.md)).
- **Your backend can no longer read the locked columns.** A support tool, a moderator page or a
  job that used `realName` sees ciphertext. Lock only what only the player needs.
- **No server-side filtering, sorting, indexes or search on a locked column.** `displayName`,
  `level` and `bio` stay ordinary columns for that.
- **Players without a password hash** (Dee) are not moved this way. Either keep serving them
  from the old database, or keep your own sign-in for everyone and import the users with
  `--external` ([Migrating](../../docs/db/MIGRATING.md#apps-with-their-own-sign-in)).

## The honest limits

From [Migrating](../../docs/db/MIGRATING.md) and [Security](../../docs/db/SECURITY.md#known-limits):

- **Not audited.** Haystash has had no external security audit ([SECURITY.md](../../SECURITY.md)).
  Do not move production data until it has.
- **The old copies are not touched.** The private fields stay readable in MongoDB, its backups
  and its replicas until you remove them there. Haystash only reads the source.
- **Readable before the lock means possibly readable for good.** Between the import and the
  lock, the Haystash Postgres held these values as plain text, and they may survive in its
  backups, write-ahead logs, replicas and old table pages. Scrub (`POST
  /admin/tables/profiles/scrub`, once nothing is waiting) removes old row versions from the
  table file only; the test here checks the table's live rows, not those pages. The claim is "unreadable to the server since the lock".
- **Waiting values stay readable** in Postgres, marked `hs0.`, until each owner first signs in.
  Players who never come back keep them readable until you purge the column (console, **Purge
  waiting values**), which deletes their values.
- **An imported account is claimed with the password alone.** Whoever signs in first with it
  creates the keys and sees the recovery code. A second factor the old app had is not checked.
- **There is no unlock.** A locked column can only be dropped with its values. Try the whole
  procedure on a copy first and keep the old database serving until the new one is checked.
- **Confidential, not tamper-proof.** A compromised server or database administrator cannot read
  a locked value but can replace one, or swap one player's cells within a column.

## Test

```sh
cargo build -p haystash-db                 # the test starts its own server from target/debug
node --test apps/migrate-demo/test/        # or: scripts/test-db.sh --only migrate-demo
```

It starts its own mongod (random port, temporary data directory) and its own server (a fresh
database on the `scripts/pg-dev.sh` cluster), runs seed, before, migrate and after, and checks
that imported players sign in with their old passwords, that their private fields read back
opened for them, that Postgres holds none of those values in plain text once they have signed in
(only the values of players who have not, as Waiting cells), and that a second `migrate.mjs` is
refused and changes nothing.
