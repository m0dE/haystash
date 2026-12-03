# @haystash/db

The client for Haystash DB: a Postgres database with a data API, where the columns you
**lock** are encrypted on each user's device before they are sent. The server, the database,
its backups and anyone who reads them see only ciphertext for those columns.

It works in browsers and in Node 22. The encryption, the keys and every security check run
in Rust compiled to WebAssembly (`pkg/`); this package adds `fetch`, storage and a query
builder.

## Quick start

```js
import { createClient } from 'https://db.example.com/sdk/db.js' // or '@haystash/db'

const db = await createClient('https://db.example.com', {
  pinned: ['notes.body'],   // refuse to run unless notes.body is locked
})

// New user: the keys are made on this device.
const up = await db.auth.signUp({ email, password, name })
if (up.data?.recoveryCode) showOnce(up.data.recoveryCode)   // even if up.error is set: see below
if (up.error) return showError(up.error)

// Or a returning user.
const r = await db.auth.signIn({ email, password })
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)     // an imported user's first sign-in; even if r.error is set
if (r.error) return showError(r.error)
if (r.data.status === 'new_device') { /* see "A new device" below */ }

const { error } = await db.from('notes').insert({ title: 'Monday', body: 'only I can read this' })
if (error) return showError(error)
const notes = await db.from('notes').select('*').order('created_at', { ascending: false }).limit(20)
if (notes.error) return showError(notes.error)
// notes.data[0].body === 'only I can read this'
```

Every query and every `db.auth` call resolves to `{ data, error }` and never throws for an
error from the server; only a missing argument throws. `error` is `{ code, message, status }`.
The builder has `select insert update delete eq neq gt gte lt lte like ilike in is not order
limit range single maybeSingle`. `is(column, null)` and `not(column, 'is', null)` test for
null. `update` and `delete` need a filter.

`createClient` itself rejects (with a `HaystashError`) when it cannot start safely: the list of
locked columns breaks a rule (below), or this device's stored state is there but unreadable
(`storage_unreadable`). For the second, the app's way out is to clear the site's data for this
server (the user then signs in again, as on a new device). Pin your locked columns so a device
that starts over still refuses a server that claims they are not locked.

If an error says `error.stored === true`, the write itself was stored and only what came
after failed: do not write it again. Any error on a write can carry it; reads never do.
After a `network` error on a write (a timeout included) the app cannot know whether it was
stored. Insert with a primary key the app chooses (a UUID, say), so that sending the same row
again is safe.

A recovery code is created only once. If `signUp` (or an imported user's first `signIn`)
succeeded on the server but this device then failed to save (`storage_failed`) or signed out
meanwhile (`cancelled`), the result has both `data` and `error`: show `data.recoveryCode` to
the user anyway, as the quick start does.

If the server never confirmed the last step of a sign-up (the connection dropped, even after
retrying), the error is `unconfirmed` and `data` is only `{ recoveryCode }`. Nobody is signed
in, and this device kept what it needs. Show the code, then call `signIn` with the same email
and password: if the account was finished, that signs in on this device. If it is refused,
the account was not finished: call `signUp` again with the same password. An unfinished
sign-up can be started again with its password at once, or with any password after 15
minutes.

`signUp`, `signIn`, `recover`, `requestApproval`, `resume` and `newRecoveryCode` run one at a
time, in the order called. `signOut` takes effect at once: it clears the user and the stored
session, and any auth call made before it ends as `cancelled` and signs nobody in (a
recovery code the server already issued is still returned). `signIn`
and `signUp` first sign out whoever is signed in. `onChange` fires once each time
`db.auth.user` changes.

## What "locked" means

The database owner locks a column (in the console or with `haystash lock notes.body`). From
then on:

- Writing a row encrypts that column's value on the device, with a key derived from the
  user's own keys. The server never has that key.
- Reading decrypts it on the device. You get plain values back, as with any other column.
- Only the row's owner can read it, on any of their devices.
- Values that were already in the column when it was locked are sealed to their owner by the
  server, and moved under the owner's device key the first time they read them (in the
  background). The server did see those older values before the lock, and old backups still
  hold them.

The server keeps a signed list of locked columns. The client checks it, remembers what it has
seen, and stops (every call returns the same `manifest_…` error) if the list is forged, for
another project, older than one it has seen, or no longer lists a column it has seen or you
pinned. Pin your locked columns with `pinned`, so that even a brand-new device notices if a
compromised server claims a column is not locked.

## A new device

Signing in on a device the account has not used before returns `status: 'new_device'`. Then
either:

```js
// With the recovery code the user saved at sign-up:
const recovered = await r.data.recover(recoveryCode)
if (recovered.error) showError(recovered.error)

// Or approved from a device that is already signed in:
const asked = await r.data.requestApproval()
if (asked.error) return showError(asked.error)
showToUser(asked.data.code)            // the user types this code on the other device
const approved = await asked.data.done // { data: { user } } once approved, or { error }

// ...and on the signed-in device:
const pending = await db.auth.pendingDevices()
if (!pending.error) await db.auth.approveDevice(pending.data[0].id, typedCode)
```

`db.auth.newRecoveryCode(password)` replaces a lost or exposed recovery code.

## Staying signed in

In a browser the device's own credentials, and the session, are stored encrypted in
IndexedDB under a key the page can use but not read out. `createClient` resumes the session
after a reload with no password (`persistSession`, on by default in browsers, off elsewhere).
The user's keys are never stored: resuming asks the server again, so signing the user out,
suspending them or revoking the device from the server ends it, and the stored session is
deleted. If the server could not be reached while resuming, `db.auth.user` is `null` and the
session is kept; call `db.auth.resume()` to try again (`onChange` fires when it works; it
does nothing while a user is signed in). Only a refusal by the server deletes it.
`signOut()` deletes the stored session (the device stays enrolled). With
`persistSession: false`, `createClient` deletes a session an earlier run stored.

Each request gives up after 30 seconds as a `network` error (option `timeoutMs`, a whole
number of milliseconds up to 600000).

Outside a browser nothing is kept unless you pass `storage` (`{ get, set, delete }`, async,
string values; `get` returns null only for a key never set). That storage receives the
device's credentials (and with `persistSession`, the session) as they are, so protect it.

## Backends

```js
import { createServiceClient, isLocked } from '@haystash/db'

const db = createServiceClient('https://db.example.com', process.env.HAYSTASH_SERVICE_KEY)
const { data, error } = await db.from('notes').select('*')
if (error) throw new Error(error.message)
isLocked(data[0].body) // true: a backend sees ciphertext, and can write only null there
```

## Limits

- **No filtering, ordering or searching on a locked column.** The server cannot read it.
  `eq('body', …)` fails with `locked_column` before any request. Filter on other columns.
- **Losing every device and the recovery code loses the locked data.** Nobody, including the
  database owner, can get it back. Make sure users keep their recovery code.
- Locking protects what the values say, not whether they are genuine. A server that can write
  the column can swap one of a user's locked values for another of theirs, or replace it with
  a value of its own choosing. It cannot read them.
- Row ids, owners, timestamps, the other columns and the rough size of each locked value are
  not hidden.
- A write that is already on its way when a column gets locked is refused, not stored.
