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

// New user: the keys are made on this device. Show the recovery code once.
const { user, recoveryCode } = await db.auth.signUp({ email, password, name })

// Or a returning user.
const r = await db.auth.signIn({ email, password })
if (r.status === 'new_device') { /* see "A new device" below */ }

const { error } = await db.from('notes').insert({ title: 'Monday', body: 'only I can read this' })
const { data } = await db.from('notes').select('*').order('created_at', { ascending: false }).limit(20)
// data[0].body === 'only I can read this'
```

Every query resolves to `{ data, error }` and never throws. `error` is
`{ code, message, status }`. The builder has `select insert update delete eq neq gt gte lt lte
like ilike in is order limit range single maybeSingle`. `update` and `delete` need a filter.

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
await r.recover(recoveryCode)

// Or approved from a device that is already signed in:
const { code, done } = await r.requestApproval()
showToUser(code)        // the user types this code on the other device
await done              // resolves to the user once approved

// ...and on the signed-in device:
const [pending] = await db.auth.pendingDevices()
await db.auth.approveDevice(pending.id, typedCode)
```

`db.auth.newRecoveryCode(password)` replaces a lost or exposed recovery code.

In a browser, this device's own credentials are stored encrypted in IndexedDB, under a key
the page can use but not read out. Sign in again after a reload; the device stays enrolled.
Outside a browser nothing is kept unless you pass `storage` (`{ get, set, delete }`, async,
string values). That storage receives the device's credentials as they are, so protect it.

## Backends

```js
import { createServiceClient, isLocked } from '@haystash/db'

const db = createServiceClient('https://db.example.com', process.env.HAYSTASH_SERVICE_KEY)
const { data } = await db.from('notes').select('*')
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
