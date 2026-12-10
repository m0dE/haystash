# @haystash/db

The client for Haystash DB: a Postgres database with a data API, where the columns you
**lock** are encrypted on each user's device before they are sent. The server, the database,
its backups and anyone who reads them see only ciphertext for those columns.

It works in browsers and in Node 22. The encryption, the keys and every security check run
in Rust compiled to WebAssembly (`pkg/`); this package adds `fetch`, storage and a query
builder.

**Bundle it in production.** Importing the client from a server's `/sdk/` is fine for trying
things out, but it lets that server change the code that holds your users' keys. Install the
package and bundle it with your app. `FINGERPRINTS.json` lists the SHA-384 of every file of the
client; `node scripts/sdk-fingerprints.mjs --verify <server address>` (in the repository)
compares what a server serves with that list.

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
error from the server; only a missing argument throws. `error` is `{ code, message, status }`:
branch on `code` (see [Errors](#errors)). The `message` is for developers and logs, not for
the people using your app: write your own text for each code you handle.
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

`signUp`, `signIn`, `signInWithTicket`, `recover`, `requestApproval`, `resume` and `newRecoveryCode` run one at a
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
another project, older than one it has seen, no longer lists a column it has seen or you
pinned, or moves a column back to an earlier state (`locked` back to `locking`, say). Two
different signed lists with one version number (`manifest_equivocation`) stop that client
too, until it is reloaded; the columns the refused list names are remembered, and a later,
higher version that covers everything seen is accepted as usual. Pin your
locked columns with `pinned`, so that even a brand-new device notices if a compromised server
claims a column is not locked.

What the client remembers is shared by every tab of the browser (and every user of it), and
tabs never overwrite each other's knowledge: before every query a tab reads what the others
stored and merges it in, and stores only a merge, under a Web Lock. A tab that was open before
a column was locked learns of the lock from the tab that saw it, and fetches the new list
before it sends anything: whenever its list is older, lacks a column another tab has seen, or
shows one in an earlier state. Where there are no Web Locks (Node 22), each write is read back,
and merged and written again if another writer got in between.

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

The approval code is six groups of four characters, made on the new device: the first four
groups come from its own keys, the last two are a secret that never leaves its screen. The
signed-in device checks the first part against the request the server lists, and seals the
user's keys with the second part, so a server can neither slip a device of its own into the
approval nor hand the new device keys of its choosing. A typo in the first part is refused on
the signed-in device (`approval_failed`); keys that arrive sealed with anything but this
device's code (a typo in the second part, or a server's forgery) end the request with
`approval_abandoned`: call `requestApproval()` again for a new code.

`db.auth.newRecoveryCode(password)` replaces a lost or exposed recovery code. For an account
that signs in through your app (below) there is no password: pass a fresh ticket instead,
`db.auth.newRecoveryCode({ ticket })`.

A device that was removed from the account (revoked by the user or the database owner) is not
stuck: the next `signIn` with the right password answers `new_device`, so the person recovers
or is approved again, as on any new device. Its old factors are not deleted on the server's
word: they are kept (marked refused, and still tried at the next sign-in, in case the server
lied) until recovery or approval completes, which replaces them. The same holds when the
server names another user for this email. Recovery stores the new factors under the email the
person typed, never one the server sends. A `signUp` the app makes for an email whose factors
this device already holds (the account was deleted and made again) stores the new factors and
keeps the earlier ones aside (the five most recent), and a sign-in uses whichever record
belongs to the account the server names, so the old account stays reachable too; a sign-in the server answers as a first sign-up is refused
(`claim_refused`) and changes nothing.

The name the other device sees in `pendingDevices()` is `deviceName`, by default the browser
and system ("Chrome on Linux", "Safari on iPhone"), or "Node.js".

When the account has a passkey (below), `r.data.hasPasskey` is `true` and
`r.data.usePasskey()` opens the keys with it; offer that first, then approval, then the code.
With the Keeper (further below), `r.data.hasKeeper` and `r.data.useKeeper({ idToken })`.

## Passkeys

A passkey can take the place of the recovery code: one fingerprint or face prompt when it is
set up, one on each new device, nothing to write down. It does not sign anyone in; it opens the
keys after the person has signed in. Read its limits in
[`docs/db/SECURITY.md`](../../docs/db/SECURITY.md#passkeys) (the passkey provider is trusted; a
passkey works only on your site's own address; browser support is uneven).

```js
// After the first sign-in, which still returns r.data.recoveryCode:
if (await db.auth.passkeys.supported()) {
  // from a click (a button), not on page load:
  const p = await db.auth.addPasskey({ name: 'Zoe' })
  if (p.error) showOnce(r.data.recoveryCode)    // passkey_unsupported, passkey_cancelled, …
} else {
  showOnce(r.data.recoveryCode)
}

// On a new device:
if (r.data.status === 'new_device' && r.data.hasPasskey) {
  const u = await r.data.usePasskey()           // resolves like recover(code)
  if (u.error) { /* passkey_cancelled, passkey_failed: offer approval or the code */ }
}
```

| Call | Result |
|---|---|
| `db.auth.passkeys.supported()` | `Promise<boolean>`: the browser has WebAuthn and does not say the needed extension (PRF) is missing. `false` outside a browser. A `true` is not a promise: the passkey that gets made may still lack it. |
| `db.auth.addPasskey({ name })` | Signed in; call it from a click. `{ data: { id } }`. Makes a passkey (the browser's passkey chooser shows the email the person signed in with, or `name` for an account without one), asks it once more for its secret answer, and seals the copy with that answer, so what is stored is known to open later. Errors: `passkey_unsupported` (no WebAuthn, or the passkey gives no answer; nothing is stored), `passkey_cancelled`, `passkey_exists`, `not_signed_in`. Success means the server accepted the copy; keep offering a second way back (the recovery code or another device). |
| `db.auth.listPasskeys()` | `{ data: [{ id, name, created, lastUsed }] }`. |
| `db.auth.removePasskey(id)` | Removes it from the account (not from the person's password manager). |
| `r.data.usePasskey()` (new device) | Resolves like `recover(code)`. Errors: `no_passkey`, `passkey_cancelled`, `passkey_failed` (the passkey answered but the copy did not open). |

Options: `createClient(url, { passkeys: { rpId, rpName } })`, both optional. `rpId` is the
site the passkey belongs to, by default the page's host name; a passkey works only there.
`credentials` replaces `navigator.credentials` (for tests). Outside a browser every passkey
call is `passkey_unsupported`.

The passkey's secret answer goes from the browser straight into the client's Rust code; it is
never stored, logged or sent. An account holds up to 10 passkeys.

A first sign-in still returns `recoveryCode`. Show it only when the passkey is unsupported or
declined; a code that is never shown is simply never used, and `newRecoveryCode` gives a new
one later.

## The Keeper (optional)

> **Frozen (decided 2026-12-09).** The Keeper works and is tested, and stays off by default. No
> new features until a user needs it; only fixes are accepted.

Only for apps that sign people in with Google or Apple, on a server with `HAYSTASH_KEEPER=on`
and a Keeper running. **A much weaker promise than a passkey or the recovery code, and this
version of the Keeper is not sealed.** For an account with a Keeper copy, each of these can
open the person's keys on their own: whoever controls their Google or Apple account; your
backend, if it acts dishonestly (it runs the sign-in, so it can get a token for a key of its
own); whoever runs the Keeper, with the service key or a stolen ticket. Read
[`docs/db/SECURITY.md`](../../docs/db/SECURITY.md#the-keeper-a-weaker-promise-off-by-default)
first.

```js
const db = await createClient(url, { keeper: { url: 'https://keeper.example.com' } })

const nonce = await db.auth.keeperNonce()          // pass it to your Google or Apple sign-in
const idToken = await googleSignIn({ nonce })      // your own code
await db.auth.setKeeper({ idToken })               // signed in: stores the Keeper copy

// On a new device, after keeperNonce() and a sign-in with that nonce:
const u = await r.data.useKeeper({ idToken })      // resolves like recover(code)

await db.auth.removeKeeper()
```

- `keeper.url` comes from your code, never from the server; `https`, or `http` for
  `localhost` and `127.0.0.1`.
- `db.auth.keeperNonce()` → `Promise<string>`: makes a one-time key and returns the nonce for
  it. Pass it to Google or Apple as it is. The id token that comes back is then good only with
  this page's key, so a copy of it taken from logs or the network opens nothing. (It does not
  stop a backend that runs the sign-in itself from getting a token for a key of its own.)
- A person's Keeper secret never changes: if it may have leaked, `removeKeeper()` shuts it
  out; setting the Keeper copy again does not.
- Errors: `keeper_off`, `keeper_not_set`, `keeper_refused` (the Keeper did not accept the
  token), `keeper_failed`, `keeper_unconfigured` (no `keeper.url`).

## Your app's own sign-in (tickets)

If your app signs its users in itself (Google, Discord, its own passwords), it can keep doing
that and skip `signUp` and `signIn`. After your own login check, your backend asks for a
one-time **ticket** for that user, and the browser signs in with it. A ticket says who the user
is, works once, for 60 seconds, and opens no key: keys still come from this device, the
recovery code or an approval.

On the backend:

```js
import { createServiceClient } from '@haystash/db'

const service = createServiceClient('https://db.example.com', process.env.HAYSTASH_SERVICE_KEY)
// `me` is the user YOUR session proves; never take the id from the request.
const { data, error } = await service.auth.createTicket({ id: me.id, email: me.email, name: me.name })
// data.ticket goes to that user's browser; error.code: invalid_id, user_suspended, user_deleted, …
```

`id` is your app's user id (letters, digits, `_` and `-`, up to 64 characters); it is the
Haystash user id, the value in `owner` columns. `email` and `name` are optional and only shown
in the console.

In the browser:

```js
const r = await db.auth.signInWithTicket({ userId, ticket })
if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)   // the first time only; even if r.error is set
if (r.error) return showError(r.error)                    // wrong_user, …
if (r.data.status === 'new_device') { /* approval or recovery, as in "A new device" */ }
```

It resolves like `signIn`. `recoveryCode` is there the first time, when this device became the
account's first. `db.auth.user` is `{ id, email: null }`: your app already knows the email. The
client refuses with `wrong_user` when the server names anyone other than `userId`, and keeps
this device's factors under `userId`, never under an id the server sends. A device that holds
factors for `userId` never starts the account over: a server answer that it has no keys is
refused.

A ticket works once. If the sign-in fails because the ticket was used or had expired, or with
`device_revoked`, ask your backend for a new ticket and call again. A stored session resumes as
usual, so a ticket is needed only when there is none. When your app signs the person out, call
`db.auth.signOut()`: the Haystash session does not end with yours.

Anyone with the service key can mint a ticket for any user; read the Security page's section
on tickets ([`docs/db/SECURITY.md`](../../docs/db/SECURITY.md#sign-in-by-your-app-tickets))
before relying on this.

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

**When the session ends on the server** (the database owner signs the user out or suspends
them, the device is revoked, or the session expires), the call that finds out returns
`unauthorized` (status 401), whichever part of the server answered, and the client signs itself
out at once: `db.auth.user` becomes `null`, the stored session is deleted and `onChange(null)`
fires once. React to `onChange` (show sign-in); there is nothing to call. A 401 for a session
that is no longer this device's (someone else signed in here meanwhile) changes nothing.

Each request gives up after 30 seconds as a `network` error (option `timeoutMs`, a whole
number of milliseconds up to 600000).

Outside a browser nothing is kept unless you pass `storage` (`{ get, set, delete }`, async,
string values; `get` returns null only for a key never set). That storage receives the
device's credentials (and with `persistSession`, the session) as they are, so protect it.

In Node, `fileStorage(path)` keeps them in one file, so a script stays the same device from
run to run (and, with `persistSession: true`, stays signed in):

```js
import { createClient, fileStorage } from '@haystash/db'

const db = await createClient(url, { storage: fileStorage('./.haystash-device.json'), persistSession: true })
```

The file is created readable by its owner only (mode 0600) and replaced atomically on every
write. It is not encrypted: anyone who can read it can act as this device (with the password,
or with the stored session), so keep it out of version control and backups you share. Run
one process per file at a time.

## Showing what the server stores

```js
const { data, stored, error } = await db.from('notes').select('*').includeStored()
// data[0].body   === 'only I can read this'
// stored[0].body === 'hs1.k.1.Xq3V…'   (the cell the database holds)
```

`includeStored()` adds `stored`: the same rows, in the same order, exactly as the server sent
them, from the same response (no extra request; `data` is opened and settled as usual). With
`single()` or `maybeSingle()` it is one row or `null`. Use it to show users, or yourself, what
the server, its backups or anyone who copies the database can see. It is for selects only; a
backend's `stored` equals its `data`.

## Backends

```js
import { createServiceClient, isLocked } from '@haystash/db'

const db = createServiceClient('https://db.example.com', process.env.HAYSTASH_SERVICE_KEY)
const { data, error } = await db.from('notes').select('*')
if (error) throw new Error(error.message)
isLocked(data[0].body) // true: a backend sees ciphertext, and can write only null there
```

`db.auth.createTicket({ id, email, name })` mints a one-time sign-in ticket for a user of an app
that signs its users in itself (see [Your app's own sign-in](#your-apps-own-sign-in-tickets)).

## Errors

`error.code` is one of these (typed in `index.d.ts`); `status` is the HTTP status, or 0 when
the client refused before sending anything. Messages are for developers and logs, not for end
users.

| Code | When | What the app should do |
|---|---|---|
| `invalid_credentials` | Wrong email or password (an unknown email looks the same). 401. | Say the email and password do not match. |
| `wrong_user` | `signInWithTicket`: the server named a user other than `userId`. Nobody is signed in. | Check that your backend minted the ticket for this user; get a new ticket. |
| `password_signin_off` | `signUp` or `signIn` on a server with `HAYSTASH_PASSWORD_SIGNIN=off`. 403. | Sign in through your app with a ticket. |
| `invalid_id`, `user_suspended`, `user_deleted` | `service.auth.createTicket`: the id is not valid (400), the account is suspended (403), or it was deleted (409; ids are not reused). | Do not sign this person in to Haystash; for `invalid_id`, fix the id you send. |
| `email_taken` | `signUp` with an email that already has an account. 409. | Offer to sign in instead. |
| `too_many_attempts` | Too many failed attempts for this email, or too many requests. 429. | Ask the person to wait a few minutes. |
| `unauthorized` | The session ended on the server (signed out, suspended, device revoked, expired). 401. The client has signed out. | Show sign-in (react to `onChange(null)`). |
| `device_incomplete` | This device's sign-up was never finished. 403. | Ask the person to create the account again with the same email and password. |
| `device_revoked` | The server refused this device as revoked. Rare: `signIn` answers `new_device` instead. 403. | Sign in again. |
| `forbidden` | The server refused: account suspended or deleted, invite-only sign-up. 403. | Show that the account cannot be used; contact the operator. |
| `bad_request` | The server refused the input, for example a password under 10 characters. 400. | Show what to fix (the message says, for you). |
| `network` | The server could not be reached, or did not answer in time. | Offer to try again (writes: see `stored` above). |
| `cancelled` | `signOut` was called while this auth call was running. | Nothing; show a recovery code if `data` has one. |
| `unconfirmed` | A sign-up's last step was never confirmed. | Show `data.recoveryCode`, then sign in. |
| `storage_failed`, `storage_unreadable` | This device's storage is full, blocked, or unreadable. | Ask the person to free space, or clear the site's data and sign in as a new device. |
| `session_refused`, `resume_failed` | `resume` was refused (the stored session is deleted), or could not finish. | Show sign-in; or retry `resume()`. |
| `not_signed_in` | A locked value or an account call needs a signed-in user. | Show sign-in. |
| `recovery_failed`, `approval_failed` | The recovery code, or the typed approval code, was not accepted (or the server answered with an approval request that is not this device's). | Ask the person to check the code. |
| `passkey_unsupported` | This browser, or the passkey made, cannot give the secret answer a passkey needs; or not a browser. Nothing was stored. | Show the recovery code instead. |
| `passkey_cancelled` | The person closed the browser's passkey prompt. | Offer it again, or the code. |
| `passkey_exists` | `addPasskey`: this passkey is already on the account. 409. | Nothing to do. |
| `no_passkey`, `passkey_failed` | `usePasskey`: the account has no passkey; or the passkey answered but the copy did not open. | Offer approval or the recovery code. |
| `keeper_off`, `keeper_not_set`, `keeper_refused`, `keeper_failed`, `keeper_unconfigured` | The Keeper: off on the server (403); no Keeper copy on the account (404); the Keeper refused the token; any other Keeper failure; no `keeper.url` given. | Offer the other ways in; for `keeper_unconfigured`, fix the options. |
| `approval_abandoned` | The new device received keys that do not open with the code it shows (the second half was mistyped, or the server forged them): the request is given up. | Ask for approval again: a new code is shown. |
| `locked_column` | A filter or ordering on a locked column (in any state, dropped included), or a server refusal of a locked value. | Fix the query: filter on other columns. |
| `locked_primary_key` | The server names a locked column as the table's primary key. Its rows are refused and nothing is settled, so no opened value can be sent back as a "key". | Stop and tell the operator: an honest server never does this. |
| `bad_cell` | A locked value could not be opened: nothing is returned. | Report it; the data on the server is not what this user wrote. |
| `invalid_value`, `invalid_rows`, `owner_mismatch` | A value does not fit its column; rows are not objects; a row with locked values belongs to someone else. | Fix the write. |
| `account_not_active` | The account is suspended or not yet active. 403. | As `forbidden`. |
| `bad_query`, `bad_filter`, `bad_table`, `filter_required`, `not_one_row` | A builder mistake, or `single()` got another number of rows. | Fix the code. |
| `manifest_refresh_failed` | The newer list of locked columns (the server's, or one another tab of this browser has seen) could not be fetched; nothing was read or sent. | Retry; a write with `stored: true` was saved. |
| `manifest_bad_signature`, `manifest_gate_key_changed`, `manifest_wrong_project`, `manifest_rollback`, `manifest_downgrade`, `manifest_pin_missing`, `manifest_malformed`, `manifest_state_backwards`, `manifest_equivocation`, `bad_pin` | The list of locked columns breaks a rule (above): the client has stopped. | Stop and tell the operator. A development server reset at the same address also causes this: clear the site's data. |
| `not_offline` | `db.local(table)` for a table not in `offline.tables`, or not offline on the server. | Make the table offline (console), or list it. |
| `pending_writes` | `signOut()` while local writes have not reached the server. | Sync first (`db.sync.now()`), or ask the person and call `signOut({ discardPending: true })`. |
| `keys_closed` | A locked value written offline on a device that was never unlocked since it was set up. | Sign in once online. |
| `row_gone`, `depends_on_refused` | In `db.sync.on('error')`: an offline update or delete whose row was deleted elsewhere (404); a write dropped with the refused insert of its row. | Tell the person the change was not kept. |
| `resync_required` | The server will not continue from this device's cursor (410); the client pulls everything again by itself. | Nothing. |
| `column_dropped`, `op_expired` | In `db.sync.on('error')`: a pending value for a column dropped on the server was taken out (the write still went); a write sent over 29 days ago with no known outcome was dropped. | Tell the person what was not kept. |
| `storage_key_lost` | In `db.sync.on('error')`: this device lost the key of its local copy, so the copy and its pending writes were deleted. | Tell the person; the rows are pulled again. |
| `bad_cell` (sync) | In `db.sync.on('error')` with `table` and `pk`: a row from the server holds a value that is not a cell, or does not open; it was skipped. | Report it; the rest syncs. |
| `conflict`, `not_found`, `gate_error`, `bad_response`, `unexpected`, `http_<status>`, others | Anything else, with the server's own code when it sent one. | Show a generic failure; log the message. |

## Offline tables

> **Frozen (decided 2026-12-09).** Offline tables work and are tested. No new features until
> a user needs them; only fixes are accepted.

Optional, per table: `createClient(url, { offline: { tables: ['notes'] } })` keeps the user's
rows of those tables on the device. `db.local('notes')` reads and writes them with no network
(`insert`, `update`, `delete`, `select({ where, search, order, limit })`, `subscribe`), and
`db.sync` (`status`, `on('error' | 'status' | 'change')`, `now()`) syncs them. Locked columns
stay encrypted on the device as on the server, and every record is encrypted again under a key
of this device. See [API.md](../../docs/db/API.md#offline-tables) and
[SPEC §8.1](../../docs/db/SPEC.md#81-offline-tables-client).

## Limits

- **No filtering, ordering or searching on a locked column.** The server cannot read it.
  `eq('body', …)` fails with `locked_column` before any request. Filter on other columns.
- **Losing every device, every passkey and the recovery code loses the locked data.** Nobody,
  including the database owner, can get it back. Make sure users have a passkey or keep their
  recovery code.
- Locking protects what the values say, not whether they are genuine. A server that can write
  the column can swap one of a user's locked values for another of theirs, or replace it with
  a value of its own choosing. It cannot read them.
- Row ids, owners, timestamps, the other columns and the rough size of each locked value are
  not hidden.
- A write that is already on its way when a column gets locked is refused, not stored.
