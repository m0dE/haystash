# Haystash DB

*This page is for a developer deciding whether to try Haystash DB, and for anyone who wants the
short version before reading the rest. It says what the product is and is not, walks through a
five-minute trial on your own machine, compares it with the usual alternatives, and links to
the other pages.*

## What it is

Haystash DB is a Postgres database with a data API, sign-in, and a JavaScript client, like
Supabase or Neon. You can mark the columns that hold personal data as **locked**. A locked
value is encrypted on the user's own device with a key the server never holds, so the database,
its backups, the server, and anyone who copies any of them see only ciphertext for that column.

Everything else is ordinary Postgres: you can connect with `psql`, other columns stay readable
and queryable, and access to rows is enforced by Postgres row-level security that the server
writes for you.

## What it is not

- **Not audited.** Nobody outside the project has reviewed the code. Two internal reviews were
  run and what they found was fixed ([Security](SECURITY.md#independent-review)); that is not an
  audit. Do not put production data in it until someone outside has reviewed it.
- **Not a way to search private data.** The server cannot filter, sort, index, join or search on
  a locked column, because it cannot read it. See [Concepts](CONCEPTS.md#what-a-locked-column-cannot-do).
- **Not protection against your own app.** The app's code runs on the device with the user's
  keys. A malicious app update can read what the user can read.
- **Not integrity against the server.** A compromised server cannot read a locked value, but it
  can replace one, as with any column. See [Security](SECURITY.md).
- **Not for values the server must read.** Email addresses used for sign-in, anything a backend
  job must process, values shared between two users: none of these can be locked in this version.
  a private pilot assessment is a worked example of how little of a real app fits.
- **Not highly available.** One server process and one Postgres. There is no cluster mode.

## Hosted or self-hosted

Today you run it yourself: one server beside your Postgres ([Self-hosting](SELF_HOSTING.md)).
Haystash can also run it for you: sign up, create a project, copy its address and backend key
into your app; each project gets its own Postgres (the hosted service, the dashboard in
the hosted dashboard). The hosted service is invite-only and not yet running publicly; the site's
`hosted.html` describes it, and [Security](SECURITY.md#when-haystash-hosts-your-project) says
what Haystash as host can and cannot see.

## Try it in five minutes

You need: this repository, Rust, Node 22, and Postgres 15 or later installed (the helper scripts
use its `initdb`, `pg_ctl` and `psql`). Every command below was run on Linux against a real
server, with another database name, data directory and port so as not to disturb other work on
the same machine; the output is from that run.

### 1. Start Postgres and the server

```sh
scripts/db-dev.sh
```

This starts a private Postgres on `127.0.0.1:54329` (`scripts/pg-dev.sh`), creates a role
`haystash_server` that can log in and create roles but is not a superuser, and a database
`haystash_dev` owned by it, then builds the server (a debug build) and starts it with the
example app on. On its first start the server prints two secrets:

```
Admin token: <32 characters>
  (stored in .haystash-db/dev/admin.token; read it there later)
Service key: hsk_<43 characters>
  (shown only this once: only its hash is kept; copy it now, or rotate it later in the console)

Haystash DB is running
  Console:     http://127.0.0.1:7400/console/
  Example app: http://127.0.0.1:7400/journal/
  API:         http://127.0.0.1:7400  (data API /v1, Key Gate /gate)
  Admin token: <32 characters>
  Data:        .haystash-db/dev
Ctrl-C stops the server.
```

The admin token opens the console and the admin API. The service key is for your backend. The
data directory (`.haystash-db/dev`) holds the Key Gate: users, devices and the signed list of
locked columns. **Losing it locks every user out of their locked data for good.**

`HAYSTASH_DEV_DB`, `HAYSTASH_DEV_ROLE`, `HAYSTASH_DATA_DIR` and `PORT` change the names, the
directory and the port. The script prints the admin token at every start, which is for
development only. To run the server without it, see [Self-hosting](SELF_HOSTING.md#running-the-binary-yourself)
and [the Postgres role it needs](SELF_HOSTING.md#the-postgres-role).

### 2. Create a table and lock a column in the console

Open <http://127.0.0.1:7400/console/> and paste the admin token.

1. **Tables → Create table.** Name it `notes`. Keep access **Owner** (each signed-in user reaches
   only their own rows). The dialog suggests two columns, `title` and `body`, with **Lock**
   ticked on `body`. Untick it for now, so you can see the lock procedure. Create.
2. On the table's **Columns** tab, press **Lock** on `body`. The console runs a dry run and shows
   what would happen to each existing row and anything that blocks the lock. Type
   `notes.body` to confirm and press **Lock column**. On an empty table it is locked at once.

![The lock dry run in the console: what happens to each row, before anything changes](../../apps/console/shots/04-lock-dry-run-desktop-light.png)

On a table that already has rows, the column then shows its progress while values are sealed:

![A column that is locking, with sealed and waiting counts](../../apps/console/shots/06-columns-locking-desktop-dark.png)

The same two steps without the console:

```sh
TOKEN=$(cat .haystash-db/dev/admin.token)
curl -s -X POST http://127.0.0.1:7400/admin/tables -H "x-admin-token: $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name":"notes","access":"owner","columns":[{"name":"title","type":"text"},{"name":"body","type":"text"}]}'
curl -s -X POST http://127.0.0.1:7400/admin/tables/notes/columns/body/lock -H "x-admin-token: $TOKEN" \
  -H 'content-type: application/json' -d '{}'
# {"manifest_version":1,"state":"locked"}
```

### 3. Read and write it from the client

In a scratch directory:

```sh
npm init -y && npm install /path/to/haystash/packages/db
```

`quickstart.mjs`:

```js
import { createClient, fileStorage } from '@haystash/db'

const db = await createClient(process.env.HAYSTASH_URL, {
  pinned: ['notes.body'],                     // refuse to run unless notes.body is locked
  storage: fileStorage('./device.json'),      // this script stays one device between runs
  persistSession: true,                       // and stays signed in
})

if (db.auth.user) {
  console.log('resumed as', db.auth.user.email)
} else {
  const up = await db.auth.signUp({ email: 'ada@example.com', password: 'correct horse battery', name: 'Ada' })
  if (up.error) throw new Error(up.error.message)
  console.log('recovery code (show it once):', up.data.recoveryCode.slice(0, 4) + '…')
}

const ins = await db.from('notes').insert({ title: new Date().toISOString(), body: 'only I can read this' })
if (ins.error) throw new Error(ins.error.message)

const { data, stored, error } = await db.from('notes').select('title, body').order('title').includeStored()
if (error) throw new Error(error.message)
console.log(data.length, 'notes; the last one:')
console.log(data.at(-1))     // what the app sees
console.log(stored.at(-1))   // what the server sent, and what Postgres holds
```

Run it twice:

```
$ export HAYSTASH_URL=http://127.0.0.1:7400
$ node quickstart.mjs
recovery code (show it once): V043…
1 notes; the last one:
{ body: 'only I can read this', title: '2026-12-03T17:02:23.248Z' }
{
  title: '2026-12-03T17:02:23.248Z',
  body: 'hs1.k.1._qmrOe7KdCJc5Owt--yPlRzOD_dboZL4Ls8SfZwORcsbrTWCd3-Sx81ekUuBf7a3RtA5kz50Sumd…'
}
$ node quickstart.mjs
resumed as ada@example.com
2 notes; the last one:
{ body: 'only I can read this', title: '2026-12-03T17:02:23.458Z' }
{
  title: '2026-12-03T17:02:23.458Z',
  body: 'hs1.k.1.xwnaPnNxR-T9kldefVg5zGoYC9MzoXvXEy0cB-ROhSyvIFoquuKeWCZtNziddvvdrOsIXEQpL70w…'
}
```

`fileStorage` keeps this device's credentials and session in `device.json`, so the second run
is the same device, already signed in. The file is not encrypted (it is readable only by its
owner): keep it out of version control. Without `storage`, Node keeps nothing between runs
and every run would be a new device ([API](API.md#staying-signed-in-in-node)).

In a browser, import the same client from the server itself, with no build step:

```html
<script type="module">
  import { createClient } from 'http://127.0.0.1:7400/sdk/db.js'
  const db = await createClient('http://127.0.0.1:7400', { pinned: ['notes.body'] })
</script>
```

A page on another origin must be listed in `HAYSTASH_ORIGINS` (see [Self-hosting](SELF_HOSTING.md)).
With `scripts/db-dev.sh` the server also serves an example app, a private journal, at
<http://127.0.0.1:7400/journal/> (a server started any other way serves it only with
`HAYSTASH_EXAMPLES=1`). It needs a table `entries` with `title` and a locked `body`, which is
exactly what the console's Create table dialog suggests.

### 4. Look at what Postgres stores

```
$ psql postgres://haystash_server@127.0.0.1:54329/haystash_dev -c "SELECT title, left(body, 40) AS body FROM notes ORDER BY title"
          title           |                   body
--------------------------+------------------------------------------
 2026-12-03T17:02:23.248Z | hs1.k.1._qmrOe7KdCJc5Owt--yPlRzOD_dboZL4
 2026-12-03T17:02:23.458Z | hs1.k.1.xwnaPnNxR-T9kldefVg5zGoYC9MzoXvX

$ psql postgres://haystash_server@127.0.0.1:54329/haystash_dev \
    -c "INSERT INTO notes(owner, title, body) VALUES ('someone', 'x', 'plain text')"
ERROR:  new row for relation "notes" violates check constraint "hs_lock_body"
```

Postgres itself refuses plaintext in a locked column, even from the role that owns the table.
The console's **What the database holds** tab shows the same rows as stored:

![What the database holds: locked cells shown as ciphertext](../../apps/console/shots/10-held-locked-desktop-dark.png)

To stop: Ctrl-C `scripts/db-dev.sh`, which stops the server. `scripts/pg-dev.sh stop` stops Postgres.

## Your app keeps its own sign-in

The quickstart signs people in to Haystash with an email and a password. If your app already
signs people in (Google, Discord, or passwords it checks itself), it can keep doing that. After
your own login check, your backend asks Haystash for a **ticket** for that person, and the
browser hands the ticket to the client. A ticket only says who the person is: it works once,
for 60 seconds, and opens no key. Keys still come from the device, the recovery code or an
approval, exactly as with a password ([Concepts](CONCEPTS.md#sign-in-by-your-app-tickets)).

On your backend, after your own login check (here an Express-style route):

```js
import { createServiceClient } from '@haystash/db'

const haystash = createServiceClient(process.env.HAYSTASH_URL, process.env.HAYSTASH_SERVICE_KEY)

app.post('/api/haystash-ticket', async (req, res) => {
  const me = req.session.user                  // who YOUR session says this is; never an id from the request
  if (!me) return res.status(401).end()
  const { data, error } = await haystash.auth.createTicket({ id: me.id, email: me.email, name: me.name })
  if (error) return res.status(502).json({ code: error.code })   // invalid_id, user_suspended, user_deleted, …
  res.json({ userId: me.id, ticket: data.ticket })
})
```

`id` is your own user id (letters, digits, `_` and `-`, up to 64 characters), and it becomes the
Haystash user id, the value in `owner` columns. `email` and `name` are optional and only shown in
the console; nobody signs in with them.

In the browser:

```js
const db = await createClient('https://db.example.com', { pinned: ['notes.body'] })

if (!db.auth.user) {                               // a stored session resumes without a ticket
  const { userId, ticket } = await (await fetch('/api/haystash-ticket', { method: 'POST' })).json()
  const r = await db.auth.signInWithTicket({ userId, ticket })
  if (r.data?.recoveryCode) showOnce(r.data.recoveryCode)   // the first time only: this device made the keys
  if (r.error) return showError(r.error)                    // wrong_user; a used or expired ticket: fetch a new one
  if (r.data.status === 'new_device') {
    // The account has keys, but not on this device: as after a password sign-in,
    // the person approves it from a signed-in device, or types their recovery code.
    const asked = await r.data.requestApproval()             // or: await r.data.recover(recoveryCode)
    if (asked.error) return showError(asked.error)
    showToUser(asked.data.code)
    await asked.data.done
  }
}

// When your app signs the person out, sign them out of Haystash too:
await db.auth.signOut()
```

`db.auth.user` is then `{ id, email: null }`: your app already knows the email. The client
refuses (`wrong_user`) a ticket the server says belongs to anyone other than `userId`. A lost
recovery code is replaced with a fresh ticket: `db.auth.newRecoveryCode({ ticket })`.

What to know before using it:

- Your backend, and anyone who holds the service key, can get a ticket for any user. That lets
  them act as that user for data that is not locked (they already can, with the service key)
  and take over an account that has never signed in. It does not let them read anything a
  user's device has locked. [Security](SECURITY.md#sign-in-by-your-app-tickets) has the details.
- Mint a ticket only for the person your own session proves, and call `signOut()` when your app
  signs them out.
- With `HAYSTASH_PASSWORD_SIGNIN=off` the server's own email-and-password sign-up and sign-in
  are closed, so tickets are the only way in ([Self-hosting](SELF_HOSTING.md#settings)).
- Moving existing users: `haystash import users --external` imports them without password
  hashes ([Migrating](MIGRATING.md#apps-with-their-own-sign-in)).

**Try it.** `apps/own-signin` is a small app that does exactly this, for a developer machine.
With `scripts/db-dev.sh` running, run `scripts/own-signin-demo.sh` in a second terminal and open
http://127.0.0.1:7410/. The app's sign-in is pretend (pick one of three people, no password);
its server then gets a ticket, and the page keeps notes whose text is locked, showing under each
note what the server stores. The script creates the `entries` table if it is missing, and the
first time it rotates the dev server's service key and keeps the new one in
`.haystash-db/dev/demo-service.key`. `node scripts/e2e-own-signin.mjs` checks it in a browser.
To start both with one command: `HAYSTASH_OWN_SIGNIN_DEMO=1 scripts/db-dev.sh`.

## No code to write down: passkeys

The recovery code is a long code a person has to keep somewhere safe, and many people will not.
Where the browser can do it, a **passkey** takes its place.

What the person sees:

- **Once, at set-up,** after their first sign-in: a button such as "Protect your data with a
  passkey", then the browser's own prompt (fingerprint, face or device PIN). Nothing to write
  down.
- **Once on each new device:** after signing in, the browser's prompt again. The locked data
  then opens. The new device has to be able to use the passkey: synced to it by Apple, Google
  or a password manager, or a security key plugged in.

The passkey does not sign anyone in. The person still signs in as before (password or your
app's ticket); the passkey only opens the keys, as the recovery code would
([Concepts](CONCEPTS.md#ways-into-an-accounts-keys)).

In the browser, after the first sign-in (`signUp`, `signIn` or `signInWithTicket`), which still
returns a `recoveryCode`:

```js
const code = r.data.recoveryCode                       // keep it for now; do not show it yet

if (await db.auth.passkeys.supported()) {
  // Browsers may refuse a passkey prompt that does not follow a click: offer it as a button.
  offer('Protect your data with a passkey', {
    async onAccept() {
      const p = await db.auth.addPasskey({ name: me.name })   // the name the browser shows for it
      if (p.error) showOnce(code)                    // passkey_unsupported, passkey_cancelled, …
    },
    onDecline() { showOnce(code) },
  })
} else {
  showOnce(code)                                       // no passkeys here: the recovery code it is
}
```

On a new device, offer the passkey first, then approval from another device, then the code:

```js
if (r.data.status === 'new_device') {
  if (r.data.hasPasskey) {
    const p = await r.data.usePasskey()                // from a button, as above
    if (!p.error) return                               // keys open; p.error: passkey_cancelled, passkey_failed, …
  }
  const asked = await r.data.requestApproval()         // or: await r.data.recover(typedCode)
  if (asked.error) return showError(asked.error)
  showToUser(asked.data.code)
  await asked.data.done
}
```

A code that was never shown is simply never used; `newRecoveryCode` gives a new one later.
`db.auth.listPasskeys()` and `db.auth.removePasskey(id)` show and remove an account's passkeys
(up to 10). The calls are in the [client's README](../../packages/db/README.md#passkeys).

Its limits ([Security](SECURITY.md#passkeys) has the details):

- **The passkey provider is now trusted:** Apple, Google or the person's password manager.
  Someone who can use the person's passkey and sign in as them can open their keys.
- **A passkey works only on your site's own address.** Moving the app to another domain
  strands every passkey; people then need their recovery code or another signed-in device.
- **Not every browser can do it.** It needs a newer passkey feature (PRF) that some browsers,
  systems and password managers lack. `addPasskey` then fails with `passkey_unsupported` and
  the app shows the code instead. These docs did not try it on real browsers.
- **A person with one device, no passkey and no saved code** loses their locked data if they
  lose that device.

**The Keeper (optional, off by default).** For apps that sign people in with Google or Apple,
a separate service, the Keeper, can let a new device open the keys with nothing but that
sign-in. It is a much weaker promise than a passkey or the recovery code: for an account that
uses it, whoever controls the person's Google or Apple account, your own backend if it acts
dishonestly, and whoever runs the Keeper (with the service key or a stolen ticket) can each
open the person's keys, and this version is not sealed. Turn it on only if your app accepts
that. Read [Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default) and
[`deploy/keeper.md`](../../deploy/keeper.md) before turning it on.

## How it compares

| | Postgres with row-level security (for example Supabase) | Encrypting in your app yourself | Haystash DB |
|---|---|---|---|
| A copy of the database or a backup | Readable | Ciphertext for what you encrypted | Ciphertext in locked columns; other columns readable |
| An access-rule mistake | Leaks rows to other users | Leaks ciphertext | Leaks ciphertext in locked columns; row isolation as with RLS |
| The server or its operator | Reads everything | Reads what you did not encrypt | Reads everything but locked columns |
| Keys per user, devices, recovery | Not applicable | You build them | Built in: device approval, passkeys, recovery code |
| Existing data | Not applicable | You migrate it | Dry run, then sealed to each owner; waiting values for users without keys yet |
| A server that claims a column is not encrypted | Not applicable | Depends on your design | Devices refuse a list of locked columns that drops one ([Concepts](CONCEPTS.md#the-list-of-locked-columns)) |
| Filter, sort, search on the protected value | Yes | No | No |
| Integrity of the protected value against the server | No | Depends on your design | No |
| Lost every device, passkey and the recovery code | Data still there | Depends on your design | Locked values are gone |
| Maturity | Production | Yours | Prototype, not audited |

## The other pages

| Page | Read it when |
|---|---|
| [Concepts](CONCEPTS.md) | You want to know how locking works: cells, the list of locked columns, keys and devices, access modes, the lock procedure, what a locked column cannot do. |
| [Security](SECURITY.md) | You are deciding whether the claims are honest: threat model, each guarantee with its test, every known limit, how to report a problem. |
| [Migrating](MIGRATING.md) | You have an existing Postgres or MongoDB database, and users with passwords or your own sign-in. |
| [API](API.md) | You are writing code: the data API, the admin API, the JavaScript client by example, errors. |
| [Self-hosting](SELF_HOSTING.md) | You are running it: Docker Compose, every setting, TLS, backups, upgrades, limits, tests. |
| [SPEC.md](SPEC.md) | You need the exact contract (cell format, manifest rules, every route). |
| a private pilot assessment | You want a worked assessment of a real app against version 1. |

The client's own reference is [`packages/db/README.md`](../../packages/db/README.md); the
importer's is [`packages/cli/README.md`](../../packages/cli/README.md).

## What's next

Not built yet, in rough order of what a real app needs (from a private pilot assessment):

- sign-in with Google or Discord run by Haystash itself (today your app runs it and hands
  Haystash a ticket: [Your app keeps its own sign-in](#your-app-keeps-its-own-sign-in)).
  Passkeys are no longer on this list: they are built, as a way to open the keys
  ([No code to write down](#no-code-to-write-down-passkeys));
- a sealed Keeper: the Keeper running in sealed hardware, with its master key released only to
  an attested image and its attestation checked
  ([`deploy/keeper.md`](../../deploy/keeper.md#what-a-sealed-deployment-needs)). Until then
  the Keeper is not sealed;
- sharing a locked value with another user (so no private messages between two people yet);
- write-only services (a webhook or backend that adds locked data without reading it);
- exact-match lookup on a locked column (for example finding an account by email);
- a second factor when an imported user claims their account;
- the Key Gate and the API in separate processes;
- more than one admin, with separate permissions;
- `purge` and `scrub` commands in the `haystash` command-line tool (the console and the admin
  API have both today);
- proof of work or fair queueing for sign-in, so that many addresses together cannot fill the
  password-check queue ([Security, limit 20](SECURITY.md#known-limits));
- email verification at sign-up;
- formal verification of the new device-approval flow (the models under `docs/proofs` predate
  it);
- an external security audit.
