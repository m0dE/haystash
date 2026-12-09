# Offline notes

> **Frozen (decided 2026-12-09).** Offline tables work and are tested. No new features until
> a user needs them; only fixes are accepted.

A small notes app that shows Haystash DB's **offline tables**: a user's notes are kept on the
device, can be read and changed with no network, and sync when the network is back. Each note
has a `title` (an ordinary column) and a `body` (a locked column: encrypted on the device, the
server only ever holds ciphertext).

No framework, no build step, no request to any other origin. The page reads its project's
address from `config.js` and loads the client from that project's `/sdk/`, like the journal
(`apps/site/demo`).

The same files are served in two places: by `haystash-db` at `/offline-notes/` (with
`HAYSTASH_EXAMPLES=1`; email and password, as below), and on the Haystash website at
`/offline-demo/`, the **offline live demo** on a hosted project of its own (`demoAddress` in
`config.js`): there one button makes a throwaway account (a random address on `demo.invalid`, a
random password kept only in that browser) and the recovery code is skipped.
the production server scripts, "The live demo", has the operator's steps.

## What it shows

- **A status pill**: online and synced, syncing, offline, "N changes waiting", and a second
  pill, "Keys locked until you're back online", when bodies cannot be opened.
- **Offline writes**: add, edit and delete notes with the network off. They wait in an
  encrypted outbox and are sent in order when it is back; a second device signed in to the same
  account gets them.
- **Search inside locked bodies.** Search runs on the device, over notes opened in memory, so
  it finds words in bodies that the server only holds as ciphertext. The server could never do
  this search.
- **Two side panels.** "Stored on this device" lists the client's IndexedDB records with their
  sizes only: every record (titles included) is encrypted under a key kept for this browser, so
  there is nothing readable to show. "What the server stores" shows the rows exactly as the
  server sent them: titles readable, bodies as cells (`hs1.k.…`; `hs1.o.…` for a body written
  with the keys locked, until it is settled).
- **Strict keys after an offline reload.** The key that opens bodies is never stored; it is
  only held in memory after an online sign-in or session resume. Reload the page with no network
  and titles read as usual, bodies show as locked, and a new body is sealed to your own public
  key. Back online, the session resumes, the bodies open, and the sealed ones are turned into
  ordinary cells.
- **Sign-out asks first** when changes have not reached the server: signing out deletes the
  device's copy, so the app offers to stay signed in, to sync first, or to discard them.

`sw.js` is a small service worker that keeps the page and the client files, so the page itself
opens with no network. It caches nothing else (no API response, no note). `app.js` registers
it as `sw.js?sdk=<the project's /sdk/ path>` with this folder as its scope, so on the website it
controls only `/offline-demo/` and answers only for that folder and the project's `/sdk/`; it
creates and deletes no cache but its own.

## Run it

You need Rust, Node 18+ and Postgres tools (as for `scripts/db-dev.sh`). From the repository
root, start a server of its own (its own port, database and data directory, so it does not touch
another dev server):

```sh
PORT=7460 HAYSTASH_DEV_DB=haystash_offline HAYSTASH_DATA_DIR=.haystash-db/offline scripts/db-dev.sh
```

In a second terminal, make the table `notes` (owner access, `body` locked, offline on):

```sh
HAYSTASH_URL=http://127.0.0.1:7460 HAYSTASH_DATA_DIR=.haystash-db/offline node apps/site/offline-demo/setup.mjs
```

(`HAYSTASH_ADMIN_TOKEN=…` works in place of `HAYSTASH_DATA_DIR`. The same with curl:
`POST /admin/tables` with `{"name":"notes","access":"owner","columns":[{"name":"title","type":"text"},{"name":"body","type":"text","locked":true}]}`,
then `PATCH /admin/tables/notes` with `{"offline":true}`, both with the header
`x-admin-token`.)

Open <http://127.0.0.1:7460/offline-notes/>, create an account and keep the recovery code. To try
it offline, use the browser's developer tools (Network: Offline): write, edit, search, reload
the page. To see a second device, open the page in a private window (or another browser), sign
in, and enter the recovery code.

The app is served by `haystash-db` only with `HAYSTASH_EXAMPLES=1` (which `scripts/db-dev.sh`
sets).

## Test

`node scripts/e2e-offline-notes.mjs` (or `scripts/test-db.sh --only e2e-offline-notes`) runs the
whole story in Chromium against a fresh server: sign up, write, go offline, edit and add, search
a word in a locked body, reload offline, come back, sync; a second device signs in with the
recovery code and sees the same notes; the server holds only cells for bodies and IndexedDB no
readable title or body; sign-out with a waiting change asks first.

The website's demo: the production server scripts against the hosted service's dev runner (the
hosted service run locally), with the production server scripts setting up its project.

## Limits, in plain words

- **The device's encryption is not protection against malware.** The local copy is encrypted
  so that a copied browser profile or someone browsing the files sees nothing readable. Software
  running as you in the same browser profile (a malicious extension, a script injected into the
  page) can read what the app reads.
- **An open tab keeps the key in memory.** If this device is revoked while a tab is open and
  offline, that tab can still read bodies until it next reaches the server.
- **A device that never comes back online cannot be told it was revoked.** Its copy stays as it
  is (encrypted, and with bodies locked after a restart).
- **Bodies written offline after a reload cannot be read back** on that device until you are
  online again; the app shows them as locked.
- **Someone holding your session can plant a body.** A body written offline is sealed to your
  public key, which anyone can do; so anyone with your session (a stolen token, or an app backend
  signing in as you) can write such a value, and your device will accept it as yours. They still
  cannot read your bodies.
- **The last write wins, field by field.** Two devices editing the same note offline: the one
  that reaches the server last wins, without a warning.
- **The browser may evict the local copy** under storage pressure (the app asks for persistent
  storage). Synced notes come back from the server; changes that were still waiting are lost.
- **Sign-out deletes the device's copy**, including changes that were not sent if you choose to
  discard them.
- **Deletions leave metadata on the server for 30 days**: the deleted note's id, owner and time,
  never its content.
- **Search and sorting run on the device**, so text may sort slightly differently than in
  Postgres.
- **The app trusts the server's `/sdk/`.** Loading the client from the database server is
  convenient for an example; a real app should bundle `@haystash/db` so the server cannot
  change the code that holds your keys.
