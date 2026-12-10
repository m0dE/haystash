# Haystash

**A web stack for building secure apps in the AI era.**

[Website](https://haystash.com) · [How it works](https://haystash.com/network.html) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License: Apache-2.0](LICENSE)

Haystash is a way to build business software where each customer's data lives in its own
database, on its own devices. The platform (the software company) sees only the open data it
needs, and the network in between, made of relays and storage nodes, carries only sealed,
signed bytes. No server holds every customer's records.

**Status:** a research prototype. It runs as a local test network on one machine. Nothing is
deployed, nobody outside the project has audited it, and there is no desktop app.

## How it works

- **A space per customer.** Each customer (one hotel, one clinic) has a space: its data, sealed
  with a key that exists only on its own devices. Each device keeps a full local copy, so
  search, reports and daily work happen there, online or offline.
- **Sealed, signed changes.** Every change is encrypted for the space and signed by the device
  that made it. Relays pass changes between a customer's devices; they cannot open anything.
- **The platform sees only what it needs.** In the hotel example it keeps dates, room types,
  prices and availability. It reads a new booking once, seals the guest's details to the
  hotel's key and queues them in the hotel's inbox, and keeps nothing readable.
- **Backup in pieces.** Older data is cut into 30 pieces, any 10 of which rebuild it, spread
  over storage nodes so that no place holds a whole copy.
- **A brake, not a key.** A device unlocks with two parts: one on the device, one at the
  platform. Refusing its part freezes a lost or stolen device; that part opens nothing alone.
- **Post-quantum.** X25519 + ML-KEM-1024 (FIPS 203) for keys, Ed25519 + ML-DSA-87 (FIPS 204)
  for signatures, AES-256-GCM for data. An attacker has to break both halves.

| If an attacker breaches | They get |
|---|---|
| The platform's servers | The open data, and new items while the breach lasts. No stored customer records |
| A relay, a storage node, or most of the network | Sealed bytes |
| One customer's device | That customer's data, until the platform freezes the device |
| The platform's app release process | What the app can read, for customers who install the update. The one broad risk left |

The full threat model and limits are in [`docs/network/SECURITY.md`](docs/network/SECURITY.md).

## Run it

You need Rust and `curl`. Everything runs on `127.0.0.1`.

```bash
scripts/net-dev.sh              # start relays, a coordinator, storage nodes and the hotel example
scripts/net-dev.sh --smoke      # the same, make one booking end to end, print PASS or FAIL
```

The front desks open at `http://127.0.0.1:7761` and `:7762`. Details are in
[`docs/network/README.md`](docs/network/README.md#run-it-locally).

## Haystash DB, the earlier product

This repository also holds Haystash DB, the locked-columns database Haystash started as:
Postgres with sign-in, a data API and a JavaScript client. Values in the columns you lock are
encrypted on the user's device, and the user's key is split between the platform's Key Gate and
the user's device. It runs as one server, hosted or self-hosted. It is a prototype, not audited.
The rest of this section is about it. On the website: [Docs](https://haystash.com/docs.html) ·
[Hosted: getting started](https://haystash.com/hosted.html) (the hosted service is open to
everyone) · [Self-hosting](https://haystash.com/self-hosting.html).

### How an app is put together

| Part | What it does | What it can read |
|---|---|---|
| **Your app** (web or native, on the user's device) | Runs the Haystash client, which holds the user's half of the key, encrypts locked values before they are sent and decrypts them when read | Everything the signed-in user can read |
| **Your backend** (optional; any server you run) | Your own logic, webhooks and jobs. It can keep your existing sign-in and ask Haystash to let a user in, using a service key | Every column you don't lock. **Not** locked columns |
| **Haystash DB** (hosted at haystash.com, or self-hosted) | Postgres, the data API, sign-in, and the **Key Gate**, which holds the platform's half of each user's key | Every column you don't lock. **Not** locked columns |

### How the split key works

- **Lock a column.** From then on, the user's device encrypts that column's values before
  sending them. Postgres refuses plaintext in a locked column.
- **Split the key.** Each user's key is never stored whole. It is kept wrapped, and unwrapping it
  needs two parts: one held by the user (their device, a passkey or a recovery code) and one
  held by the Key Gate.
- **Join to open.** Signing in joins the two parts on the user's device. Either part alone opens
  nothing. The Key Gate can refuse its part (to block a lost device or a suspended user) but
  can't read anything with it.
- **Post-quantum, already.** Every scheme pairs a classical algorithm with a post-quantum one:
  X25519 + ML-KEM-1024 (FIPS 203) for keys, Ed25519 + ML-DSA-87 (FIPS 204) for signatures,
  AES-256-GCM for the values, and X25519MLKEM768 for TLS. An attacker has to break both halves.
- **Offline, if you want it.** Mark a table *available offline* and each user's device keeps an
  encrypted copy, works with no connection and syncs when it is back. Writing offline needs no
  key from the server: locked values are sealed on the device and settled after sign-in.
- **Audited libraries only:** RustCrypto, dalek, and libcrux (Cryspen) for the post-quantum
  algorithms. No hand-written primitives, and no cryptography in JavaScript: the browser runs
  the same Rust code compiled to WebAssembly.

```js
import { createClient } from '@haystash/db'
const db = await createClient('https://db.example.com', { pinned: ['notes.body'] })
await db.from('notes').insert({ title: 'Monday', body: 'only I can read this' })
// Postgres stores: body = 'hs1.k.1._qmrOe7KdCJc…'
```

### Try it

You need Rust, Node 22 and Postgres 15 or later. The five-minute walkthrough, with real output,
is in [`docs/db/README.md`](docs/db/README.md#try-it-in-five-minutes).

```bash
scripts/db-dev.sh
#   http://127.0.0.1:7400/console/   the console: tables, locking, users, connection details
#   http://127.0.0.1:7400/journal/   the example app
#   http://127.0.0.1:7400/offline-notes/   the offline example (after apps/site/offline-demo/setup.mjs)
```

#### Example apps

**Try it without installing anything:** the [live demo](https://haystash.com/demo/) is the journal
below, on a real hosted project, with a throwaway account.

| Example | Shows | Run |
|---|---|---|
| [`apps/site/demo`](apps/site/demo) | **The journal: a new app with no backend.** Haystash handles sign-up, sign-in and data. Each entry's title is an ordinary column and its body is locked; a side panel shows exactly what the server stores. Also the website's live demo. | `scripts/db-dev.sh`, then `/journal/` |
| [`packages/create-haystash-app`](packages/create-haystash-app) | **A full-stack starter:** a React frontend, your own Express backend using the backend key, and Haystash. One command makes a working app, with a deploy guide for DigitalOcean. | `node packages/create-haystash-app/index.js my-app` |
| [`apps/site/offline-demo`](apps/site/offline-demo) | **Offline tables.** A notes app that keeps working with no connection: edits made offline sync later, locked text stays searchable on the device, and a panel shows what the device and the server each hold. Also the website's offline live demo (`/offline-demo/`). | `scripts/db-dev.sh`, then `node apps/site/offline-demo/setup.mjs` and `/offline-notes/` |
| [`apps/site/hotel`](apps/site/hotel) | **Stash Hotel, a hotel's staff-side property management** (calendar, front desk, guests, rooms), derived from miniCal. No backend: every guest and booking detail is in a locked column. Live at [haystash.com/hotel/](https://haystash.com/hotel/). | see its README |
| [`apps/own-signin`](apps/own-signin) | **An existing app keeping its own sign-in.** A small backend signs people in its own way, then asks Haystash for a one-time ticket so the user's device can unlock. | `scripts/db-dev.sh`, then `scripts/own-signin-demo.sh` |
| [`apps/migrate-demo`](apps/migrate-demo) | **Moving an existing MongoDB app.** Imports users with their password hashes, locks the private columns, and shows the old passwords still work and Postgres now holds ciphertext. | see its README |
| [`apps/agent-demo`](apps/agent-demo) | **An AI agent with full SQL access.** Claude answers questions over the database; ordinary columns read normally, locked columns are ciphertext it cannot read. Runs without an API key in `--scripted` mode. | see its README |

### Limits, stated plainly

- **Only locked columns are protected.** Columns you don't lock are as readable as in any
  Postgres.
- **No server-side search, sorting, indexing or joins on locked columns,** because the server
  can't read them.
- **Your app's code holds the user's key.** A malicious app update can read what the user can,
  and so can malware on the user's device. The same goes for whoever serves the Haystash
  client: an app that loads it from a Haystash server's `/sdk/` trusts that server not to
  change it. Bundle the client with your app instead, and check it against the published
  fingerprints (`packages/db/FINGERPRINTS.json`, `node scripts/sdk-fingerprints.mjs --verify
  <server>`).
- **No integrity against a compromised server or database administrator.** Neither can read
  a locked value, but either can replace one with a value of their own, as with any column.
- **Offline copies live on the device.** A table you mark available offline is stored on each
  user's device, encrypted under a key kept on that device. Malware on the device can
  read it, as it can read the app.
- **Lose every way in, lose the data.** With no device, passkey or recovery code left, nobody
  can recover it.
- **Not audited.** Get an outside review before production use.

The full list, with the test behind each guarantee, is in
[`docs/db/SECURITY.md`](docs/db/SECURITY.md).

## Documentation

| Page | For |
|---|---|
| [`docs/network/README.md`](docs/network/README.md) | The Haystash Network prototype: what it is, its parts, the hotel example, running it locally |
| [`docs/network/PROTOCOL.md`](docs/network/PROTOCOL.md) | How the network works, mechanism by mechanism, with where the code is |
| [`docs/network/SECURITY.md`](docs/network/SECURITY.md) | The network's threat model, guarantees with their tests, known limits |
| [`docs/network/DURABILITY.md`](docs/network/DURABILITY.md) | The network's durability arithmetic, simulator results and what is unmeasured |
| [`docs/db/README.md`](docs/db/README.md) | Haystash DB: what it is and is not, a five-minute trial, a comparison |
| [`docs/db/CONCEPTS.md`](docs/db/CONCEPTS.md) | How locking works |
| [`docs/db/SECURITY.md`](docs/db/SECURITY.md) | Threat model, guarantees with their tests, known limits |
| [`docs/db/MIGRATING.md`](docs/db/MIGRATING.md) | Importing from Postgres or MongoDB, with users' passwords |
| [`docs/db/API.md`](docs/db/API.md) | Data API, admin API, JavaScript client |
| [`docs/db/SELF_HOSTING.md`](docs/db/SELF_HOSTING.md) | Docker Compose, settings, TLS, backups |
| [`docs/db/SPEC.md`](docs/db/SPEC.md) | The technical contract |
| [`docs/QUANTUM.md`](docs/QUANTUM.md) | Which algorithms protect what |

## What's in the repo

| Path | What |
|---|---|
| `crates/core` | The trusted core: primitives, signed claims, custody, locked cells and the manifest rules. No networking, no storage; optional post-quantum TLS helpers (feature `tls`). |
| `crates/sdk` | The one implementation of the client protocol with the Key Gate, used natively and compiled to WebAssembly. |
| `crates/gate` | The Key Gate: the platform's half of every user's key, devices, recovery, approvals and the access log. |
| `crates/db` | The Haystash DB server: data API, admin API, Key Gate, console and client files, in one binary. |
| `crates/db-wasm` | The client's WebAssembly build for browsers and Node. |
| `crates/keeper` | The Keeper: an optional service that can hold the user's part of the key for accounts that sign in with Google or Apple. Built, off by default, frozen (fixes only). |
| the hosted service | Haystash Cloud, the hosted service: developer accounts, projects, billing. Private, not in the public repository. |
| `packages/db` | `@haystash/db`, the JavaScript client (browser and server). |
| `packages/cli` | The importer for Postgres and MongoDB. |
| `apps/console` | The project console. |
| `apps/site` | The website and docs (haystash.com). After editing `docs.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy for AI agents. |
| `apps/site/demo`, `apps/site/offline-demo`, `apps/site/hotel`, `apps/own-signin`, `apps/migrate-demo`, `apps/agent-demo`, `packages/create-haystash-app` | The examples above. |
| `crates/space` | Network: keys and epochs, the member list, signed and sealed changes and their order, the inbox, segments, snapshots, sync rules. |
| `crates/pieces` | Network: 10-of-30 erasure coding, Merkle roots, manifests, placement under the spread rule, audits, repair planning. |
| `crates/relay` | Network: the relay server (sync, inbox, the 30-day hot tier, copying between relays). |
| `crates/node` | Network: the storage node, as an always-on anchor or a light node on a customer's PC. |
| `crates/coordinator` | Network: the coordinator (node list, placement, audits, repair, deletion, metering). |
| `crates/device` | Network: a member device (local store, sync, backup, restore, gate and freeze, recovery kit, local API, command line). |
| `crates/ledger` | Network: bookkeeping in dollars (usage, settlement, invoices, recount). Nothing is charged. |
| `crates/sim` | Network: durability arithmetic and failure scenarios on the real placement and repair code. |
| `crates/devnet` | Network: starts every part together, in one process for the end-to-end tests or on local ports for `scripts/net-dev.sh`. |
| `crates/demo-pms` | Network: the hotel software example (the platform's server and a front desk page). |
| `docs/` | The Haystash DB docs (`docs/db/`), the network docs (`docs/network/`) and the algorithm list (`QUANTUM.md`). |

## Tests

```bash
scripts/test-db.sh                       # every Haystash DB suite: Rust, Node and browser
scripts/test-db.sh --no-browser          # without the browser suites
cargo test -p haystash-core              # one crate at a time
```

The network (no Postgres or Node needed):

```bash
cargo test -p haystash-devnet            # end-to-end: relays, coordinator, storage nodes, devices
cargo test -p haystash-space             # one network crate at a time (also pieces, relay, node,
                                         # coordinator, device, ledger, sim, demo-pms)
cargo run -p haystash-sim -- report      # the durability scenarios
scripts/net-dev.sh                       # run the whole network and the hotel example locally
scripts/net-dev.sh --smoke               # the same, one booking end to end, PASS or FAIL
```

## The earlier network, and this one

Haystash started as a local-first, end-to-end encrypted sync network. Haystash DB reuses its
cryptography, custody and Key Gate. That first network, with its specification, protocol proofs
and stress reports, was removed in December 2026 and remains in the repository's history.

The Haystash Network prototype (the crates marked "Network" above) is a new design, not a
revival of the old code. It reuses the core cryptography in `crates/core`. See
[`docs/network/README.md`](docs/network/README.md).

## Contributing, security and license

- Contributions are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in
  public issues.
- Licensed under the [Apache License 2.0](LICENSE).
