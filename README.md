# Haystash

**An open, zero-knowledge, local-first data network. Your servers can be hacked; your users'
data can't.**

[Website](https://haystash.com) · [Docs](https://haystash.com/docs.html) ·
[Self-hosting](https://haystash.com/self-hosting.html) · [Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md) · [License: Apache-2.0](LICENSE)

Apps keep their working data on the device and use Haystash to sync and store it. Everything is
encrypted on the user's device before it leaves, with post-quantum hybrid cryptography.
Independent storage nodes hold only signed ciphertext, so there is no single point of failure.
The platform that runs the app keeps **control** (who may unlock, from which device, under
which policy) without ever having **access** (it can't read anything on its own).

This repository holds two products built on the same cryptography:

- **[Haystash DB](#haystash-db-postgres-with-locked-columns)**: Postgres with a data API,
  sign-in and a JavaScript client, where columns with personal data can be **locked** (encrypted
  on each user's device with a key the server never holds). This is what
  [haystash.com](https://haystash.com) offers.
- **The Haystash network**: the local-first, end-to-end encrypted sync network described below.

**Status:** both are prototypes. No external security audit has been done yet; see
[Limits](#limits-stated-plainly) before using either in production.

## The design in one page

The whole system is a few mechanisms whose security follows from stated assumptions. The
specification and the derivations are in [`docs/DESIGN.md`](docs/DESIGN.md); the protocol is
machine-checked in [`docs/proofs/`](docs/proofs/).

- **Assumptions:**
  - AES-256-GCM is secure.
  - SHA-256 is collision-resistant.
  - Ed25519 *or* ML-DSA-65 is unforgeable, and X25519 *or* ML-KEM-768 is secure (each pair
    is used together, so both would have to break).
  - Secrets stay on the device that made them.
  - A majority of nodes are honest. This is used for availability only, never for secrecy.
- **Audited libraries only:** RustCrypto, dalek, and libcrux (Cryspen) for the post-quantum
  algorithms. No hand-written primitives.
- **One signed object, the claim.** Ops, receipts, storage statements, shards, key-log heads,
  witness cosignatures, unlock and device proofs: everything is a claim with one encoding and
  one `verify`. Bodies are parsed only after they verify.
- **One rule for nodes:** store an op if and only if it is a claim signed by the stream's own
  key. **One rule for readers:** apply it only if, in addition, it decrypts under the stream's
  content key.
- **Custody.** A user's root key exists outside a device only wrapped under two factors held by
  different parties:
  - device secret + the platform's gate secret
  - recovery code + gate recovery secret
  - recovery code + password (the escape hatch)

  No single party can unlock a user. A lost or wiped device loses only unsynced edits: another
  device or the recovery code brings everything back, and a lost recovery code can be replaced
  from any device still signed in (`docs/THREAT_MODEL.md` §6.1).
- **Secrets can't be serialized.** In Rust, `Secret` has no serializer, so stream keys can leave
  a device only sealed to a recipient, wrapped, or inside another stream's ciphertext. The
  compiler enforces it.
- **One implementation of the client protocol** (`crates/sdk`, Rust). Native apps call it
  directly; the browser runs the same code compiled to WebAssembly. The app's JavaScript
  does no cryptography and makes no protocol decisions.

| | Lines (non-blank, non-comment) |
|---|---|
| `crates/core`: the trusted core (primitives, claim, stream rules, custody, key transparency, evidence, erasure coding, placement, CRDT) | 1,465 + tests |
| `crates/sdk`: the client protocol | 860 |
| `crates/node`: storage node | 720 |
| `crates/gate`: Key Gate + platform user management | 1,050 |
| `crates/wasm`: browser bindings | 290 |

Security-relevant code that exists outside the core: none. Every signature transcript and every
verification goes through `core`.

## Haystash DB: Postgres with locked columns

A second product in this repository, built on the same cryptography and Key Gate. Haystash DB is
a Postgres database with a data API, sign-in, a console and a JavaScript client. A developer
marks the columns that hold personal data as **locked**: their values are encrypted on each
user's device with a key the server never holds, so the database, its backups and the server
see only ciphertext for them. Everything else is ordinary Postgres. It is a prototype and has not
been audited.

| Page | For |
|---|---|
| [`docs/db/README.md`](docs/db/README.md) | What it is and is not, a five-minute trial, a comparison |
| [`docs/db/CONCEPTS.md`](docs/db/CONCEPTS.md) | How locking works |
| [`docs/db/SECURITY.md`](docs/db/SECURITY.md) | Threat model, guarantees with their tests, known limits |
| [`docs/db/MIGRATING.md`](docs/db/MIGRATING.md) | Importing from Postgres or MongoDB, with users' passwords |
| [`docs/db/API.md`](docs/db/API.md) | Data API, admin API, JavaScript client |
| [`docs/db/SELF_HOSTING.md`](docs/db/SELF_HOSTING.md) | Docker Compose, settings, TLS, backups |
| [`docs/db/SPEC.md`](docs/db/SPEC.md) | The technical contract |

The code: `crates/db` (the server), `packages/db` (`@haystash/db`), `packages/cli` (the
importer), `apps/console`, `apps/journal` (an example app), `apps/site/hotel` (Stash Hotel, an
app on the hosted service).

## What's in the repo

One monorepo: the network, the SDKs, the website and the example apps.

| Path | What |
|---|---|
| `crates/core` | Trusted core: no networking, no storage. |
| `crates/sdk` | Client protocol: vaults, accounts and custody, sharing, key rotation, key transparency checks, grants, access-log verification, escape hatch, quorum sync, storage audits. |
| `crates/node` | Storage node: Rule N, batched signed receipts and storage statements, key-log witness, erasure-coded shards, placement-aware gossip, realtime pings, TLS, rate limits, quotas, schema-versioned storage. |
| `crates/gate` | Key Gate: the platform's share of every user's key, behind one pure decision function (`custody::decide_unlock`), plus devices, recovery, approvals, grants, the access log and the key-transparency log. |
| `crates/wasm` | The SDK compiled to WebAssembly for browsers. |
| `packages/haystash-js` | `@haystash/sdk` for browsers: the WebAssembly build plus a thin shell (fetch, timers, WebSocket pings, encrypted device storage). No cryptography in JavaScript. |
| `apps/site` | The homepage and docs for Haystash DB (`/`, `/docs.html`). For AI agents, `/llms.txt` points to a Markdown copy of the docs (`/docs.md`), generated from the HTML by `scripts/agent-docs.mjs`. |
| `apps/todo` | **Todo**, a complete local-first app in one ~170-line file: a vault, no backend, offline-first, realtime sync across devices, with a live view of what the nodes hold. |
| `apps/todo-cli` | **haystash-todo**, the same todo app as a native command-line program on the Rust SDK. One code opens the same list in the terminal and in the browser. |
| `apps/site/hotel` | **Stash Hotel**, a hotel's staff-side property management (calendar, front desk, guests, rooms) on Haystash DB, derived from miniCal. No backend: every guest and booking detail is in a locked column. Served at `haystash.com/hotel/`; see its README. |
| `apps/casefile` | **Casefile**, a demo SaaS (case management for small law firms) with accounts, teams, an end-user app and a platform admin console. Its server serves every web surface above, and either runs a local 5-node network or uses a hosted one (`--network`). |
| `deploy/digitalocean` | Scripts that create, update, monitor, load-test and delete the hosted network. |
| `crates/stress` | Load, chaos, geo-latency and adversarial scenarios, run locally (`docs/STRESS_REPORT.md`) or against a hosted network (`docs/STRESS_REPORT_HOSTED.md`). |
| `docs/` | `DESIGN.md` (spec and proofs), `THREAT_MODEL.md`, `OPERATORS.md`, `PLATFORM_ACCESS.md` (proposal: tables, per-table permissions, third-party integrations), `SAFETY.md` (proposal: learned permissions, key-compromise recovery, lockout risks), `proofs/` (ProVerif). |

## Run it

```bash
./scripts/dev.sh
#   http://localhost:7300/                 homepage      /docs             docs
#   http://localhost:7300/todo/            todo example
#   http://localhost:7300/casefile/        Casefile      /casefile/admin   platform console
cargo run --release -p haystash-todo -- --network <registry.json or hosted app URL> new   # the CLI app
```

The first start seeds a demo law firm through the real SDK. State lives in `.haystash/` (override
with `HAYSTASH_DEV_DIR`); delete it to start over. Ports: 7300 (web) and 7311–7315 (nodes,
localhost only). A data directory written by an incompatible build is refused at startup with a
clear message rather than half-working.

**Todo:** start a list, add items, and watch the right-hand pane: that's exactly what a storage
node holds. Open `/todo/` in a second browser (or a private window), enter the list's code, and
edits sync both ways in real time. "Go offline" keeps working locally and syncs on reconnect.

## How writes work across the network

- **Placement.** Every stream lives on 3 nodes chosen by rendezvous hashing of its id over the
  registry. Clients and nodes compute the same answer; there is no directory.
- **Durability at quorum.** A write is sent to all 3 nodes and returns as soon as **2** return
  receipts that verify under their pinned keys. The slowest node never sets latency; it gets
  the op through gossip.
- **Batched accountability.** A node commits concurrent writes in one transaction and signs one
  Merkle root per batch; each client gets an inclusion proof for its own op. One fsync and one
  post-quantum signature cover hundreds of writes, so latency stays flat as load grows.
- **Failures.** One node down: writes still reach 2. Two down: writes wait in the device's
  outbox and are retried, never lost. A node that drops data it acknowledged is caught: its
  receipt plus its signed "I don't have it" is evidence anyone can verify.
- **Regions.** Write latency is one round trip to the *second-closest* of the 3 nodes. Run a
  node set per region and place streams in their home region; cross-region copies serve as
  erasure-coded archives rather than part of the write quorum. Simulated: same-metro p99 under
  50 ms; three continents about 230 ms, which is physics.
- **Local first.** The device applies every change before any network I/O, so the UI updates at
  0 ms and works offline.

**Casefile as a user** (`/casefile/`): pick a demo account (a new browser enrolls itself with the account's recovery
code). Then:
- Write a note and watch it appear for a colleague in another browser.
- Flip a case to **What the servers see**.
- Work offline, then reconnect.
- On the Security page: approve a new device by comparing codes, protect the browser with a
  passkey, grant support access to one case, and read the verified access log.
- On the sign-in page: **"Can't reach Casefile?"** opens your files straight from the storage
  nodes using your recovery code and password.

**As the platform** (`/casefile/admin`):
- Manage users: invite, suspend, sign out, revoke devices, delete (crypto-shred).
- Manage workspace membership (key sharing and rotation happen automatically on members'
  devices), set policies, review security events, and open a case only with the customer's
  consent.
- **Key transparency:** see every node witness agreeing on the key log.
- **Network & breach test:** crash nodes, make one cheat (it gets caught with verifiable
  evidence), and search every disk for something a user typed (nothing is found).

## Tests

```bash
cargo test --workspace                  # 49 tests: core unit/property + node + gate + system properties P1–P9
cargo run --release -p haystash-stress      # stress, chaos, geo and adversarial suite → docs/STRESS_REPORT.md
proverif docs/proofs/haystash.pv            # machine-checked protocol properties (and negative_controls.pv)
./scripts/test-all.sh                   # everything above + the 33-step browser end-to-end test
```

- **`apps/casefile/tests/properties.rs`** has one test per property in `DESIGN.md`, run against
  the real system. Among them:
  - a full-disk breach scan
  - forged and swapped ops
  - a node rewriting its own database
  - custody under every single-party compromise
  - a wiped device recovering everything, and a lost recovery code being replaced
  - a platform that can't add devices
  - removal and rotation, including writes that race a rotation
  - key substitution and a split-view key log
  - durability through crashes
  - static placement on 3 of 5 nodes
  - erasure-coded archives surviving 2 lost nodes
  - cheating nodes producing proof, and honest ones impossible to frame
  - hybrid signatures needing both halves
  - TLS, rate limits and quotas
- **Browser end-to-end** (`scripts/e2e-browser.mjs`): 33 steps.
  - The homepage and docs, with every internal link checked.
  - The todo app on two devices: realtime sync, offline then reconnect, concurrent edits, and
    reload persistence with nothing readable in local storage.
  - Casefile across several users' browsers and the admin console, including the escape hatch
    and passkey (PRF) protection.
- **ProVerif:** six security properties proved, plus negative controls showing the verifier
  finds the attack when the design is deliberately broken.

## Results

| | |
|---|---|
| Rust tests (core, node, gate, and the P1–P9 system properties) | 49/49 pass |
| Browser end-to-end, local (site + network + todo + Casefile users and platform) | 33/33 steps, no browser errors |
| Browser end-to-end, **hosted network** | 28/28 steps, no browser errors (3 node-crashing steps skipped: the platform has no access to hosted nodes; the stress suite crashes them instead) |
| ProVerif | 6/6 properties proved, both negative controls find their attack |
| Stress suite, **hosted network** ([report](docs/STRESS_REPORT_HOSTED.md)) | **20/20** |
| Stress suite, local ([report](docs/STRESS_REPORT.md)) | **21/21** |

### On the hosted network

4 real nodes in two New York datacenters (2 vCPU each), 3 replicas per stream, TLS over the
public internet. The load generator is a separate 4-vCPU machine in the same metro. Chaos
crashes nodes with SIGKILL, and the disk scan greps every node's data directory in place.

| | |
|---|---|
| Durable-write latency, 64 writers at 50% of capacity (304 writes/s) | p50 9.8 ms, p99 **27.5 ms**, max 44 ms |
| Write capacity (all writers flat-out) | **608** durable writes/s; batched: **3,108** ops/s |
| Realtime: write → 100 devices pulled, verified, decrypted | p50 41 ms, p95 222 ms |
| Random cold read across 5,000 tenant streams | p99 20 ms |
| SIGKILL a node every ~3 s during 15,029 writes | **0** lost, every node converged |
| 10,000 forged ops and 2,000 unauthorized reads during live traffic | all rejected; legitimate p99 127 ms |
| Plaintext markers found on any node's disk | **0** |

### On one shared machine

Measured on one 4-core machine shared with other workloads (load average 11–17), with 3
nodes, the gate, the API and every simulated client competing for the same cores. All writes
use post-quantum hybrid signatures.

| | |
|---|---|
| Durable-write latency, 64 writers at 50% of capacity (369 writes/s) | p50 4.5 ms, p99 **94 ms**, max 173 ms |
| Write capacity (all writers flat-out) | **738** durable writes/s (p99 290 ms: pure queueing at saturation) |
| Realtime: write → 100 devices pulled, verified, decrypted | p95 **33 ms** |
| Same-metro nodes (simulated 5–25 ms links) | p99 **45 ms** |
| Nodes on 3 continents (simulated) | p99 226 ms (set by the 2nd-closest node; physics) |

Correctness and security also hold under load:
- zero data loss with nodes crashing during continuous writes
- every forged op rejected and every unauthorized read refused
- concurrent offline edits converge
- zero plaintext found on any disk

How the write latency target was met, without weakening any rule:
- Return at quorum instead of waiting for every node.
- Group-commit writes, with one Merkle-root receipt signature per batch.
- Keep database work off the async runtime.
- Bound signature work to 2× the core count.
- Run WAL checkpoints in the background (this was the cause of the long tail).

`crates/core/examples/costs.rs` prints the per-write CPU breakdown.

## Limits, stated plainly

- **Nothing is "100% secure."** Security here rests on the assumptions above, the code being
  correct, and endpoints being clean. **No external audit has been done yet**; get one before
  production use.
- **Endpoints:** malware on a user's device sees what the user sees. Scripts running inside the
  page could read WebAssembly memory (keys never pass through the app's own JavaScript).
- **The platform ships the app.** Reproducible builds and an isolated key frame are still to do.
- **Metadata:** nodes see stream ids, padded sizes and timing; the platform sees workspace
  membership.
- **Each stream tolerates one lost node** with 3 replicas (more replicas, more tolerance).
  Nodes that don't answer can't be proven at fault; that only lowers their reputation.
- **What a removed member already saw can't be taken back.**
- **The hosted network has one operator** (see above). Clients still treat every node as
  untrusted.
- **Not built yet:**
  - staking and slashing with USDC bonds on Solana (Phase 3; the evidence format it will
    consume exists now)
  - Oblivious HTTP
  - native mobile SDKs
  - a SQLite engine adapter (the raw-payload path is in place)

## The live network

`deploy/digitalocean/` runs a real network: 4 storage nodes in two New York datacenters plus an
app server, about **$114 a month**. See its [README](deploy/digitalocean/README.md).
- **Security:** TLS, hardened systemd units and two firewall layers.
- **Updates and monitoring:** rolling updates; uptime checks with email alerts.
- **Operator access:** a restricted operator key that can only crash, restart or scan a node.

```bash
./deploy/digitalocean/up.sh         # create or update (rolling restart)
./deploy/digitalocean/status.sh     # droplets, monthly cost, live node stats
./deploy/digitalocean/loadtest.sh   # stress-test from a temporary in-metro load generator
./deploy/digitalocean/down.sh       # delete everything
```

What's public:
- the homepage and docs
- the todo example and the SDK

Casefile (shared demo accounts and an admin console) is behind a password. All four nodes
currently have one operator: this shows the software working on real machines, not yet
independence between operators (planned for a later phase).

A production deployment for a real SaaS also needs:
- the Key Gate's master key in a KMS or HSM
- `--no-demo`
- nodes run by separate operators

## Contributing, security and license

- Contributions are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in
  public issues.
- Licensed under the [Apache License 2.0](LICENSE).
