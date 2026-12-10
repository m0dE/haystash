# Haystash Network

*This page is for a developer or a security reviewer meeting the Haystash Network for the first
time. It says what the network is, what is built, how the hotel software example works, how to
run it on your own machine, and where the other pages are.*

## What it is

The Haystash Network is a way to build business software where each customer's data lives on
that customer's own devices. Everything else, including the software company and Haystash,
stores and carries only sealed bytes. The devices sync and back up through the network, and the
backup is cut into pieces spread over many machines so that no single place holds a whole copy.

## Status

- **A research prototype.** It runs as a local test network on one machine. Every part is real
  code talking over HTTP, but nothing is deployed and there is no public network.
- **Not audited.** Nobody outside the project has reviewed it. Internal reviews were done (see
  [SECURITY.md](SECURITY.md#what-the-internal-reviews-found)); they are not an audit.
- **No desktop app or installer.** The device is a library, a command line and a local HTTP API.
- **The numbers are design values and simulations, not measurements.** No real PC has run a
  storage node.
- **Haystash DB is the product you can use today** ([`docs/db/README.md`](../db/README.md)).

## The one rule

**The network stores and carries only sealed bytes.** Only a customer's own devices hold the
key. Relays, storage nodes, the coordinator, the software company and Haystash can at worst
lose or withhold data. They cannot read it, and they cannot push code to a customer's device.

Every mechanism below exists to keep that rule, or to make data hard to lose while keeping it.
Where the prototype falls short of the rule, [SECURITY.md](SECURITY.md#known-limits) says so.

## Words used on these pages

| Word | Meaning |
|---|---|
| **Platform** | A company that builds software on the network, for example a hotel software company. |
| **Customer** | A business using the platform's software, for example one hotel. |
| **Space** | One customer's data, sealed under one key that only that customer's devices hold. |
| **Member** | A device that holds the space key: a front desk PC, a manager's laptop. |
| **Sender** | A service that may put sealed items into a space's inbox but cannot read the space. |
| **Relay** | An always-on server that passes changes and inbox items between a space's devices. |
| **Storage node** | A machine that holds pieces of sealed data. An **anchor** is an always-on server; a **light node** runs on a customer's PC and lends spare disk. |
| **Coordinator** | The bookkeeping service that places pieces, checks nodes, repairs and meters. |

## The parts

| Part | Crate | What it does |
|---|---|---|
| Space | [`crates/space`](../../crates/space) | Keys and key epochs, genesis, the member list, signed and sealed changes, their order, the inbox, segments, snapshots, and the sync rules. A library with no network code. |
| Device | [`crates/device`](../../crates/device) | One member device: keys held under two factors, a local SQLite store, sync with relays, inbox handling, backup, restore, the recovery kit, a local HTTP API for the app, and a command line. |
| Relay | [`crates/relay`](../../crates/relay) | An HTTP server. Checks signatures and membership, passes changes between devices, holds each space's inbox, keeps the last 30 days of segments (the hot tier) and copies them to peer relays. |
| Inbox and senders | `crates/space` (`inbox.rs`, `sender.rs`), `crates/relay` | A listed sender seals an item to the space's public key and posts it. The relay checks the sender list and its daily quota. A member device opens it. |
| Segments and pieces | [`crates/pieces`](../../crates/pieces) | Cuts a sealed segment into 30 pieces, any 10 of which rebuild it. Merkle roots, blind ids, the signed manifest, placement under the spread rule, audit challenges and the repair planner. A library. |
| Storage nodes | [`crates/node`](../../crates/node) | Holds pieces within disk and traffic caps and answers audits. An anchor listens for the coordinator; a light node never listens and polls the coordinator instead. |
| Coordinator | [`crates/coordinator`](../../crates/coordinator) | An HTTP server for one region. Keeps the signed node list, places pieces, audits nodes, declares lost nodes, repairs, passes deletion orders, holds back staged rollouts, and meters usage into the ledger. |
| Gate and freeze | `crates/device` (`gate.rs`) | The platform's server keeps one of the two factors that unlock a device. Refusing it is **freeze**: the platform can stop a lost device, but its factor opens nothing on its own. |
| Recovery kit | `crates/device` (`recovery.rs`, `gate.rs`) | A printed code plus a kit file that read the whole space after every device is lost. Without the platform's help, a separate escrow releases it after a public 72-hour wait. |
| Ledger | [`crates/ledger`](../../crates/ledger) | Bookkeeping in dollars: usage, the split between operators and the network, invoices, settlement reports and a recount anyone can run. |
| Simulator | [`crates/sim`](../../crates/sim) | The durability arithmetic, and failure scenarios run on the real placement and repair code. |
| Test network | `crates/devnet` | Starts relays, a coordinator, storage nodes and devices together, for end-to-end tests and for `scripts/net-dev.sh`. |
| Hotel example | `crates/demo-pms` | The example platform below: availability database, a mock channel manager, the booking fetcher as a sender, the gate, and a front desk page that talks to the local device. |

Each crate has a `NOTES.md` with the choices its builder made, what is simplified and what not
to trust yet. The server crates also have an `API.md`.

## Example: hotel software

A company sells property management software to hotels. Bookings arrive from booking sites
through a channel manager, day and night, whether or not the hotel's computers are on.

```
 Guest books                              THE PLATFORM (the software company's servers)
 Booking sites ┐                    ┌───────────────────────────────────────────────┐
 Hotel website ┴─►Channel manager ─►│ Booking fetcher                               │
                       ▲            │  1. reads the booking once                    │
                       │            │  2. updates availability (dates, room type)   │
                       └─ rates and │  3. sends the confirmation email              │
                       availability │  4. seals guest details to the property's key │
                                    │  5. queues them in the property's inbox       │
                                    │ Availability database (no guest details)      │
                                    │ Freeze switch (can block a device, not read)  │
                                    └──────────────────────┬────────────────────────┘
                                                           │ sealed booking
                                                           ▼
                                    ┌───────────────────────────────────────────────┐
                                    │ HAYSTASH NETWORK (sealed bytes only)          │
                                    │  Relays:  inbox queue and live sync           │
                                    │  Storage: 30 pieces on other customers' PCs   │
                                    │           and always-on servers; any 10       │
                                    │           rebuild the data                    │
                                    └──────────────────────┬────────────────────────┘
                            comes online and collects      │ ▲ sealed changes, backup
                                                           ▼ │
                                    ┌───────────────────────────────────────────────┐
                                    │ THE PROPERTY (holds the only key)             │
                                    │  Front desk PCs, manager's laptop             │
                                    │  full local copy: search, check-in, reports   │
                                    └──────────────────────┬────────────────────────┘
                                                           │ open part only
                                                           ▼ (room status, walk-ins)
                                           the platform's availability database
```

1. The booking fetcher, a sender, reads each new booking once. It must: it updates availability
   and sends the confirmation email.
2. It seals the guest's details to the property's public key, signs the item and posts it to
   the property's inbox on a relay. It keeps nothing readable.
3. When a front desk PC comes online, it collects the inbox, opens the booking with the space
   key and stores it as an ordinary change in its local database.
4. Every edit (room assigned, a note) becomes a change, sealed and signed by the PC that made
   it. Relays pass it to the property's other devices.
5. Older changes are bundled into segments, cut into 30 pieces and spread over storage nodes.
6. The app sends the platform only the open part it needs, such as which room is occupied. That
   path is the app's own API, not the network.

What each party can see:

| Party | Sees | Never sees |
|---|---|---|
| The property's devices | Everything of that property | Other properties |
| The booking fetcher | Each new booking once, as it arrives | Stored bookings, edits, notes, documents |
| The platform's availability database | Dates, room types, prices, status | Guest names, contacts, documents |
| Relays | Sealed bytes, sizes and timing, and the public parts of the envelope: which device wrote, when, the member list's public keys, sender ids and item labels | Any content |
| Storage nodes, including other customers' PCs | Pieces of sealed segments, sizes and timing; a piece is a tenth of a segment's size and does not open on its own | Any content, or even a whole sealed segment |
| The coordinator | Sealed bytes, which segments belong to which space and which platform account, sizes and timing | Any content |

The coordinator row is wider than the website's summary: as built, the coordinator knows which
segments belong to which space, and its settlement reports are public and list usage per
customer account. Both are listed in [SECURITY.md](SECURITY.md#known-limits).

## Run it locally

You need Rust. Everything runs on one machine and needs no internet.

```bash
scripts/net-dev.sh              # relays, a coordinator, storage nodes, two devices and the hotel example
scripts/net-dev.sh --smoke      # start everything, run a quick end-to-end check, stop
cargo test -p haystash-devnet   # the end-to-end tests
cargo run -p haystash-sim -- report   # every durability scenario (about a minute)
cargo run -p haystash-sim -- tables   # the durability arithmetic
```

`crates/devnet`, `crates/demo-pms` and `scripts/net-dev.sh` were still being finished when this
page was written. If what they do differs from the lines above, they are right and this page is
wrong.

Each crate also has its own tests, which need nothing else running:

```bash
cargo test -p haystash-space
cargo test -p haystash-pieces
cargo test -p haystash-relay
cargo test -p haystash-node
cargo test -p haystash-coordinator
cargo test -p haystash-device
cargo test -p haystash-ledger
cargo test -p haystash-sim
```

The device has a command line (`haystash-device`, in `crates/device/src/main.rs`) with `init`,
`put`, `get`, `list`, `join`, `approve`, `status`, `recovery-kit`, `recover`, `export`,
`serve`, `sync` and `gate`. Its routes are in
[`crates/device/API.md`](../../crates/device/API.md).

## How it relates to Haystash DB

| | Haystash DB | Haystash Network |
|---|---|---|
| Where the data lives | Postgres on a server | A full copy on each of the customer's devices |
| What the server cannot read | The columns you lock | Everything in the space |
| Server-side search and reports | Yes, on columns you do not lock | No. They run on the devices |
| What it asks of the app | Little: a client library | Working from a local copy, with sync |
| Status | A prototype you can run and host | A research prototype on one machine |

Both use the same cryptography in [`crates/core`](../../crates/core): X25519 + ML-KEM-1024 to
seal to a public key, Ed25519 + ML-DSA-87 for signatures, AES-256-GCM for data, and the same
approval codes, recovery codes and two-factor key wrapping. The network's gate is a small
service in `crates/device/src/gate.rs`, not the Haystash DB Key Gate (`crates/gate`). Haystash DB
works unchanged beside the network.

An earlier local-first network was removed from this repository in December 2026. This
prototype is a new design. It reuses the core cryptography, not the earlier network's code.

## Money and upgrades

- Platforms pay in ordinary money. Operators of relays and storage nodes are paid for bytes
  they store and serve, and only while they pass the checks. A customer's PC that lends disk
  earns a small credit against its platform's bill.
- The bookkeeping for this exists in dollars in `crates/ledger`. No prices are set and nothing
  is charged; the numbers in the code are placeholders.
- How the network's own software and rules change is designed, but there is no live network to
  govern. What is built is the staged rollout of node software: 15 release groups, and the
  coordinator refuses to go past 4 of them until a release has passed a full round of audits.

## The other pages

| Page | For |
|---|---|
| [PROTOCOL.md](PROTOCOL.md) | How each mechanism works, why, and where the code is |
| [SECURITY.md](SECURITY.md) | Threat table, guarantees with their tests, what the reviews found, known limits |
| [DURABILITY.md](DURABILITY.md) | The 10-of-30 arithmetic, the simulator's results, and what is not known |
| `crates/*/NOTES.md` | Each builder's choices and doubts |
| [`crates/sim/REPORT.md`](../../crates/sim/REPORT.md) | The simulator's full output |
| [`SECURITY.md`](../../SECURITY.md) (repository root) | How to report a vulnerability |
