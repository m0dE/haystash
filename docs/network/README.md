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
| Device | [`crates/device`](../../crates/device) | One member device: keys held under two factors, a local SQLite store, sync with relays, inbox handling, backup, restore, the recovery kit, a local HTTP API for the app, and a command line. Its cold tier is the coordinator (`cold_coordinator.rs`). |
| Relay | [`crates/relay`](../../crates/relay) | An HTTP server. Checks signatures and membership, passes changes between devices, holds each space's inbox, keeps the last 30 days of segments (the hot tier) and copies them to peer relays. |
| Inbox and senders | `crates/space` (`inbox.rs`, `sender.rs`), `crates/relay` | A listed sender seals an item to the space's public key and posts it. The relay checks the sender list and its daily quota. A member device opens it. |
| Segments and pieces | [`crates/pieces`](../../crates/pieces) | Cuts a sealed segment into 30 pieces, any 10 of which rebuild it. Merkle roots, blind ids, the signed manifest, placement under the spread rule, audit challenges and the repair planner. A library. |
| Storage nodes | [`crates/node`](../../crates/node) | Holds pieces within disk and traffic caps and answers audits. An anchor listens for the coordinator; a light node never listens and polls the coordinator instead. |
| Coordinator | [`crates/coordinator`](../../crates/coordinator) | An HTTP server for one region. Keeps the signed node list, places pieces, audits nodes, declares lost nodes, repairs, passes deletion orders, holds back staged rollouts, and meters usage into the ledger. |
| Gate and freeze | `crates/device` (`gate.rs`) | The platform's server keeps one of the two factors that unlock a device. Refusing it is **freeze**: the platform can stop a lost device, but its factor opens nothing on its own. A running device asks again every 10 minutes and locks itself when frozen. |
| Grant desk | `crates/device` (`cold_coordinator.rs`) | A small service on the platform's side. It signs the billing grant a device needs to store backup pieces, and keeps each space's list of blind segment ids, because the coordinator cannot list a space's segments. |
| Recovery kit | `crates/device` (`recovery.rs`, `gate.rs`) | A printed code plus a kit file that read the whole space after every device is lost. The platform's gate releases it at once and records that publicly; a separate escrow releases it after a public 72-hour wait. As built, reading backup pieces still needs a read grant from the platform (see [SECURITY.md](SECURITY.md#known-limits)). |
| Ledger | [`crates/ledger`](../../crates/ledger) | Bookkeeping in dollars: usage, the split between operators and the network, invoices, settlement reports and a recount anyone can run. |
| Simulator | [`crates/sim`](../../crates/sim) | The durability arithmetic, and failure scenarios run on the real placement and repair code. |
| Test network | [`crates/devnet`](../../crates/devnet) | Starts relays, a coordinator, storage nodes, a gate, an escrow and devices together: in one process for the end-to-end tests, or as real services on local ports for `scripts/net-dev.sh`. |
| Hotel example | [`crates/demo-pms`](../../crates/demo-pms) | The example platform below: availability database, a mock channel manager, the booking fetcher as a sender, the gate, the grant desk, and a front desk page that talks to the local device. |

Each crate has a `NOTES.md` with the choices its builder made, what is simplified and what not
to trust yet. The server crates and the device also have an `API.md`. Four crates have an
internal review report (see [SECURITY.md](SECURITY.md#what-the-internal-reviews-found)).

## Example: hotel software

A company sells property management software to hotels. Bookings arrive from booking sites
through a channel manager, day and night, whether or not the hotel's computers are on.

```
 Guest books                              THE PLATFORM (the software company's servers)
 Booking sites ┐                    ┌───────────────────────────────────────────────┐
 Hotel website ┴─►Channel manager ─►│ Booking fetcher                               │
                       ▲            │  1. reads the booking once                    │
                       │            │  2. updates availability (dates, room type)   │
                       └─ rates and │  3. seals guest details to the property's key │
                       availability │  4. queues them in the property's inbox       │
                                    │  5. sends the confirmation email              │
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
   the property's inbox on a relay. It keeps nothing readable. Only once a relay has accepted
   the item does it send the confirmation email; if no relay accepts, the room is released and
   no email goes out.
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
customer account. The platform's grant desk also keeps, per space, the list of blind ids of its
segments (not their content). All of this is listed in
[SECURITY.md](SECURITY.md#known-limits).

## Run it locally

You need Rust and `curl`. Everything runs on one machine, on `127.0.0.1`, and needs no internet.

```bash
scripts/net-dev.sh              # build, start everything, print the addresses; Ctrl-C stops it all
scripts/net-dev.sh --smoke      # the same, make one booking, check it, print PASS or FAIL, stop
```

The script builds into `$CARGO_TARGET_DIR`. Its built-in default is a folder on the machine it
was written on, so set your own, for example `CARGO_TARGET_DIR=target scripts/net-dev.sh`.
It deletes and recreates `.net-dev/` in the repository, which holds every service's data and
log. It assumes nothing else listens on ports 7700–7799.

What it starts:

| What | Address | Notes |
|---|---|---|
| Relays | `http://127.0.0.1:7701`, `:7702` | Two relays copying to each other; the first takes member writes |
| Coordinator | `http://127.0.0.1:7710` | Epochs of 60 seconds |
| Gate, escrow | `:7711`, `:7712` | The hotel example uses its own gate (below) and this escrow |
| Storage nodes | anchors from `:7720` | 12 anchors from 4 operators, and 20 light nodes from 4 platforms with no ports. All run inside the launcher's process |
| The platform | `http://127.0.0.1:7750` | Availability, the mock channel manager, the booking fetcher, the gate and the grant desk |
| Front desk 1 | `http://127.0.0.1:7761` | The property's first PC. It creates the space and lists the booking fetcher as a sender. Its device API is on 7771 |
| Front desk 2 | `http://127.0.0.1:7762` | A second PC. It joins through front desk 1 with the approval code; it posts the code to front desk 1 itself, standing in for a person typing it. Device API on 7772 |

The sample property is `harbour-view`. To make a booking, as the channel manager would:

```bash
curl -s -X POST http://127.0.0.1:7750/mock/channel/book -H 'content-type: application/json' \
  -d '{"property":"harbour-view","room_type":"double","from":"2030-03-14","to":"2030-03-16","guest":{"name":"Ada Lovelace","email":"ada@example.test","phone":"+44 20 7946 0000","notes":"late arrival"}}'
```

The platform takes the room (see `http://127.0.0.1:7750/availability/harbour-view?from=2030-03-14`),
seals the guest's details to the property and queues them at a relay. It keeps the reference,
the dates and the relay's receipt.

A front desk page shows:

- **Bookings**, with the guest's details, opened on that PC. Search by name, email, room or
  reference.
- **A booking**: assign a room, check in, check out, and a note kept on the property's devices
  only. Assigning, checking in and checking out tell the platform the room's status, nothing more.
- **Walk-in**: the platform is told the room type and dates only.
- **Sync**: relay status and the device's warnings, and a "Sync now" button.
- **Members**: the devices of the space, and a box to approve a new device with its code.
- **What the platform's server holds about us**: the platform's side, live, to compare with the
  bookings list.

The page has no sign-in. It listens on `127.0.0.1` only.

**The smoke run** (`--smoke`) does the above unattended: it starts everything, posts that one
booking, fails if the guest's name appears in the platform's data folder or log, then waits up
to 60 seconds for the booking to show on both front desks. It prints `PASS` and exits 0, or
`FAIL` and exits 1.

The tests:

```bash
cargo test -p haystash-devnet     # the end-to-end stories (below)
cargo test -p haystash-demo-pms   # the hotel example in one process, and double-booking checks
cargo run -p haystash-sim -- report   # every durability scenario (about a minute)
cargo run -p haystash-sim -- tables   # the durability arithmetic
```

The end-to-end stories in `crates/devnet/tests` run the whole network in one process (two
relays, a coordinator with 16 anchors and 32 light nodes, a gate, an escrow, the grant desk and
devices) on one test clock:

| Story | Test | What it checks |
|---|---|---|
| 1 | `stories.rs` `two_front_desks` | Two desks edit the same records, work offline, and end in the same state |
| 2 | `stories.rs` `booking_while_closed` | Three bookings arrive while every device is off; a desk gets each exactly once |
| 3 | `stories.rs` `backup_and_loss` | Segments go to 30 pieces under the spread rule; audits pass; 9 holders die and repair restores 30; every device is wiped and the recovery kit rebuilds the same state from pieces, with the platform's help |
| 4 | `stories.rs` `stolen_laptop` | A revoked laptop cannot read what is written after; a frozen device cannot unlock; unfreezing restores it |
| 5 | `nobody_else_can_read.rs` `nobody_else_can_read` | A marker in the guest's details is on no relay, coordinator, storage node, gate, escrow or platform disk: not raw, base64 or hex |
| 6 | `stories.rs` `a_relay_goes_down` | Sync and deliveries carry on through the other relay; the first catches up when it returns |
| 7 | `stories.rs` `the_bill` | The settlement balances and recounts exactly, the invoice renders, an operator's payout proof checks |
| 8 | `stories.rs` `removed_device_tries_to_come_back` | A revoked device back-dates a revoke of the manager; both relays refuse it and nothing changes |
| | `stories.rs` `the_grant_desk_refuses_strangers` | The grant desk signs only for active devices, and lists only a space's own segments |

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

What is not built: LAN sync between a property's own PCs, a sign-in for the example, a
desktop app or installer.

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
