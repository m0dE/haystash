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

## Documentation

| Page | For |
|---|---|
| [`docs/network/README.md`](docs/network/README.md) | What the network is, its parts, the hotel example, running it locally |
| [`docs/network/PROTOCOL.md`](docs/network/PROTOCOL.md) | How the network works, mechanism by mechanism, with where the code is |
| [`docs/network/SECURITY.md`](docs/network/SECURITY.md) | The threat model, guarantees with their tests, known limits |
| [`docs/network/DURABILITY.md`](docs/network/DURABILITY.md) | The durability arithmetic, simulator results and what is unmeasured |
| [`docs/QUANTUM.md`](docs/QUANTUM.md) | Which algorithms protect what, and what "post-quantum" does and does not mean here |

## What's in the repo

| Path | What |
|---|---|
| `crates/core` | The cryptography every other crate uses: keys, encryption, signatures, signed claims, two-factor key wrapping. No networking, no storage; optional post-quantum TLS helpers for outgoing HTTPS (feature `tls`). |
| `crates/space` | Keys and epochs, the member list, signed and sealed changes and their order, the inbox, segments, snapshots, sync rules. |
| `crates/pieces` | 10-of-30 erasure coding, Merkle roots, manifests, placement under the spread rule, audits, repair planning. |
| `crates/relay` | The relay server (sync, inbox, the 30-day hot tier, copying between relays). |
| `crates/node` | The storage node, as an always-on anchor or a light node on a customer's PC. |
| `crates/coordinator` | The coordinator (node list, placement, audits, repair, deletion, metering). |
| `crates/device` | A member device (local store, sync, backup, restore, gate and freeze, recovery kit, local API, command line). |
| `crates/ledger` | Bookkeeping in dollars (usage, settlement, invoices, recount). Nothing is charged. |
| `crates/sim` | Durability arithmetic and failure scenarios on the real placement and repair code. |
| `crates/devnet` | Starts every part together, in one process for the end-to-end tests or on local ports for `scripts/net-dev.sh`. |
| `crates/demo-pms` | The hotel software example (the platform's server and a front desk page). |
| the hosted service | The website's server; the name is historical. Private, not in the public repository. |
| `apps/site` | The website (haystash.com). After editing `network.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy for AI agents. |
| `docs/` | The network docs (`docs/network/`) and the algorithm list (`QUANTUM.md`). |

## Tests

You need only Rust. No database, Node or browser.

```bash
cargo test -p haystash-devnet            # end-to-end: relays, coordinator, storage nodes, devices
cargo test -p haystash-space             # one crate at a time (also core, pieces, relay, node,
                                         # coordinator, device, ledger, sim, demo-pms)
cargo run -p haystash-sim -- report      # the durability scenarios
scripts/net-dev.sh --smoke               # the whole network and the hotel example, one booking
                                         # end to end, PASS or FAIL
```

## Contributing, security and license

- Contributions are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in
  public issues.
- Licensed under the [Apache License 2.0](LICENSE).
