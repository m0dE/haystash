# Haystash

**Storage a software company can run for its customers without being able to read it.**

[Website](https://haystash.com) · [How it works](docs/SEALED-LOG.md) ·
[Protocol](docs/PROTOCOL.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[License: Apache-2.0](LICENSE)

Each customer gets one **sealed log**. The customer's devices write changes to it and read it
back in one order, so they stay in step. Integrations deliver new data into it, sealed to the
customer's public key: they cannot read the log, and neither can the service that stores it.
That is all Haystash does. What the data means, and how an app merges, searches and shows it,
is the app's business.

**Status:** a research prototype. It runs and is tested on one machine. Nothing is deployed,
nobody outside the project has audited it, and the S3 backend has not been run against a real
bucket.

## Two parts

| Part | What it does | What it never has |
|---|---|---|
| **A library** in the app and in each integration (`haystash-client`) | Seals, signs, opens and checks. Hands keys from one of the customer's devices to the next. | Nothing to hide: it runs where the key is. |
| **A store** (`haystash-store`): one small stateless service on a bucket or a folder | Keeps each log in order. Checks every entry's signature and its author's rights. | Any key that opens anything. No database. |

- **Order without trust.** The store gives each entry a position and chains it. A device stops
  if the chain it is shown does not continue the one it holds, and every entry a device writes
  says what that device had seen, so a store that shows two devices different histories is
  exposed by the first entry that crosses over.
- **A sealed delivery never expires.** An integration seals once and posts when it can. Devices
  keep the key of every past period, so it still opens after the keys have changed.
- **Removing a device** changes the key in the same step. **Losing every device** is survived
  by the root key, made when the log is created and kept wherever the app chooses.
- **Post-quantum.** X25519 + ML-KEM-1024 for keys, Ed25519 + ML-DSA-87 for signatures,
  AES-256-GCM for data. An attacker has to break both halves ([`docs/QUANTUM.md`](docs/QUANTUM.md)).

| If an attacker breaches | They get |
|---|---|
| The store, or the bucket under it | Sealed bytes, padded sizes, timing, key ids |
| The platform's servers | What the platform keeps for itself (the non-sensitive part), and deliveries passing through while the breach lasts, unless integrations seal them themselves |
| One customer's device | That customer's data, until another device removes it |
| The platform's app release process | What the app can read, for customers who install the update. The one broad risk left |

The limits are listed plainly in [`docs/SEALED-LOG.md`](docs/SEALED-LOG.md#7-limits-that-stay).

## What using it looks like

```rust
// A device of the customer's.
let (mut device, root_key) = Device::create(store_url, vault, None).await?;
device.write(b"room 12: Ada Lovelace, 3 to 5 May")?;     // saved at once, online or not
for item in device.sync().await? {                        // everyone's entries, in one order
    apply(item);
}
device.ack()?;

// An integration. It can deliver; it can read nothing.
let mut sender = Sender::new(store_url, log_id, sender_key);
let receipt = sender.deliver(b"new booking: Grace Hopper").await?;
```

A complete small app is in [`crates/hotel`](crates/hotel/src/lib.rs).

## Run it

You need Rust and `curl`. Everything runs on `127.0.0.1`.

```bash
scripts/dev.sh              # start a store on a local folder and run the hotel example against it
scripts/dev.sh --smoke      # the same, then stop: prints PASS or FAIL
```

To run a store yourself: `cargo run -p haystash-store -- --data ./objects` (a folder), or with
`--s3-endpoint` and `--s3-bucket` (an S3-compatible bucket; see the top of
[`crates/store/src/main.rs`](crates/store/src/main.rs)).

## What's in the repo

| Path | What |
|---|---|
| `crates/core` | The cryptography every other crate uses: keys, encryption, signatures, the signed claim, the code that ties a new device to its approver. No I/O. |
| `crates/log` | The sealed log's rules: entries, the chain, who may write what at each position, sealing, signed requests and receipts. No I/O. |
| `crates/store` | The store: the service, and its folder, S3 and in-memory backends. |
| `crates/client` | What an app links: `Device`, `Sender`, `RootKey`, `Vault`. |
| `crates/hotel` | An example app (a small hotel's front desks and booking channels) and the stress test. |
| `apps/site` | The website (haystash.com). After editing `how.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy for AI agents. |
| `docs/` | [`SEALED-LOG.md`](docs/SEALED-LOG.md) (the design, its limits, and which test backs which claim), [`PROTOCOL.md`](docs/PROTOCOL.md) (the exact formats), [`QUANTUM.md`](docs/QUANTUM.md) (the algorithms). |

About 6,300 lines of Rust and 4,200 of tests. The network this replaced (relays, storage
nodes, a coordinator, erasure-coded pieces, a ledger, per-device SQLite) is at the git tag
`last-network-tree`.

## Tests

You need only Rust.

```bash
cargo test --workspace                                   # everything, about a minute after building
HAYSTASH_SEEDS=600 cargo test -p haystash-client --test random     # more random schedules
HOTEL_STRESS=5 cargo test -p haystash-hotel --test stress -- --nocapture   # a larger stress run
scripts/dev.sh --smoke                                   # the example against the real store binary
```

## Contributing, security and license

- Contributions are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in
  public issues.
- Licensed under the [Apache License 2.0](LICENSE).
