# Plan: build the sealed log, then remove the network

**Status: a plan. Nothing in it is done.** The design is in [`SEALED-LOG.md`](SEALED-LOG.md);
this document says in what order it gets built, what is reused, what is deleted and what must
be true before each step counts as finished.

## 1. Ground rules

1. **The old code stays untouched until the gate (phase 5).** The new crates are built beside
   it. Nothing is removed piece by piece.
2. **The written protocol comes before the code** and is kept in step with it.
3. **Every phase ends with tests that pass in CI.** A phase is not finished because the code
   exists.
4. **No new part to close a gap.** If something cannot be closed by the four rules of the
   design, work stops and the design is revisited.
5. **No primitive outside `haystash-core`,** as today.
6. **No database.** The new crates depend on no database library, and after the removal CI
   fails if one appears in `Cargo.lock`.

## 2. What gets built

| Crate | Role | Depends on | Rough size |
|---|---|---|---|
| `haystash-core` (kept) | Primitives, the signed claim, encoding, TLS | | 1,300 lines today |
| `haystash-log` (new) | The protocol, with no I/O: entries, the control line, rights, epochs and the key ring, the chain, receipts, snapshot markers, checking a batch of entries | core | ~1,500 |
| `haystash-store` (new) | The service: storage backends, append, read, wait, trim, blobs, limits, the HTTP API | core, log | ~1,500 |
| `haystash-client` (new) | What an app or integration links: `Device`, `Sender`, `Root` | core, log | ~2,000 |
| `haystash-demo-pms` (rewritten) | The hotel example on the log | client | ~1,500 |
| `haystash-e2e` (new, replaces `devnet`) | End-to-end stories and the hostile-store tests | all | tests only |

Sizes are estimates, not measurements. The store never links the client, and the protocol crate
has no network or disk code, so it can be read and audited on its own.

## 3. Phases

### Phase 0: the written protocol

- `docs/sealed-log/PROTOCOL.md`: the exact fields of each entry kind, what is signed, the chain
  formula, the receipt, the routes of the store and its refusals.
- Confirm decision 5 of the design (a sealed delivery never expires).

*Finished when:* the owner has read it and every rule of the design maps to a field or a check.

### Phase 1: `haystash-log`

- Genesis and the log id; the root key.
- The control line: add and remove a key with its rights (admin, write, read, deliver with a
  size and daily limit), start an epoch. One line, each entry naming the one before it.
- Epochs and the key ring: content key and box key from each epoch's secret; every past secret
  kept; secrets sealed to each device and to the root key.
- Sealing and opening a device's change; sealing and opening a delivery; padding.
- The chain: the value at each position, the store's receipt, the value a device says it saw,
  and the check that exposes a split history.
- Snapshot markers and what may be trimmed.
- One function that takes the state at a position and the next entries and returns the entries
  that count and the new state, or the reason it refused.

*Reused:* `Claim`, `box_seal`, `seal`, `pad`, `Transcript` from `core`; the derivations in
`space/src/secrets.rs`; the shape of `space/src/{member,sender,inbox,relay_view}.rs`; the
approval code in `core/src/custody.rs`. Tests are ported from `space/tests/{attacks,
properties,review}.rs`.

*Finished when:* property tests show that the same entries always give the same counted set; a
removed key never counts after its removal; a control entry naming a stale predecessor never
counts; a delivery sealed in any past epoch opens; changing any byte of any entry is refused.

### Phase 2: `haystash-store`

- A backend with four operations: write only if absent, read, list after a key, delete. Three
  implementations: a folder, the S3 interface, memory. A fourth wraps any of them and injects
  failures for tests.
- Append: check the signature, the author's rights, the epoch rule and the limits; claim the
  next position; return a signed receipt. The same entry sent twice returns the first receipt.
- Read and wait after a position; the control line on its own; trim up to a snapshot; blobs.
- Creating a log needs a platform's token; limits per platform and per sender.
- Signed requests with a short freshness window. Because every write is safe to repeat, the
  store remembers no used requests.

*Finished when:* a crash injected at every step leaves a log that still checks; two copies of
the service on one backend never hand out the same position; one conformance suite passes on
the folder, on memory and on a real bucket.

### Phase 3: `haystash-client`

- `Device`: create a log, join with an approval code, approve, remove a device, add and remove
  a sender, write, sync, snapshot, trim, blobs.
- `Sender`: ask for the current key, seal, append, retry the same sealed entry.
- `Root`: read everything and admit a new device.
- The app supplies two things through small interfaces: where the device's key comes from, and
  where the position, the chain value and unsent changes are kept. A file-based version of each
  ships for examples and tests only.

*Finished when:* the **random-schedule test** passes (devices, senders and admins act in random
order, go offline, crash and retry; every honest device ends with the same counted entries) and
the **hostile-store test** passes (withhold, reorder, roll back, split, replay, inject: each is
detected or has no effect).

### Phase 4: the example and the end-to-end stories

- The hotel example on the client: the platform as a sender, each front desk as a device. Its
  availability data moves from SQLite to a small file-backed store of its own.
- `scripts/dev.sh` replaces `scripts/net-dev.sh`: one store on a folder, the platform, two
  front desks; `--smoke` makes one booking and checks both desks show it.
- Stories ported from `devnet/tests/stories.rs`: two front desks; a booking while the desk is
  closed; a wiped device restores; every device lost and the root key restores; a removed
  device tries to come back; the store goes down and returns.
- `nobody_else_can_read`, ported: a marker written on a device and one sent by the platform
  appear on no disk of the store or the platform.

*Not ported:* the bill, the grant desk, the stolen-laptop freeze, relay failover. Those parts
no longer exist.

### Phase 5: the gate

All of these, then the owner's sign-off:

- Every test named above passes in CI.
- The smoke run passes on a folder and on a real bucket.
- `docs/sealed-log/SECURITY.md` is written: who holds what, the limits, and the test that backs
  each claim.
- One review of the new crates for correctness and one for security, with every finding fixed
  or written down as a limit.

### Phase 6: the removal, in one commit

1. Tag the last commit of the old tree.
2. Delete `crates/{space,relay,device,node,coordinator,pieces,ledger,sim,devnet}`.
3. `Cargo.toml`: drop those members and every dependency nothing uses any more (`rusqlite`,
   `reed-solomon-erasure`, and whatever else a check turns up). Regenerate `Cargo.lock`.
4. `core`: remove what only the old design used (`hlc`, `local`, the two-factor wraps and the
   recovery code in `custody`, and the code that strips the post-quantum half of a signature).
5. Docs: delete `docs/network/`; update `docs/QUANTUM.md`, `README.md`, `CONTRIBUTING.md` and
   `SECURITY.md`.
6. Website: rewrite the homepage diagram and comparison table, replace `network.html`,
   regenerate `network.md`, update `llms.txt`.
7. CI: add the check that fails if a database library appears in `Cargo.lock`.

### Phase 7: after the removal

- **An outside audit.** Realistic at this size; required before any real data.
- **Other languages.** Apps on a customer's computer and platform backends are rarely written
  in Rust. A WebAssembly build of the log and client for browser and desktop apps, and a small
  sender package for backends. Without these few vendors can adopt it.
- **A guide for integration partners** who post directly.
- **A tool that checks a second copy** of a bucket against the chain.

## 4. Risks

| Risk | Answer |
|---|---|
| A mistake in a new protocol | The protocol crate is pure and small; property tests; the audit before real data. |
| Object stores behave differently | One conformance suite run against every backend. |
| One object per entry is slow for long logs | Measure a sync of 10,000 entries in phase 2; pack entries into larger objects only if the number says so. |
| The plan grows | Ground rule 4. |
| Old and new code live side by side for too long | The gate is a fixed checklist, not a judgment. |

## 5. Needed from the owner

1. Confirmation of decision 5 in the design.
2. A bucket and credentials for the conformance run (Cloudflare R2, as decided).
3. The choice of auditor, when phase 5 is near.
