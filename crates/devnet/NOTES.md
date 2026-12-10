# haystash-devnet: notes

Status: prototype. Local only, not audited. Nothing here is deployed.

## What it is

- `Devnet` (library): the whole network in one process for tests. The coordinator crate's
  `TestNet` (16 anchors from 4 operators, 32 light nodes from 4 platforms over 8 providers,
  light nodes polling every 100 ms), two peered relays (the first takes member writes), the
  platform's gate and a recovery escrow (`GateService`, SQLite files), platform 0's
  `GrantDesk` (billing grants and the segment list for the cold tier), and devices whose cold
  tier is the coordinator (`haystash_device::CoordinatorCold`). Helpers: `create`, `join`,
  `space(n)`, `sender`, `deliver`, `advance_epoch`, `settle`, `kill_relay`/`revive_relay`,
  `kill_node`/`revive_node`, `wipe`, `reopen_with_clock`, `service_dirs`, `find_marker`.
- `haystash-devnet` (binary, `launcher.rs`): the same set as real services on fixed ports of
  127.0.0.1 with the machine's clock (relays 7701/7702, coordinator 7710, gate 7711, escrow
  7712, anchors from 7720; 12 anchors, 20 light nodes; 60-second epochs). Writes the platform
  keys (`plat-<i>.key`) and `net.json` to its data directory. Ctrl-C stops it. The gate and escrow
  take enrolments only with the token in `enroll.token` (tests: the device crate's
  `TEST_ENROLL_TOKEN`, as `ENROLL_TOKEN`).
- `tests/stories.rs`: the end-to-end stories 1–4 and 6–8 plus one on the grant desk;
  `tests/nobody_else_can_read.rs`: story 5 (it also runs the demo platform backend).

## Choices

- **One clock.** The coordinator's `TestNet` makes its own `haystash_node::clock::ManualClock`
  and cannot be handed another. So that is the master: relays, gate, escrow, the grant desk
  and devices read it through `DevClock`, an adapter to the relay crate's `Clock` trait.
  `CoordinatorCold` stamps its signed coordinator requests with the device's clock (the
  coordinator checks them within 5 minutes of its own).
- **Relays are started here, not with the relay crate's `TestRelay`**, because `TestRelay`
  takes only the relay crate's `ManualClock`. Same `Relay::new` + `server::serve`, so kill and
  revive keep the port, the data and the key.
- **Stories run one at a time** (a static async mutex): each starts about fifty services, and
  running them together on four cores made nothing faster.
- **"Wipe every device but keep membership" (story 3)** uses the recovery kit, the only way the
  device crate supports when no member device is left: the kit reads the member line from a
  relay and every segment from the cold tier through the coordinator, and the test checks the
  state hash and the export are identical; then it starts a new space from the recovered
  records (the kit cannot sign in the old space; the device crate's limit). The kit's reader
  key gets a read grant from the platform's desk as a Rust call: that is the platform helping
  (the `Via::Gate` path).
- **Placement check (story 3)** is done twice: the coordinator's own `breaches` and
  `under_spread`, and the test's own count from the signed node list of the epoch (≤6 per
  vouching group, ≤6 per provider, ≤3 per release slot, ≤1 per customer site, ≥6 on anchors,
  one piece per node).
- **Repair (story 3)**: 9 holders (3 anchors, 6 light nodes) go dark; epochs advance until the
  coordinator declares them lost and repairs; the test checks 30 healthy pieces, none on a dead
  node.
- **The marker scan (story 5)** looks for the raw bytes, hex (both cases), and base64 and
  base64url at all three alignments (an encoding of a longer text containing the marker
  contains one of those). It scans the relays, the coordinator, every storage node, the gate,
  the escrow, the devnet's grant desk and the demo platform's data directory, and proves itself
  on the device's own export (raw, base64url and hex copies).
- **The bill (story 7)**: "balances" is checked as: payouts total exactly what platforms pay;
  what platforms pay is their gross less light-node offsets; the three pools differ from the
  gross only by rounding dust (which the ledger gives the treasury). "No token anywhere"
  checks the invoice and the whole settlement record for `token`, `coin`, `wallet`. The record
  does name `staked_operators_paid`; stake is in dollars (D6), so that word is allowed.
- **Story 8** reopens the revoked laptop with a clock 61 seconds behind (before its own
  removal) and has it revoke the manager. The member relay refuses; both relays still show the
  manager active and the laptop revoked; the laptop cannot sync; its later writes never reach
  anyone.

## Simplified or left out

- The launcher has no restart story for the coordinator's genesis (a fresh data directory is
  assumed by `scripts/net-dev.sh`), no TLS, and the light nodes poll every second.
- The devnet's platform is a `GrantDesk` only; the full platform backend is the demo PMS
  (`crates/demo-pms`), used by story 5 and by `scripts/net-dev.sh`.
- No LAN sync between devices (not built in the device crate).
- Timings: real time is used only for network round trips, the relays' 100 ms replication and
  light-node polls; a few waits of 300–400 ms let replication catch up.

## What I would not trust yet

- The stories cover the main paths once each; they are not property tests and do not inject
  random faults.
- Story 6 checks that sync carries on through the copy-only relay; member writes (approvals,
  revokes) still need the member relay, by design.
- The launcher is for trying things by hand; its port layout is fixed and it assumes nothing
  else listens on 7700–7799.
