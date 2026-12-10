# haystash-coordinator: build notes

Choices I made where the design was silent, and what is simplified. Written overnight with no one to ask.

## Choices

### Cells, keys and the beacon

- **One cell per region.** Each coordinator process is one cell. There is no cell-to-cell protocol.
- **Beacon.** The beacon is `dhash("haystash-beacon:v1", sig)` over the coordinator's signed beacon claim. That claim binds the epoch and the list root.
  - The signature is deterministic, so the coordinator cannot grind the beacon by re-signing.
  - It can still grind by changing the list, for example by delaying an admission. That residual risk is accepted.

### Who may submit, read and delete

- **Billing grant.** A platform signs a `billing-grant` claim covering `{platform, billing_id, space, member key id, site}`.
  - A submit must be signed by that member key, and the member key must have signed the manifest.
  - The space is metered and billed as `"platform/billing_id"`.
  - A submit is refused when the ledger says writes are not allowed for that platform (`Ledger::standing`).
- **Readers.** The coordinator lets three kinds of key locate and relay a segment:
  - the member key that signed the manifest;
  - the billing platform's key;
  - any key holding a grant from that platform for the same space.

  This only controls who may use the coordinator's bandwidth. The bytes are sealed anyway, and anchors serve pieces to anyone who has the blind id.

### Placement and audits

- **Placement.** Pieces are placed with `pieces::placement::place` (spread rule, at least 6 on anchors). When there are too few eligible nodes, the segment is placed anyway (FillEvenly) and reported as `under_spread` with the caps it misses.
  - Pieces that could not be delivered are marked `Unplaced` and repaired like lost ones.
- **Audits.**
  - Each epoch, `pick_audits` and `Challenge::derive` run on that epoch's beacon.
  - Anchors are asked directly; light nodes receive their audits on their next poll.
  - When the epoch closes, an unanswered audit is a timeout. A timeout marks the piece offline, still counted as healthy, and files a `NoAnswer` record with `provable=false`, which is not a fault.
  - A wrong signed answer is a provable `WrongAnswer` fault and marks the piece corrupt.
- **Losses.** A node is declared lost when it has been silent for longer than `light_loss_ms` (7 days) or `anchor_loss_ms` (24 hours). Both are configuration values.
  - A node that holds pieces is also lost when it has left every audit unanswered (timed out or refused) for that long, even if it keeps polling (`nodes.missed_since_ms`, cleared by a passed audit).
  - Anchors are pinged before losses are declared, so a coordinator outage does not make live anchors lost.
  - Losses are checked at each epoch rollover. Lost is permanent.
  - Admins can mark a whole operator or platform lost at once with `/v1/admin/groups/lost`.

### Repair

- **Repair is lazy.** It runs when healthy pieces drop to 22 or fewer (`RepairParams::for_code`), at most one repair per segment per epoch, most urgent first.
- **The coordinator is the repairer.** It:
  1. gathers `k` pieces (anchors directly, light nodes through a fetch request on their poll);
  2. rebuilds the segment;
  3. makes the recut and countersigns it itself;
  4. places the new pieces with `place_repair`.

  The coordinator is trusted here; the recut is still checked with `open_recut`.

### Release rollout

- Opening more than `rollout_hold_slots` slots (default **4** of 15, per the build-time revision) is refused until two things are true:
  - a full epoch has passed since the rollout started;
  - no audit has failed on a node running the new version.

### Money

- **Metering.**
  - Space-months are billed for every live segment in every epoch.
  - Stored and cold bytes are charged per piece.
  - Holders are paid for their pieces: an anchor through its operator, a light node through `Holder::LightNode` with its site.
  - Relay and repair traffic is credited to the coordinator, acting as an operator.
- **Prices.** `run_round` runs once a week per tier. Anchors ask a fixed `anchor_ask`, and cold light capacity asks 0. If a round fails, prices fall back to the band floor.
- **The ledger is not stored as such.** `Ledger` cannot be serialized to JSON (its maps have enum keys). On open it is rebuilt from two things:
  - the platform openings (`groups.opened_ms`);
  - the stored settlement reports, applied in epoch order.

  Settling books onto a clone of the ledger, stores the record, and only then swaps the clone in.

### Signed requests

- Signed requests carry `{method, path, sha256(body), to, at_ms, nonce}`. They are refused if addressed to another coordinator, more than `request_window_ms` (5 minutes) from the coordinator's clock, or already seen. Registration is signed by the node itself. See `SECURITY-REVIEW.md` for this and the other review fixes.

## Simplified or missing

- **Recuts and draining.**
  - Only repair recuts exist; there is no code change. Recuts are recorded and readable.
  - There is no graceful drain with copy-before-leave.
- **Repair.**
  - Repair pinning (the design's limit on how far a repair may move pieces) is only approximated by the ordering in `place_repair`; it is not enforced separately.
- **Tiers and checkers.**
  - There is no hot tier. Everything is billed and placed as cold.
  - There are no peer checkers. The coordinator is the only auditor, so audit honesty rests on it.
- **Node facts.**
  - A node's ISP is what it declares, not what its IP shows.
  - The "light nodes never listen" rule is structural (the light code never binds); it is not verified.
  - The rule of at most two light pieces per space and site is not enforced beyond what `place` does.
- **Deletion to light nodes.** Delete orders reach light nodes only on their polls. A node that never comes back leaves its receipt missing, and `deletion_status.missing` shows that.
- **Residency.** Region and "anchors only" are set per segment at submit. There is no per-space policy store.
- **No test checks logs** for leaked identifiers. The plaintext test only scans disk.
- **Test timings.** `TestNet` uses shortened loss timeouts (2 days light, 1 day anchor) and 1-day epochs.
- **No HA.** One process, one SQLite file. A crash mid-tick is safe; ticks are idempotent and re-run. But there is no failover.
