# haystash-pieces: notes

Choices made where the design was silent, what is simplified or left out, and what not to trust
yet. Design references ("design 01", "D3") are section labels of the network's design; its public
description is `docs/network/PROTOCOL.md`.

## Choices

- **Release slots are 15** (decision sheet D3), not the 10 in design 01 §5.5. It is a parameter
  (`SpreadParams::release_slots`, `registry::DEFAULT_RELEASE_SLOTS`). A node's slot is computed,
  `hash(node id) mod slots`, never chosen; `verify_node` refuses a record whose slot differs.
- **Padding.** Pieces are at least 4 KB (§5.3). The data pieces are padded past the end of the
  segment with a keystream from the segment hash, not zeros. With zeros, a small segment's data
  pieces were identical and all-zero, so a node could pass audits for them while storing nothing
  (found by a test). Nodes see only the blind id, a one-way hash of the segment id, so they cannot
  compute the padding. Rebuild truncates it away.
- **Segment id = segment hash.** Both fields are in the manifest as §3.8 lists them; `Manifest::check`
  refuses a manifest where they differ. If the space crate names segments differently, this rule
  is the one to change.
- **Placement epoch is in the signed manifest body in the clear**, beside the opaque sealed
  sidecar (which carries `covers` and anything else members want hidden). Nodes never see the
  manifest; they see `PieceDescriptor {blind id, index, root, piece size}`.
- **Node kinds and groups.** A light node's "who vouches" group is its platform; an anchor's or
  relay's is its operator. Platform and operator ids share one namespace, so a platform that runs
  anchors under the same id counts as one group. Relays never receive cold pieces. Anchors have
  no site.
- **Fullness is published.** "Skip a node if it is full" (§5.4) is expressed as a list status
  `Full`, plus `capacity >= piece size`. Only `Active` nodes take pieces. This keeps placement a
  pure function of the public list, so anyone can recompute it.
- **Under-spread.** `place` first places every piece it can without breaking any cap (rank
  order, first fit). For the rest, policy `FillEvenly` (default) places each on the node with the
  least total overflow, rank breaking ties, and records every cap broken with its group, count and
  limit; `LeaveUnplaced` leaves them out and records the caps that blocked them. The absolute rules
  (one piece per node, never the space's own site, region, active with room) are never relaxed.
  `Placement::unsatisfiable` lists caps the list cannot meet whatever the placement: fewer than
  `ceil(n / cap)` groups in that dimension (5 for the group and provider caps, as in §5.5; 10 for
  release slots), or too few anchors. `check_caps` is the independent whole-segment checker (G5).
- **Anchor minimum.** Indices `0..anchor_pieces` go to anchors only. If no anchor is left, the
  filling pass puts them on a light node and reports `AnchorMinimum`.
- **Sticky placement and repair.** A segment's placement history is the manifest's step (all
  indices at `placed_epoch`) followed by each recut's step (its indices at its `placed_epoch`).
  `locate` replays it: each step is placed with its own epoch's list and beacon, holding the
  holders of every other index fixed. A repair therefore holds every index it does not rebuild
  fixed, including holders that are offline. `repair::place_repair` uses the same rule, so its
  result equals the replay.
- **Recut ordering.** Recuts carry `seq` (1, 2, ...), checked against the segment state. The
  countersignature names the recut by `claim_hash` and the repairer by key id. A repair recut
  keeps the code, so its roots must equal the member-signed ones (cutting is deterministic); only
  a code change brings new roots, and those can be checked against the bytes with
  `verify_recut_bytes`, and every rebuild is checked against the member-signed hash anyway.
- **Repair trigger** for other codes: `k + ceil(3 (n − k) / 5)`, which is 22 for 10-of-30.
  Healthy means `Ok` or `Offline` (offline is not lost). Exactly `k` healthy is `Critical`: the
  plan is marked urgent and pins every remaining holder (no draining, no deletion) until done.
  Fewer than `k` is `Unrecoverable` from pieces: restore from the hot tier or a member and recut.
- **Audits.** Block indices are distinct, derived from beacon, epoch, node, blind id, index and a
  counter. The answer names the challenge by an id covering all of those, so a replay from another
  epoch or another node is "not an answer" (`Err`), not evidence. `Ok(Fail)` is reserved for a
  node-signed wrong answer to the right challenge, which `check_fault` accepts as provable.
  `check_fault` takes the piece descriptor and beacon from the verifier's own sources and
  re-derives the challenge, so a checker cannot invent one. A "no answer" report is accepted but
  `provable = false`.
- **Node list.** The coordinator signs only the head `{cell, region, epoch, count, root}`; entries
  ship separately and hash with an explicit field encoding (no JSON in the hash). Entries are
  sorted by node id with no duplicates.
- **Hashes.** Every domain hash is `sha256` over a core `Transcript` with its own label
  (`haystash-placement:v3`, `haystash-audit-block:v1`, `haystash-blind:v1`, ...). Merkle trees use
  RFC 6962 hashing, copied from fea2412.

## Simplified or left out

- **Who may sign.** The crate checks signatures against keys the caller passes. Whether a key is
  a current member, the coordinator of record, an assigned repairer, or a voucher for a group is
  for the caller (space crate, coordinator registry).
- **Beacon.** Taken as a 32-byte value. No beacon claim type, no signer check.
- **Timing.** `answered_in_time` is a helper; nothing here keeps clocks or measures deadlines.
- **No storage, no I/O, no wire routes.** Pack files, piece indexes, transfers and the
  "lost after 7 days" timer belong to the node and coordinator crates.
- **Home cells and cell membership** are plain rendezvous (`cell_of`, `home_cells`). "First home
  cell that has room" is the caller's choice. Cell size caps are not enforced here.
- **Hot tier holders** are not chosen here. Only the 7 space-head anchors are (`head_holders`).
- **Release-slot check on list entries.** `verify_node` checks the slot on a node's own record;
  `NodeList::check` does not recompute slots for every entry. A coordinator that publishes a
  wrong slot in its list would pass that check.
- **Code change and blind id.** After a recut to a new code, piece index `i` of the new code is
  ranked with the same blind id as old index `i`, so the same node may be picked for both. Old
  pieces must be collected by the caller.
- **Garbage collection claims** (`gc{segment ids}`, `delete{space}`) are the space crate's; here
  they are opaque claims a receipt points at by hash.

## Not to trust yet

- **Audit strength against a smart cheater.** A node that keeps the Merkle tree's inner hashes
  (small) but drops a share of blocks passes whenever no dropped block is sampled. With 8 blocks
  the detection per challenge is `1 − (1 − δ)⁸` exactly as §7.1 says, so G6 rests on repeated
  challenges, and "rebuild on demand" is only an economic deterrent.
- **Placement fairness under heavy load.** The filling pass is greedy and per index, not an
  optimal assignment. It is even enough in the tests (one platform and one operator end 15/15)
  but it is not a proof of "most even possible".
- **Performance at cell size.** Placement sorts the whole cell per index (30 × 3,000 hashes and
  sorts per segment). Fine for a coordinator; not measured at scale.
- **The serde wire form** (base64url strings for hashes and bytes) is not yet shared with the
  space crate's conventions; check before freezing.
- **No outside review.** Prototype, local only, not audited.
