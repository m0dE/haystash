# haystash-relay: notes

Status: prototype. Local only, not audited. Built against design 01 §4.1, §5.1, §7.3 and
decisions D0–D5. Routes: `API.md`.

## What it is

One process serving many spaces. Per space: `spaces/<space id>/space.db` (SQLite: the space
crate's `SqliteStore` for genesis, member entries, changes, deliveries and small claims, plus
relay tables on a second connection to the same file) and `spaces/<space id>/segments/<id>`
(sealed segment bytes). All work on one space runs under that space's mutex; different spaces
do not block each other. The relay holds no key that opens anything: changes, deliveries and
segments are sealed by devices and senders (test: no plaintext marker anywhere in the data
directory).

Every check on a signed object is the space crate's: `relay_view::{check_auth,
check_member_entries, check_change, check_delivery, check_member_claim}`, `sync::{heads, plan,
apply}`, `snapshot::{garbage, hot_droppable}`, and `haystash_pieces::Manifest::open` for
manifests.

## Choices where the design was silent

- **Member line.** Pushed member entries go through `relay_view::check_member_entries` as one
  all-or-nothing group (so `[revoke, rekey]` goes in one push), inside the space lock: a
  compare-and-swap on the head. A refusal for not extending the head is answered `not-head` with
  the current head id. Entries are sorted by `(seq, at_hlc)` before the check. One relay per
  space takes member writes (`Config::member_writes`); its peers copy (`--copy-only`, answer
  `not-member-relay`). Which relay is the member relay is configuration, not discovered.
- **Sessions.** Challenge (single use, 5 minutes) → signed `space-auth` answer → a random
  session id in a header, valid 10 minutes, in memory. Every request re-checks the caller is
  still an active device or a listed sender, so revoke and sender removal bite at once. A sender
  may post only deliveries it signed itself.
- **Change admission tip.** `check_change` is given the change held at the pushed change's place
  if any (so a second change there is refused as "place already filled"), else the one just
  before it (else a gap).
- **Pull cursor** is a position in a per-space arrival log (`relay_log`), never an order. The
  same log drives replication.
- **Subscribe** is a long-poll (`/wait`, ≤ 30 s), woken by a `tokio::sync::watch` per space.
  Simpler than server-sent events and survives proxies; a client just loops.
- **Receipts** are `relay-receipt` claims `{space, relay, changes[], deliveries[], at_ms}` signed
  by the relay key, listing every id rather than a Merkle root plus proofs (simpler; a batch is
  at most 1000 ids). A duplicate push also gets a receipt (the relay does hold it).
- **Signed heads.** `GET heads` includes a `relay-heads` claim over what the relay says it holds,
  so a device that later sees the relay serve less has signed evidence. Detection itself is the
  device's `sync::behind` against its own chain and other relays.
- **Inbox removal.** A member's signed ack removes the deliveries at once (the design says "once
  the changes are in a closed segment, or after 30 days"; a relay cannot see which changes carry
  a delivery, so the ack is taken as the device's statement that they are written; the device
  should ack after its changes are pushed). Unacked deliveries go after 30 days. The queue slot
  stays, so a replayed delivery is a duplicate (and costs no quota).
- **Quotas** are per (space, sender) per UTC day by the relay's clock, stored in SQLite, checked
  with `check_delivery`. Duplicates are not charged.
- **Hot tier.** Segments are taken with their member-signed manifest; the relay checks the
  manifest signature against an active device and that SHA-256 of the bytes is the manifest's
  segment hash. Snapshot heads are taken only after all their chunks. Space heads only if newer
  (`made_ms`) than the one held.
- **gc.** The relay drops only segments listed in a member-signed `gc` whose named snapshot head
  it holds, and only those `snapshot::garbage` finds covered: the relay computes each segment's
  covers itself from the manifest's change hashes and the changes it holds (the manifest's own
  covers are in a sealed sidecar). It never drops chunks of the named or the newest snapshot.
  The grace period is the signer's call (`skip_grace = true` at the relay), because deletion on
  request (§7.4) skips it and a gc record does not say which case it is.
- **Hot-tier drop** (`hot_droppable`): "fully placed in the cold tier" is read as "listed, with
  its placement epoch, in the newest member-signed space head". Swept about once a minute.
- **Replication** is push. Each relay keeps, per space and peer, a cursor into its arrival log
  and sends what follows as a `relay-replicate` claim signed by its key (segment bytes travel
  beside the claim; they are checked against the manifest, not the relay's signature). The
  receiver accepts copies only from configured peers, whose keys it fetches from `/v1/relay`
  and pins by the configured key id; it re-checks every object (`sync::apply(.., Replicated)`
  for entries and changes). Cursors advance only after the peer answered; refused items are
  logged and skipped. Copies bounce back once and are duplicates.
- **Metering** counts storage now held per space (member entries, changes, waiting deliveries,
  hot segments; count and bytes) for operator keys given at start. No traffic counters yet.
- **Genesis publishing is open**: anyone may create a space on a relay with a valid,
  self-certifying genesis, at most 60 new spaces a minute per relay (security review). Who may use
  which relay (assignment, payment) is for a later crate.
- **Security review limits:** 256 open challenges per space, 16 live sessions per (space,
  caller), a lone `revoke` (without its `rekey` in the same push) is refused, replicated claims
  signed by a revoked device are refused, and snapshot and space heads may not be stamped more
  than 5 minutes ahead. See `crates/space/SECURITY-REVIEW.md`.
- **Time** comes from a `Clock` (`SystemClock`, `ManualClock`). Long-poll timeouts and the
  background loop use real time.

## Simplified or left out

- No TLS in the process (put a post-quantum terminator in front). No rate limits beyond body
  caps (16 MiB), item caps per push (1000), quotas and an open-challenge cap.
- No 2-of-3 durability tracking: the device collects receipts from several relays itself.
- Hot holders are not chosen by rendezvous and region; peers are configured by hand.
- A relay that joins late gets a space only through replication from a peer (the 5-minute rule
  and the line rule stop a device from pushing an old member line to an empty relay).
- Sessions and challenges are in memory (lost on restart; clients log in again).
- Deletion of a whole space (`delete{space}` and deletion receipts) is not built.
- A delivery acked at one relay before it was copied to a peer is never copied; a sender
  replaying it to that peer would get it taken there (the device dedups by delivery id anyway).
- The replicator walks every space every round; fine for a prototype, not for millions.

## What I would not trust yet

- **Concurrency under load.** Two SQLite connections per space under one mutex; long-polls,
  replication and requests interleave. Tested lightly (a two-writer race), not under load.
- **Replication edge cases.** Out-of-order arrival across payload boundaries, a peer that was
  down for a long time, and a peer that refuses a whole copy (it is retried every round,
  forever) have not been exercised.
- **Abuse resistance.** An unknown key costs one signature check per challenge answer; genesis
  publishing is open; nothing limits the number of spaces or sessions beyond memory.
- **gc correctness** depends on the relay holding the changes named in a manifest; a relay that
  pruned or never had them keeps the segment (safe direction).
