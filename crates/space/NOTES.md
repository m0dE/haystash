# haystash-space: notes

Status: prototype. Not audited. Built against design 01 §1–§4, §9, §10 and decisions D0–D5.

## Choices where the design was silent

- **Ids.** Change id and member entry id are `Claim::signed_hash` (SHA-256 of what the signature
  covers, without the signature). They are the same before and after the post-quantum half is
  stripped for archiving, so `prev` links and the manifest's change list survive archiving.
  Signatures are deterministic and strictly verified, so leaving them out of the id loses nothing.
- **Core additions (additive only).** `VerifyKey::verify_classical`, `crypto::ED_SIG_LEN`,
  `Claim::signed_hash`, `Claim::strip_post_quantum`, `Claim::open_classical`. `open_classical`
  accepts only a 64-byte stripped signature, and `open` still requires the full hybrid one.
- **Genesis** is two claims: the root key signs the body (which carries the root public key; the
  space id is its `key_id`, so it is self-certifying) and the first device countersigns the
  genesis id. Genesis also publishes `box_0`, so senders can deliver before the first rekey.
- **Member chain: one line (D5, revised during the build).** Each entry names one `prev`
  (genesis or an earlier entry), `seq = prev.seq + 1` and `at_hlc > prev.at_hlc`.
  - **Who gets in is decided by the line, not by times.** `chain::extend_line` is the one
    ingress rule, used by `relay_view::check_member_entry`/`check_member_entries` and by
    `sync::apply` for both `Ingress` modes: a store that holds entries takes a new one only if
    its `prev` is the store's head (a batch is taken in `prev` order, each on the one before; if
    two extend the same entry, the first in the batch wins). Anything else is a fork: not
    stored, no effect on the view, reported as `MemberFork` (id, prev, signer, whether the
    signature checks against a device the line knows, the claim) in
    `sync::Applied::member_forks` (and in `rejected` with `sync::FORK_REASON`); a relay refuses
    it with `Error::NotAuthorised(relay_view::NOT_THE_HEAD)`. The earlier design ordered
    concurrent entries by `(at_hlc, signer, id)`, so a revoked device could sign "revoke my
    revoker" with an earlier time on the old parent and win; now that entry is a fork.
  - **Reading a line** is still `chain::resolve` with its rules: an entry counts if its `prev`
    counted, its signer is active there and its action is valid in the state so far. On one
    line the `(at_hlc, signer, id)` order is the line order (stamps rise along `prev`).
  - **A store with no entries yet** (new device, restore, empty relay replica) takes the line it
    is handed. If that batch holds a fork, the line is picked by following `prev` from genesis,
    preferring entries in `(at_hlc, signer, id)` order (deterministic, whatever the batch
    order); the other branch is reported. Last resort only.
  - A counted `revoke` of X also voids every X entry that is not an ancestor of the revoke and
    everything built on them (rule kept; on one line it has nothing left to do, it matters only
    for the last resort above).
  - Relays still admit a pushed member entry only within 5 minutes of their clock, either way
    (`check_member_entry_fresh`, `Ingress::Pushed`). A cheap sanity check, no longer the defence.
  - **Creating an entry stores nothing.** `Device::add_device`, `revoke`, `rekey`, ... only sign
    on `view.head()`, and refuse (`NotAuthorised`) if this device is not active in `view`. The
    caller pushes it; the relay stores it if `check_member_entry` (or `check_member_entries` for
    `[revoke, rekey]`, all or nothing) is Ok; the device then stores it with `sync::apply(..,
    Ingress::Replicated, ..)`. `NOT_THE_HEAD` means: pull, re-create on the new view, retry.
    Storing before acceptance would make the device treat the relay's line as a fork.
  - Retire and revoke may not leave zero active devices. A device may not revoke itself (retire
    instead). A device id is never re-added.
  - `add` seals every secret the adder holds (all epochs), not only the current one, so a new
    device can read history in older segments.
  - `rekey` must seal to exactly the active devices, and to the recovery key once one is set.
    Relays check the recipient list; they cannot check the seals.
  - `sender_add` for a listed sender updates it.
- **Epoch keys.** A device keeps every secret sealed to it, including from a rekey that lost a
  race, and opens with any candidate of the epoch. It seals only under the candidate whose box key
  the resolved chain publishes.
- **Change counting** (member view, the same for relays and devices): the device was added before
  the change's stamp; a retired device's changes count if stamped before the retire; a revoked
  device's count only up to `last_ok` (by `seq` and, at `last_ok_seq`, by id); the epoch exists.
  The revoke carries `last_ok_seq` beside `last_ok` so a relay can check without the change.
- **Forks in a device's own chain.** Relays refuse a second change at a filled place. Devices keep
  both (evidence, reported by `Replica::forks` and `sync::Applied::forks`) and count the one with
  the smallest id. For a revoked device, the path back from `last_ok` is taken.
- **Delivery de-duplication** is keyed by `(sender, delivery id)`, not the id alone, so one sender
  cannot suppress another's delivery by reusing its id. The context of the sealed box binds the
  space, the sender and the id.
- **Quotas** count a delivery as its JSON-encoded claim. Days are UTC days. Removed deliveries keep
  their queue slot so a replay is not taken in again.
- **Senders:** relays require a sender listed now; members accept a sender removed after the
  delivery was sent (deliveries already in an inbox stay valid).
- **Segment format:** `"HSEG" ‖ version ‖ kind ‖ epoch ‖ nonce ‖ iv ‖ AES-GCM`. The epoch is in the
  clear so a restoring device knows which key to try; cold nodes therefore see the epoch number.
  The bundle is JSON of stripped change claims, padded with `crypto::pad`.
- **Snapshot id** is a hash of its chunk ids, not of its plaintext, so a relay cannot confirm a
  guess about the state. Chunks carry a random tag that ties them together inside the seal.
- **Snapshot base and late changes.** The record store is commutative, so a late change applies
  on top of a snapshot. The deliveries taken in the snapshot are final: a late change carrying one
  of them applies nothing, even if it would have come first in the order. Rare, and documented.
- **Sync** sends the full set of member entry ids (chains are small) and per-device highest seq.
  `apply` stores only member entries that extend the line held (above). An entry that arrives
  before its `prev` is reported as a fork that time and taken in the next round, when the peer
  offers it again with its `prev`. Usually one `resolve` per batch.
- **Request authentication** (`relay_view::check_auth`): a signed `space-auth` claim over the
  relay's challenge, valid for 5 minutes either way, from an active device or a listed sender.

- **Security review (see `SECURITY-REVIEW.md`).** A recovery key goes with the device that
  registered it when that device is revoked (`MemberView::recovery_by`); a relay refuses a
  `revoke` not followed by its `rekey` in the same push; `Device::write`, `seal_segment` and
  `make_snapshot` refuse while the line ends on a revoke (`MemberView::rekey_pending`);
  `open_snapshot` refuses heads signed by a revoked device and heads whose covers differ from the
  sealed snapshot; `add_device_approved` / `join_approved` bind the approval code into the add;
  `Sender::deliver_in` seals to the box key of a member line the sender resolved itself.

## Simplified or left out

- **Recovery kit writing.** `member::recover_keyring` opens every secret sealed to the recovery
  key, so the kit can read everything and leave with the data. It cannot sign: resuming writes
  in the same space after all devices are lost needs a member, which the design does not define.
  The 72-hour delay and the gate factor are the device and keeper crates' job.
- **Freeze, device factor and gate factor** are not here (device crate). The keyring has no
  `Serialize` (rule M4); the device crate persists it, for example with `Keyring::seal_all` to the
  device's own box key.
- **Schema skew.** `min_reader` above the replica's version holds the change as pending (it still
  takes its delivery id). The "only the newest schema may snapshot" rule is the caller's: the
  snapshot records the maker's schema but nothing enforces it here.
- **`member_head`** in a change is carried but not checked.
- **Receipts, the hot tier's 2-of-3 durability, LAN discovery, transports**: relay and device
  crates. This crate gives `sync::behind` to compare heads (rollback and withholding detection).
- **Manifests** (piece roots, hybrid signature over the segment hash and change hashes) belong to
  `haystash-pieces`; `segment::open_changes` checks a segment against the manifest's change list.
- **Space head** and **gc** are formats plus `garbage` and `hot_droppable`; nobody enforces cadence.
- **Deletion receipts, residency** are not here.
- **Version bytes:** every format carries `v = 1`; accepting the previous version is not built
  (there is none yet).
- `Replica` recomputes from scratch when a view changes or an order-dependent conflict appears;
  fine for a reference implementation, slow for very large spaces.
- SQLite `changes_after` orders forks at one seq by id bytes after the query; with a `limit` that
  cuts inside a fork, MemStore and SqliteStore could return different copies. Harmless for sync.

## What I would not trust yet

- **A brand-new device trusts the line its relays show it.** With no history it cannot tell a
  real line from one a relay (colluding with a revoked device) made up; the only check is the
  approval code the user compares when the device is added. Once it holds a line, it never
  takes another one; it reports it.
- **With several relays, membership writes must go to one relay** and the others copy from it.
  Two relays taking entries on the same head split the space: devices keep whichever line they
  got first and report the other. Nothing here repairs a split (a person must choose), and a
  quorum of relays for membership is not designed (decisions, "Revisions during the build").
- **A relay can still refuse or withhold.** It cannot get a back-dated entry into a device that
  holds the line, but it can refuse honest entries ("not the head" forever) or show a stale line.
  `sync::behind` against a second relay or a LAN peer is the detection.
- **The last-resort rule** (fresh store, forked batch) still orders by signer-written times.
  Deterministic, but a revoked device's back-dated branch wins there if a relay hands it over.
- **Resolve's void rules** are kept and tested, but new and subtle; they need an outside review
  and a model check over many concurrent adds, revokes and rekeys.
- **Relays cannot check payloads.** A member device can sign a change whose ciphertext nobody can
  open; relays accept it, members hold it as unreadable. This is inherent to D0.
- **A compromised member wins a genuine race.** Two members revoking each other on the same
  head: the first the relay takes wins, whatever the stamps say. Freeze (D5) is the backstop.
- **Clock-dependent tests use a fixed clock.** The 5-minute rules take `now` from the caller; the
  device and relay crates must pass a real clock and must not trust a peer's.
