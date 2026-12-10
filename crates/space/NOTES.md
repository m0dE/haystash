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
- **Member chain.** Each entry names one `prev` (genesis or an earlier entry), `seq = prev.seq + 1`
  and `at_hlc > prev.at_hlc`. Order is `(at_hlc, signer, entry id)`. An entry counts if its `prev`
  counted, its signer is active at that point, and its action is valid in the state so far.
  Extra rules:
  - A counted `revoke` of X also voids every X entry that is not an ancestor of the revoke (X's
    acts the revoker had not seen) and everything built on them, then the chain is recomputed
    without them. The void set only grows, so this ends. This stops a revoked device from
    back-dating the add of a sleeper device.
  - Relays admit a member entry pushed by a device only within 5 minutes of their clock, either
    way (`relay_view::check_member_entry`, `sync::Ingress::Pushed`). Without this, a revoked
    device could back-date a counter-revoke of its revoker (directly or through an accomplice)
    and win "first in order". With it, the attacker must act within 5 minutes of the honest
    revoke: a real race, decided by the design's rule.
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
  `apply` stores member entries only if they count once the batch is added (so relays and devices
  converge on the same set), and resolves the chain once per batch.
- **Request authentication** (`relay_view::check_auth`): a signed `space-auth` claim over the
  relay's challenge, valid for 5 minutes either way, from an active device or a listed sender.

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

- **The member-chain fork rules.** They are deterministic and tested (mutual revokes in any
  arrival order, back-dated accomplices), but they are new and subtle. They need an outside
  review and a model check over many concurrent adds, revokes and rekeys.
- **Back-dating is bounded only at relay ingress.** A relay that colludes with a revoked device
  can still admit back-dated member entries. A device that takes member entries from a LAN peer
  must use `Ingress::Pushed` (5-minute window); entries older than that come only from relays.
  Membership changes therefore need a relay: the device crate should create member entries only
  when it can push them at once, and treat a refusal as "not done".
- **Relays cannot check payloads.** A member device can sign a change whose ciphertext nobody can
  open; relays accept it, members hold it as unreadable. This is inherent to D0.
- **A compromised member wins a genuine race.** Two members revoking each other within 5 minutes:
  the first by `(at_hlc, device id)` wins, as the design says. Freeze (D5) is the backstop.
- **Clock-dependent tests use a fixed clock.** The 5-minute rules take `now` from the caller; the
  device and relay crates must pass a real clock and must not trust a peer's.
