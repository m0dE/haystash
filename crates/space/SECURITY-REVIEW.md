# Security review: haystash-space, haystash-relay, core additions

Independent review, 10–11 December 2026, of `crates/space`, `crates/relay` and tonight's
additions to `crates/core` (`Claim::signed_hash`, `strip_post_quantum`, `open_classical`,
`VerifyKey::verify_classical`, `ED_SIG_LEN`). Read against decisions D0–D5 and design 01 §1–§4.
Tests for every fix: `crates/space/tests/review.rs`, `crates/relay/tests/review.rs`.

## Fixed

| Severity | Problem | Fix |
|---|---|---|
| High | **Senders took the box key from the relay unchecked.** The documented sender flow sealed to `GET /box`; a relay could answer with a key of its own and read every delivery (breaks D0). | `Sender::deliver_in(view, ..)` and `RelayClient::verified_space_box`, which take the key from the member line checked against the space id. Client docs and `API.md` now say never to seal to `/box` directly. |
| High | **A revoked device kept getting every new epoch through a recovery key it chose.** Any member can register a recovery key; every later rekey seals to it. A compromised device that registered its own key, then got revoked, still read everything. | The chain records who set the recovery key (`MemberView::recovery_by`). Revoking that device drops the key; the rekey must not seal to it; `Device::revoke` does this. |
| High | **The approval code protected only one side.** It binds the new device's keys, so the approver cannot be fooled, but nothing let the new device check the `add`. A relay with a revoked device (which still holds `S_0` and so the root key) could hand a fresh device a made-up add and read what it then writes. | `Device::add_device_approved(view, sign, box, code, now)` checks the code against the keys (constant time) and binds the code's secret half (which the relay never sees) into the sealing of every secret. `Device::join_approved(keys, view, secret)` accepts only such an add. |
| High | **A snapshot head signed by a revoked device was accepted on restore** (`open_snapshot` asked only "a device of the space"). A revoked device can sign a fake snapshot after its revoke and seal it under an old key. | `open_snapshot` refuses heads signed by a revoked device (retired is fine). It also refuses a head whose public covers or horizon differ from the sealed snapshot (relays gc by the public covers). |
| Medium | **`[revoke, rekey]` could be split.** A relay took a lone revoke; a device holding a line that ends on a revoke kept writing under the epoch key the revoked device holds. | `check_member_entries` refuses a revoke that is not followed by its rekey in the same push. `Device::write`, `seal_segment` and `make_snapshot` refuse while `view.rekey_pending()`. |
| Medium | **A peer relay could slip in claims signed by a revoked device** (replication accepted any device, "need not be active now"): fake space and snapshot heads, gc records, acks, manifests. | Replicated claims and manifests from revoked devices are refused (retired devices still accepted). |
| Medium | **A space or snapshot head stamped far in the future** stayed "newest" for ever and blocked all later heads (and drove hot-tier drops). | Relays refuse `made_ms` more than 5 minutes ahead. |
| Medium | **One space could fill the relay-wide challenge table** (100,000) and lock every space out of logging in; **sessions were unbounded** per caller; **genesis publishing was unlimited**. | 256 open challenges per space; 16 live sessions per (space, caller), oldest ended first; 60 new spaces a minute per relay on the public route (copies from peers not counted). |
| Low | **Peer-supplied positions overflowed.** `MemStore::changes_after` / `deliveries_after` panicked on `u64::MAX` (debug builds); SQLite turned positions above `i64::MAX` into "from the start". | Saturating arithmetic and clamping. |

## Not fixed (design questions or larger work)

| Severity | Attack | What a fix needs |
|---|---|---|
| High | **A brand-new device still trusts what follows its add.** With `join_approved` the add itself is checked, but a relay colluding with a device revoked *after* the add can withhold the revoke and let that device append a rekey sealed to a key it knows. Same for any device kept on a stale line. | A quorum of relays (or a LAN peer) for membership, or a member countersigning the line head a new device starts from. Already listed in decisions, "Revisions during the build". |
| High | **The device crate must switch to the new calls.** `add_device` / `join` and `Sender::deliver` with a relay's key remain (signatures kept) and keep the old holes. | Use `add_device_approved` + `join_approved`, and `deliver_in` / `verified_space_box`. Consider deprecating the old ones once the device crate has moved. |
| Medium | **Revoking a device leaves the devices and senders it added.** On one line every entry before the revoke is an ancestor, so rule 3 voids nothing; a compromised device's accomplices stay members. | The UI must list what the revoked device added and offer to revoke those too (and to register the recovery kit again when it was dropped). |
| Medium | **Removed senders can back-date.** Members (and relays copying from peers) accept a delivery from a removed sender if its signer-written `sent_ms` is before the removal. A stolen sender key plus a malicious relay can still inject deliveries after removal. | Accept deliveries from a removed sender only if a member saw them before the removal (e.g. a member-signed inbox checkpoint in the `sender_remove` entry), or drop them all on removal after draining the inbox. |
| Medium | **The manifest check behind `open_classical` is the caller's.** `segment::open_changes` accepts stripped (classical-only) changes for exactly the `expected` hashes it is given; `verify_change(.., archived = true)` is public. If a caller passes hashes it did not take from a member-signed manifest (`Manifest::open` + `segment_hash == id`), post-quantum integrity is gone. Everywhere else (relay push, `sync::apply`, member entries, deliveries, auth, heads) only the full hybrid `open` is used, and `open` refuses a stripped signature. | A `open_segment_with_manifest` in a crate that sees both `haystash-space` and `haystash-pieces` (the device crate), and making the `archived` flag crate-private in a later version. |
| Medium | **A compromised active member can empty a relay's hot tier.** A member-signed snapshot head can claim any covers, and `gc` (no grace at the relay) then drops the segment blobs it lists. Bound: relays never delete the change claims themselves, members hold full copies, and the cold tier keeps pieces (cold gc is not built). | Relays could count a snapshot's cover only up to changes they hold with that exact id, and keep a grace period unless the gc says "deletion on request". |
| Low | **Auth answers are not bound to the relay.** A malicious relay can pass a challenge from another relay to a device and use the answer to open a session there. It gains only reads of sealed data it can get by replication anyway, and cannot sign anything. | Put the relay key id in `AuthBody` (format change). |
| Low | **Replication claims carry no destination or freshness.** A captured copy can be replayed to the same or another peer. Everything in it is re-checked and idempotent. | Add the destination relay id and a time to `ReplicateBody`. |
| Low | **Quotas are per relay.** A sender posting the same day to three relays gets three times its quota; copies are not charged. | Accept as the design's cost, or share counters among the space's hot holders. |
| Low | **Long polls and spaces held open.** Every active device may hold many `/wait` requests; every space touched stays open (two SQLite connections) until restart. With the new space cap this grows slowly, but it has no ceiling. | Per-session long-poll cap; evict idle space handles. Per-address limits in front of the relay. |
| Low | **A revoked device can fork below `last_ok`.** Its changes with `seq < last_ok_seq` count; if the real change at that place has not arrived (withheld), a fork it signed after the revoke can count until it does. Order stays deterministic (G3). | Count a revoked device's changes only along the path back from `last_ok`, never through the general fallback. |
| Low | **Leaks beyond the design's list.** Delivery `kind` labels, the genesis `region` and `code_version`, member public keys and HLCs are in the clear for relays; segment epoch numbers are visible to cold nodes. All are needed for the relay's checks or documented. | Keep kind labels generic; state it in privacy notices. |

## Checked and found sound

- Core additions: `signed_hash` covers kind, signer and body (length-prefixed transcript), so
  two different claims cannot share an id; it equals before and after stripping. `open_classical`
  takes only a 64-byte signature and `open` only a full hybrid one, so a stripped claim never
  passes where a full one is required. No format, label or test vector changed.
- Binding: change AAD = space, device, seq, HLC, epoch; delivery context = space, sender, id;
  secrets sealed per (space, epoch); segment header (kind, epoch, nonce) is AEAD data; snapshot
  chunks carry a random tag and their index. Key labels (`space/content`, `space/box`,
  `space/root`, `change`, `segment/<nonce>`) are distinct. AES-GCM IVs are random per seal. The
  keyring has no `Serialize`. No hand-written cryptography.
- Member line: entries only on the head, back-dated counter-revokes refused, a device id is
  never re-added, rekey recipients must equal the active set, genesis is self-certifying.
- Changes: 5-minute rule, rising HLC along a chain, forks refused at the relay and kept as
  evidence on devices, de-duplication keyed by (sender, delivery id), quotas checked under the
  space lock.
- Relay: challenges single use and space-bound, sessions random (256 bits), bound to space and
  caller and re-checked on every request; every route requires what `API.md` says; sessions for
  space A are refused on space B; SQL fully parameterised; disk paths come only from validated
  ids; no payload bytes or keys in logs or refusals.
