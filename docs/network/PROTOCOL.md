# Haystash Network: how it works

*This page is for a reviewer who wants to know exactly what each part does. For each mechanism
it says what it is, why it is that way, and where the code is. It describes the code as built,
including where it is simpler than the design. Terms are defined in the
[README](README.md#words-used-on-these-pages).*

**Status: research prototype.** It runs as a local test network on one machine. Nothing is
deployed, there is no public network, no outside audit, and no desktop app or installer. Sizes
and counts below are design values, most of them placeholders in the code.

## Contents

1. [Building blocks](#1-building-blocks)
2. [Identities and keys](#2-identities-and-keys)
3. [Genesis](#3-genesis)
4. [The member list](#4-the-member-list)
5. [Key epochs](#5-key-epochs)
6. [Changes](#6-changes)
7. [The inbox and senders](#7-the-inbox-and-senders)
8. [Sync, and what a device can tell about a relay](#8-sync-and-what-a-device-can-tell-about-a-relay)
9. [Segments, manifests, snapshots and the hot tier](#9-segments-manifests-snapshots-and-the-hot-tier)
10. [Pieces](#10-pieces)
11. [Placement and the spread rule](#11-placement-and-the-spread-rule)
12. [Audits, loss, repair and deletion](#12-audits-loss-repair-and-deletion)
13. [Light nodes](#13-light-nodes)
14. [The gate and freeze](#14-the-gate-and-freeze)
15. [The recovery kit](#15-the-recovery-kit)
16. [Metering](#16-metering)
17. [Releases](#17-releases)

## 1. Building blocks

Every cryptographic operation comes from `haystash-core` ([`crates/core`](../../crates/core)),
the same code Haystash DB uses. The network crates add no primitives.

- **Signatures** are hybrid Ed25519 + ML-DSA-87. A signature is 4,691 bytes: 64 for Ed25519 and
  4,627 for ML-DSA-87. Both halves must verify.
- **Sealing to a public key** is hybrid X25519 + ML-KEM-1024 (`crypto::box_seal`).
- **Data** is sealed with AES-256-GCM (`crypto::seal`), with a random IV per seal. Plaintext is
  padded to size buckets first (`crypto::pad`), so a length says little about content.
- **Signed objects are claims** (`crates/core/src/claim.rs`). A claim's signature covers
  `"haystash-claim:v3" ‖ kind ‖ signer id ‖ body`. A claim is opened by checking the signature
  first and parsing second.
- **Hashes** are SHA-256 over a labelled transcript, one label per use
  (`haystash-blind:v1`, `haystash-placement:v3` and so on).

Why hybrid: an attacker has to break both the classical and the post-quantum half. Why claims:
one signing format with the kind and signer inside the signature means a signature for one kind
of object can never be passed off as another.

Servers speak JSON over plain HTTP with binary fields in base64url. None of them terminates TLS
itself; a post-quantum TLS terminator is meant to sit in front. Everything that matters is
signed or sealed end to end, so TLS protects sessions and metadata, not the data.

## 2. Identities and keys

| Key | Held by | Used for |
|---|---|---|
| Device keys: a signing key and a box key | One member device | Signing changes, member entries and requests; receiving space secrets |
| Space secret `S_e` (32 bytes, one per epoch `e`) | Every member device, and the recovery kit | Deriving the keys below |
| Content key `content_e = S_e.derive("space/content")` | Members | Sealing changes and segments |
| Space box key `box_e`, from `S_e.derive("space/box")` | Members hold the private half; the public half is in the member list | Senders seal inbox items to it |
| Root key, from `S_0.derive("space/root")` | Every member (it comes from `S_0`) | Signing genesis, once |
| Sender key | One sender service | Signing inbox items |
| Node key | One storage node | Signing audit answers, receipts and requests |
| Coordinator key | The coordinator | Signing the node list, the beacon, orders and recut countersignatures |
| Relay key | One relay | Signing receipts, signed heads and copies to peer relays |

- A **space id** is the key id of the root public key, so genesis is self-certifying: anyone can
  check that a genesis belongs to a space id without asking anyone.
- A **device id** is the key id of the device's signing key.
- On disk, a device keeps its own keys wrapped under two factors (see
  [the gate](#14-the-gate-and-freeze)) and its space secrets sealed to its own box key.

Code: `crates/space/src/secrets.rs`, `ids.rs`; `crates/device/src/vault.rs`.

## 3. Genesis

The first device creates the space. Genesis is two claims:

1. The root key signs `{space id, region, root public key, first device's signing and box keys,
   box_0 public key, code version, created time}`.
2. The first device countersigns the genesis id.

After that the root key is never used again, and devices and relays ignore any later root
signature. **Why:** every member holds `S_0` and so could rebuild the root key, including a
member that is later removed. A root signature after genesis would prove nothing.

Genesis is public: relays need it to check devices. The region is visible on purpose, because
placement needs it. A relay accepts a new space from anyone with a valid genesis, at most 60 new
spaces a minute.

Code: `crates/space/src/chain.rs` (`GenesisBody`, `Genesis::verify`); relay route
`POST /v1/spaces/{space}/genesis`.

## 4. The member list

The member list is a hash-linked list of signed entries. Each entry names its `prev` (genesis
or an earlier entry), has `seq = prev.seq + 1` and a clock stamp higher than its `prev`'s, and
is signed by a device that is active at that point. Relays can read it all; they need it to
decide who may push.

| Entry | What it does |
|---|---|
| `add` | A new device. Carries its public keys and every space secret the adder holds, sealed to the new device's box key, so it can read history. |
| `retire` | A device leaves in good standing. Its changes stamped before the retire stay valid, including offline work still to arrive. The key does not change. |
| `revoke` | A device that may be in the wrong hands. Records `last_ok`, the last change of that device that counts. Nothing after it counts, whatever its stamp. Must be pushed together with a `rekey`. |
| `rekey` | Starts epoch `e+1`: a new `S_{e+1}` sealed to every remaining active device and to the recovery kit. Relays check that the recipient list is exactly the active devices (they cannot check the seals). |
| `recovery` | Registers the recovery kit's box key. It receives every secret so far and every later rekey. It cannot sign. |
| `sender_add` / `sender_remove` | Lists a sender: its signing key, the item labels it may send, and its daily quota. |

Rules that hold on every entry:

- Retire and revoke may not leave zero active devices. A device may not revoke itself.
- A device id is never added twice.
- When the device that registered the recovery kit is revoked, that kit is dropped and the
  rekey does not seal to it (a fix from the internal review: a compromised device could
  otherwise register its own "recovery" key and keep receiving every new epoch).

### One line, not a tree

**The member list is one line.** A store (a relay or a device) that already holds entries
accepts a new entry only if its `prev` is the store's current head. Anything else is a **fork**:
it is not stored, has no effect, and is reported. A relay answers it with `not-head` and the
current head; the device fetches the list, signs its entry again on top, and retries.

**Why times written by a signer never decide membership.** An earlier version of the design
ordered concurrent entries by the stamp their signer wrote. A removed device could then write
"remove the device that removed me" with an earlier stamp on the old parent and win. On one
line that entry is a fork, and every device that already holds the line refuses it. Two members
revoking each other at the same moment is decided by which one the relay took first.

What follows from the rule, and is listed as a limit in [SECURITY.md](SECURITY.md#known-limits):

- **Membership writes go to one relay.** If two relays both took entries on the same head, the
  space would split. So one relay per space takes member writes and its peers copy from it
  (`--copy-only`). There is no quorum of relays for membership.
- **A brand-new device has no line of its own.** It takes the line its relay shows it. If that
  batch holds a fork, it picks a line by following `prev` from genesis in stamp order: the last
  resort, and the one place where signer-written stamps still matter.
- A device that already holds a line never takes another. It keeps its own and raises a
  `member-fork` warning, keeping the other entries as evidence.

### Adding a device

1. The new device makes its keys and shows an approval code: 80 bits derived from its public
   keys, followed by a secret part. The code is kept sealed on the device until it has joined,
   so a restart shows the same code.
2. Its public keys travel to an existing member as a join request, by any channel.
3. The person types the code shown on the new device into the existing member. The member
   checks the code's first part against the keys in the request (constant time) and signs an
   `add` that seals the space secrets to the new device's box key, with the code's secret part
   bound into the sealing (`add_device_approved`).
4. The new device accepts only an `add` made with its own secret part (`join_approved`), then
   downloads the member list and the data, and checks everything against the list.

**Why:** the code stops a relay or the platform from slipping in a key of its own, on both
sides. The approver refuses a code for other keys; the new device refuses an `add` that was not
made with its code, so a relay working with a revoked device cannot hand it a made-up one. What
the code does not cover: a brand-new device still trusts the member entries that come after its
own `add` (see the known limits).

Code: `crates/space/src/chain.rs` (`resolve`, `extend_line`), `member.rs`
(`Device::add_device_approved`, `join_approved`, `retire`, `revoke`, `rekey`, `set_recovery`,
`add_sender`), `relay_view.rs` (`check_member_entries`); `crates/device/src/node.rs` (joining,
approval, member writes), `vault.rs` (the sealed code); `crates/core/src/custody.rs`
(`full_approval_code`, `approval_code_matches`).

## 5. Key epochs

Each `rekey` starts a new epoch with a new random secret. Only the remaining devices and the
recovery kit receive it, so a revoked device cannot open anything sealed after the rekey.

- Devices keep every secret ever sealed to them, so they can read old data and old segments.
- A device that holds a line ending in a `revoke` without its `rekey` refuses to write, seal a
  segment or make a snapshot until the rekey arrives. Relays refuse a `revoke` pushed without
  its `rekey`.
- If two members rekey at the same moment, only one counts, but each device keeps whatever was
  sealed to it, so it can still open data an honest device sealed under the other key. It
  writes only under the key the member list published.
- A sender that still uses an old box key produces items members can still open.

`retire` does not start a new epoch. A retired device keeps the current key. Use `revoke` for a
device that might be in the wrong hands.

Code: `crates/space/src/secrets.rs` (`Keyring`), `member.rs` (`rekey`, `revoke`).

## 6. Changes

A change is one edit (or one transaction of edits) made on one device. It is a claim with a
public envelope and a sealed payload.

```
change = claim(kind "change", signer = device) {
  space, device, seq (+1 per change), prev (id of this device's previous change),
  hlc (64 bits: 48 bits of milliseconds, 16-bit counter), epoch, member_head,
  iv, ct = AES-256-GCM(content_e-derived key, pad(payload), aad = space‖device‖seq‖hlc‖epoch)
}
payload (sealed) = { schema version, min reader version, ops, from_delivery? }
```

- **Signed by the device that made it**, with the full hybrid signature while it is live.
- **Chained per device.** `prev` and `seq` make each device's history a chain. A gap shows
  something is missing. Two changes at one place in one device's chain prove that device
  misbehaved: relays refuse the second, devices keep both as evidence and count the one with
  the smaller id.
- **The change id** is the hash of what the signature covers, without the signature. It stays
  the same when the post-quantum half is stripped for archiving (section 9), so links survive.
- `member_head` is carried but not checked.

### Clock rules

The clock is a hybrid logical clock: wall-clock milliseconds plus a counter.

1. A device refuses any stamp more than **5 minutes** ahead of its own clock. Relays do the
   same.
2. Along one device's own chain, stamps must strictly rise. Everyone checks this.
3. A revoked device's changes count only up to `last_ok`, whatever their stamps.

**Why:** these bound what a member can do with its clock. Stamping ahead wins conflicts for at
most 5 minutes. Backdating is possible only relative to other devices, never along a device's
own chain, and never past a revoke. A member is a trusted writer, so this is a bound, not a
prevention.

### Who counts, and the order

A change counts if its device was added before the change's stamp, and if retired, the change
was stamped before the retire, and if revoked, it is at or before `last_ok`.

Devices put all counted changes in **one total order: by `(hlc, device id)`**. No server
assigns numbers and no consensus runs. Any two devices holding the same changes compute the
same state, whatever order the changes arrived in and however often. The default record store
is per-field last-writer-wins with tombstones. Conflict rules beyond that belong to the app.

Code: `crates/space/src/change.rs`, `hlc.rs`, `order.rs` (`Replica`), `records.rs`;
`member.rs` (`Device::write`).

## 7. The inbox and senders

A sender is a service, such as the booking fetcher, listed in the member list with its signing
key, the item labels it may send, and a daily quota (defaults: 10,000 items, 50 MB, 256 KB
each; placeholders).

```
delivery = claim(kind "delivery", signer = sender) {
  space, delivery id (128 bits, chosen by the sender), kind, sent_ms, epoch,
  sealed = box_seal(box_e, pad(payload), context = space‖sender‖delivery id)
}
```

1. **The sender takes the box key from the member list, never from the relay's word.** It
   fetches the list, checks it against the space id, and seals to the key the list publishes
   (`Sender::deliver_in`, `RelayClient::verified_space_box`). The relay's `GET /box` route
   returns the key unchecked and must not be sealed to. This was a fix from the internal
   review: a relay could otherwise hand out a key of its own and read every item.
2. The sender logs in to a relay by signing a challenge, then posts the item.
3. The relay checks that the sender is listed now, the label is allowed, the signature, the
   size, the epoch exists, the 5-minute rule, and today's quota (count and bytes, per UTC day by
   the relay's clock). An item already taken is a duplicate and costs no quota.
4. A member device opens the item and turns it into one ordinary change that records
   `from_delivery`. In the device crate it becomes a record in the `_inbox` collection.
5. The device acknowledges the item with a signed ack after pushing its change. The relay then
   deletes it. Items never acknowledged are deleted after 30 days.

**De-duplication.** In the total order, the first change carrying a given `(sender, delivery
id)` takes effect and later ones do nothing. So two devices that both take the same item end in
the same state. The key includes the sender so one sender cannot block another's item by
reusing its id. After deletion the relay keeps the item's queue slot, so a replay is not taken
in again.

**Why a sender cannot read the space:** it holds no space secret, only the space's public box
key. It sees each item it creates, at the moment it creates it, and nothing already stored.

Members still accept an item from a sender removed after the item's `sent_ms`, so items already
queued stay valid. That `sent_ms` is written by the sender; see the known limits.

Code: `crates/space/src/inbox.rs`, `sender.rs`, `relay_view.rs` (`check_delivery`);
`crates/relay/src/relay.rs`; `crates/device/src/node.rs` (inbox handling).

## 8. Sync, and what a device can tell about a relay

**Logging in.** A device (or sender) asks a relay for a challenge (single use, 5 minutes), signs
it, and receives a random session id valid for 10 minutes. Every request re-checks that the
caller is still an active device or a listed sender, so a revoke or a sender removal takes
effect at once.

**A sync round**, with each configured relay:

1. `hello`: the device sends its heads (per-device highest `seq`, member entry ids, inbox
   position). The relay answers with its own heads and a batch of what the device lacks (at
   most 200 changes and 200 items at a time).
2. The device checks and stores what it received (member entries first, under the one-line
   rule).
3. It opens new inbox items.
4. It pushes what the relay lacks. The relay checks every change (signature, membership, chain
   link, rising clock, 5-minute rule, no second change at a filled place) and answers per item,
   with a **signed receipt** listing every change it now holds from the batch.
5. It acknowledges the inbox items it has written.

Writes never wait for the network. The device pushes changes to every relay it can reach, so
losing one relay needs no switch-over. Member entries go only to the first relay, the one that
takes member writes. When idle, the device long-polls the first relay (`/wait`, up to 30
seconds).

**Relays copy to each other.** Each relay pushes new items to its configured peers as a claim
signed by its key. The receiver accepts copies only from peers whose keys it pinned, and checks
every object again as if a device had sent it. Claims signed by a revoked device are refused.

**What a device can detect about a misbehaving relay.** A relay cannot forge anything, because
everything is signed by devices or senders. It can refuse, withhold, show a stale view, or
(with a removed device's help) offer a different member line. The device raises these
warnings:

| Warning | Meaning |
|---|---|
| `relay-rollback` | A relay shows less of this device's own chain than it showed or accepted before. Tracked per relay key, so a relay restored from an old copy is caught. The strong signal. |
| `relay-behind` | A relay lacks changes or member entries this device already holds. Also shows briefly while replication catches up. |
| `member-fork` | A relay showed a member list that does not extend this device's line. The other entries are kept as evidence. |
| `chain-fork` | A device signed two changes at one place in its chain. |
| `relay-down`, `push-refused`, `unreadable` | Unreachable; refused a push; a change no key opens. |

Other warnings a device raises: `rekey-pending` (writes wait for a rekey), `recovery-announced`
and `recovery-used` (see [the recovery kit](#15-the-recovery-kit)), `recovery-kit-dropped`,
`restore`, `gate-unreachable` and `frozen`.

A device also limits what a relay can make it do: it refuses a batch of more than 5,000 changes,
5,000 inbox items or 2,000 member entries, ends a sync when a round brings nothing new, and keeps
at most 64 member-signed fork claims as evidence. It does not yet cap the size of a relay's
answer before reading it.

The relay also signs its heads (`relay-heads`), so a device that later sees it serve less holds
signed evidence. Detecting withholding needs a second source to compare with: another relay. LAN
sync between a hotel's own PCs is designed but not built.

Code: `crates/space/src/sync.rs` (`heads`, `plan`, `apply`, `behind`), `relay_view.rs`
(`check_auth`, `check_change`); `crates/relay/src/relay.rs`, `replicate.rs`, `server.rs`;
`crates/device/src/node.rs`, `events.rs`; routes in [`crates/relay/API.md`](../../crates/relay/API.md).

## 9. Segments, manifests, snapshots and the hot tier

### Segments

A segment is a closed, unchangeable bundle of sealed changes. **Each device archives its own
chain**, so there is no coordination and no duplicates. A segment closes at 4 MB or when its
oldest change is 7 days old, at a snapshot, or on request.

```
segment = "HSEG" ‖ version ‖ kind ‖ epoch ‖ nonce ‖ iv ‖ AES-256-GCM(seg_key, pad(bundle))
seg_key = derived from content_e and the segment nonce
bundle  = the change claims, each with its ML-DSA-87 half removed
segment id = SHA-256 of the whole sealed segment
```

- **Archived changes keep only the classical (Ed25519) half of their signature**, their hash
  chain and their stamps. A full hybrid signature is about 4.7 KB and a typical change is
  0.3–2 KB, so keeping it would make signatures most of the archive.
- **The manifest restores post-quantum integrity.** It is signed with the full hybrid signature
  and lists the hash of every change in the segment. A device restoring from a segment accepts
  a stripped change only if its hash is in a member-signed manifest whose segment hash matches.
- Sealing the bundle again hides device ids, chain links and stamps from storage nodes. The
  epoch number stays in the clear so a restoring device knows which key to try.

### Manifests

```
manifest = claim(kind "segment", signer = member device, full hybrid signature) {
  space, segment id, kind, epoch, size, segment hash (= segment id),
  k = 10, n = 30, piece size, piece roots[30],
  change hashes, placed_epoch, sealed sidecar (covers, readable by members only)
}
```

The member signs the hash of the whole segment, not only the piece roots. So anyone who
rebuilds the segment from 10 pieces can check it and cut it again, without a member online.
That is what lets repair run while every device is off.

### Snapshots

A member device, never a server, makes a snapshot: the full record state, split into 4 MB
chunk segments, plus a signed snapshot head that lists the chunks and, per device, the last
change included. A snapshot id is a hash of its chunk ids, not of its content, so a relay
cannot confirm a guess about the state. Snapshots are made on request; the design's automatic
cadence is not built.

After the newest snapshot plus a 30-day grace, a member signs a `gc` claim for the segments the
snapshot covers, and relays drop them. A change that arrives after a snapshot is still applied
on top: the record store is commutative. Restoring refuses a snapshot head signed by a revoked
device, or one whose public list of covered changes differs from the sealed snapshot.

### The hot tier

Relays keep the last 30 days of segments, the newest snapshot and the space head, and copy them
to their peers. A **space head** is a small member-signed claim naming the current snapshot,
the segments since, and each device's chain head; it is the starting point for a restore. A
relay takes a segment only with a member-signed manifest whose segment hash matches the bytes,
at most 8 MiB.

A changes segment leaves the hot tier once it is older than 30 days and listed, with its
placement, in the newest member-signed space head.

### Restore

- **From the hot tier:** the member list from the relay's public route, the newest snapshot,
  then a sync for the changes since.
- **From the cold tier (pieces):** the member list, then every changes segment rebuilt from
  pieces, each checked against its manifest. The manifest's full signature must be by a device
  of the line, and every change in the segment must be the signer's own and count in the line.
  A segment that fails is skipped and reported, and gaps in any device's chain are reported
  (`restore` warnings), so one bad segment cannot block a restore. Cold restore does not yet use
  snapshot chunks.
- A hot restore that meets a snapshot signed by a revoked device skips it, tries older ones,
  and falls back to replaying the changes.

### The cold tier as built

The device's cold tier is the coordinator (`CoordinatorCold`). A device submits its own
member-signed manifest, and fetches a segment through the coordinator: pieces from anchors
directly and from light nodes relayed, each checked, the result compared with the manifest.

- **Billing grant.** The coordinator stores a segment only under a grant the platform signed for
  that device's key. The device asks the platform's **grant desk** for it, proving it holds the
  key; the desk signs only for an active device of the space, as the space's relays show it.
- **The segment list.** The coordinator cannot list a space's segments, and a space head on a
  relay lists only the segments of the device that signed it. So each device keeps its own list
  (segment, blind id, manifest) and reports each blind id to the grant desk, which checks that the
  coordinator holds it for this platform and that the manifest names this space. A wiped device
  or a recovery kit asks the desk for the list, then the coordinator for each manifest. The
  platform sees blind ids only.
- **Limits.** A recovery kit has no grant of its own. In the end-to-end test the platform gives
  the kit's reader key a grant by hand. So a kit that comes through the escrow, without the
  platform, cannot yet read pieces through the coordinator. And the coordinator still lets the
  key that signed a manifest read that segment, even after the device is revoked.

Code: `crates/space/src/segment.rs`, `snapshot.rs`; `crates/pieces/src/manifest.rs`;
`crates/device/src/archive.rs`, `cold.rs`, `cold_coordinator.rs`; `crates/relay/src/relay.rs`
(hot tier, gc).

## 10. Pieces

- **Erasure coding.** A sealed segment is Reed–Solomon coded (the `reed-solomon-erasure`
  crate) into **30 pieces, any 10 of which rebuild it**. Storage is 3 times the segment.
  Pieces are at least 4 KB. Short segments are padded with a keystream derived from the segment
  hash, not with zeros: with zeros, a node could pass audits on all-zero pieces while storing
  nothing (found by a test).
- **Merkle roots.** Each piece is split into 4 KB blocks with a Merkle tree over them (RFC 6962
  hashing). The manifest lists each piece's root. A piece is checked against its root when a
  node stores it, when the coordinator relays or repairs it, and when a device restores it.
  Pieces themselves are not signed: 30 signatures per segment would cost about 140 KB.
- **Blind ids.** Nodes never see the segment id or the manifest. A node sees only
  `{blind id, piece index, piece root, size}`, where the blind id is a one-way hash of the
  segment id. Nodes cannot tell which pieces belong to the same space.

Code: `crates/pieces/src/coding.rs`, `merkle.rs`, `manifest.rs` (`blind_id`).

## 11. Placement and the spread rule

Every node has tags in the coordinator's signed node list: its **group** (the platform that
vouched for a light node, or the operator of an anchor), its **internet provider**, its
**release group** (`hash(node id) mod 15`, computed, never chosen), and for a light node its
**site** (one customer's premises; a hotel's three PCs share a site).

**The spread rule**, per segment:

| Limit | Value |
|---|---|
| Pieces with one group (one platform's customers, or one operator) | at most 6 |
| Pieces with one internet provider | at most 6 |
| Pieces in one release group | at most 3 |
| Pieces at one customer site | at most 1 |
| Pieces on anchors (always-on) | at least 6: indices 0 to 5 go to anchors only |
| Pieces at the space's own site | none |

**Why:** real failures are not independent. A platform goes out of business and its customers
uninstall; an operator's account is compromised; a bad release wipes disks. Capping each group
at 6 means losing two whole groups still leaves 18 of 30 pieces. The anchor minimum is there
because office PCs are online about a third of the time; see [DURABILITY.md](DURABILITY.md).

**How a piece is placed.** Nodes are ranked by `SHA-256(beacon ‖ blind id ‖ index ‖ node id)`.
The ranking is walked in order and the first node that has room and breaks no limit is taken.
Every input is public for the epoch, so anyone can recompute where a piece is; nobody has to be
asked. The **beacon** is a hash of the coordinator's deterministic signature over the epoch and
the node list root, so the coordinator cannot re-sign to change it.

**When the rule cannot be met** (for example one platform and one operator), placement still
places every piece as evenly as it can, records which limits it broke, and marks the segment
**under-spread**. It never relaxes one piece per node, the space's own site, the region, or
"active with room".

**Placement is sticky.** A piece stays where it was placed until its node is lost. A change in
the node list does not move data. Repair places only the missing pieces and holds every other
holder fixed, including offline ones.

As built there is one cell per region and one coordinator per cell.

Code: `crates/pieces/src/placement.rs` (`place`, `check_caps`, `locate`), `registry.rs`
(`release_slot`, node list); `crates/coordinator/src/coordinator.rs`.

## 12. Audits, loss, repair and deletion

### Audits

Each epoch (one day by default) the beacon picks about 4 pieces per node and 8 blocks in each.
The challenge names the piece's root and size. The node returns those blocks with their Merkle
paths in an answer it signs.

- **A wrong signed answer** to the right challenge is provable evidence of a fault.
- **Silence** is a timeout, not a fault: it cannot be proved. But a node that holds pieces and
  leaves every audit unanswered for its loss timeout is declared lost, even if it keeps
  polling (a fix from the internal review).
- A node answers only a challenge for the exact root it was ordered to store, so a compromised
  coordinator cannot store other bytes under a blind id and then frame the node.
- Anchors are asked directly; light nodes receive their audits on their next poll.

**Strength:** a node that kept only part of a piece fails one challenge with probability
`1 − (1 − δ)^8`, where `δ` is the share it dropped: about 99.6% at half, 57% at a tenth.
Repeated audits are what catch it. A node could fetch 10 pieces from anchors and rebuild its
piece on demand; that costs ten times the traffic per audit, a deterrent, not a proof.

**The coordinator is the only auditor.** The design's randomly chosen peer checkers are not
built.

### Loss

A node is declared **lost** when it has been silent for 7 days (light node) or 24 hours
(anchor), or has left every audit unanswered that long. Offline is not lost: office PCs are off
at night and on weekends. Anchors are pinged before losses are declared, so a coordinator
outage does not make live anchors lost. Lost is permanent. An administrator can mark a whole
platform or operator lost at once.

### Repair

Repair is lazy: it runs when a segment has **22 or fewer healthy pieces**. Healthy means held
and either answering or merely offline.

1. The coordinator, acting as repairer, gathers any 10 pieces (from anchors directly, from light
   nodes on their next poll).
2. It rebuilds the segment and checks it against the member-signed segment hash.
3. It cuts the same 30 pieces again (cutting is deterministic, so the roots equal the
   member-signed ones) and places the missing ones.
4. It records a signed **recut** claim with the new placement epoch, and countersigns it.

**Why 22:** a segment waiting one piece above the trigger has 23 pieces. Losing two whole groups (12
pieces) leaves 11, still enough. With a trigger of 20 it would leave 9 and the segment would be
gone. With exactly 10 left, the repair is urgent and every remaining holder is pinned. With fewer
than 10, pieces cannot rebuild it: restore from the hot tier or a member device, and cut again.

A repairer cannot change content: every rebuild is checked against the hash a member signed. It
can lose data, as any coordinator can.

### Deletion

A member signs a `gc` claim (segments a snapshot covers) or a `delete` claim (the whole space).
The coordinator sends each holder a delete order carrying that claim. A node deletes only if
the claim is signed by the member key named in the order, and for `gc`, only pieces of
segments the claim names. It returns a signed **deletion receipt**. Light nodes act on their
next poll; holders that never answer are listed as missing.

A receipt is a promise. Nobody can prove a stranger's disk is wiped. What makes leftover pieces
useless is that a piece is under a tenth of a sealed segment and the key is gone.

Code: `crates/pieces/src/audit.rs`, `repair.rs`, `recut.rs`, `deletion.rs`;
`crates/coordinator/src/coordinator.rs`, `tick.rs`; `crates/node/src/core.rs`.

## 13. Light nodes

A light node is the storage node running on a customer's PC.

- **It never listens.** It keeps no open port; it polls the coordinator, receives work (pieces
  to store, audits, fetches for repair, deletions) and posts results with its next poll. Pieces
  it holds reach readers through the coordinator.
- **Caps:** 500 MB of disk and 50 MB of traffic a day by default (`Caps::LIGHT`), counted per
  UTC day. Over the disk cap it refuses new pieces; over the traffic cap it refuses reads.
- **It is vouched for** by its platform, which signs a vouch naming the node, the platform and
  the site. All of one platform's light nodes form one group in the spread rule, so a platform
  that invents many nodes still gets at most 6 pieces of a segment.
- **It is a separate process** (`haystash-node --mode light`) with its own key and folder. It
  never holds pieces of its own site's spaces.

Simplified against the design: the "never listens" rule is how the code is written, not
something the operating system enforces; the separate low-privilege account, the sandbox, and
the rules about metered connections, battery power and free disk are not built; there is no
packaged app; the node binary itself has not been run outside tests (the local test network
runs its storage nodes as tasks inside one process); and the traffic cap is enforced by the
node's own code, so it binds only an honest node.

Code: `crates/node/src/light.rs`, `store.rs`, `uplink.rs`; `crates/pieces/src/registry.rs`
(vouches).

## 14. The gate and freeze

A device's keys are stored wrapped under two factors:

- a **device factor** on the device (in the prototype, a file; in a real app, the operating
  system's key store);
- a **gate factor** kept by the platform's gate service.

To unlock, the device signs a request with an unlock key derived from the device factor, and the
gate returns the gate factor. Both are needed: the gate's database alone opens nothing. The
device's disk alone opens nothing while the device is frozen; but because the prototype's
device factor is a plain file, a stolen disk that has not been frozen does open (see the known
limits).

**Freeze** is the gate refusing its factor, for one device or a whole space. The platform can
freeze; it cannot decrypt. The network neither knows nor enforces a freeze: it happens at unlock
time on the device.

**Why:** the platform needs a brake for a lost or stolen device and for an unpaid account, and
the customer needs that brake to carry no power to read.

As built:

- The device makes the gate factor itself and deposits it; the first deposit for a device wins.
  Enrolment needs the gate's enrolment token; a gate started without one takes no enrolment.
- Each request carries a random nonce and is accepted once, within 5 minutes. A request for the
  factor also carries a one-time public key, and the factor comes back sealed to it, so a
  request seen in transit gives nothing.
- A running device asks the gate again every 10 minutes. When frozen, it drops its keys and
  records from memory, stops syncing and refuses every call. Nothing on disk changes, so
  unfreezing and reopening works. A gate it cannot reach does not lock it; it warns
  (`gate-unreachable`) and keeps working offline.

Code: `crates/device/src/gate.rs` (`GateService`, mode `Gate`), `vault.rs`;
`crates/core/src/custody.rs` (`Wrap`).

## 15. The recovery kit

A member makes a recovery kit: a fresh recovery identity registered in the member list (so it
receives every space secret now and every later rekey), wrapped under two factors:

- the **recovery code**, 32 characters shown once to be printed;
- a **kit factor**, deposited with the platform's gate and with a separate **escrow**, then
  dropped from the device.

The kit file (the space id, relay, gate and escrow addresses, the wrapped identity) is useless
without the code, and the code is useless without the file and the kit factor.

**The 72-hour rule.** With the platform's cooperation, the gate releases the kit factor at once,
unless the platform froze the space. It records each such release in a public list, and member
devices show a `recovery-used` warning: visible, not prevented. Without the platform, the kit
holder announces the recovery to the escrow, which publishes the announcement and releases the
factor only after **72 hours**, for 7 days; after that the holder must announce and wait again.
The escrow cannot be frozen. Member devices that know the escrow show a `recovery-announced`
warning. Nobody can cancel an announcement. **Why:** a frozen customer can still leave with its
data, and the remaining members see it coming. As built, this holds for the kit factor but not
yet end to end: reading the backup pieces through the coordinator needs a read grant from the
platform ([the cold tier as built](#the-cold-tier-as-built)).

If the device that registered the kit is revoked, the member list drops the kit, members see
`recovery-kit-dropped`, and a member can register the same kit again or make a new one.

**What the kit can do:** open every secret sealed to it, read every closed segment from the
cold tier (bad segments are skipped and reported), export plaintext, and start a new space from
the recovered records. **What it
cannot do:** sign as a member, so it cannot write in the same space, and it cannot log in to a
relay, so it cannot read changes not yet in a closed segment (up to 7 days of them).

Code: `crates/device/src/recovery.rs`, `gate.rs` (mode `Escrow`, `RECOVERY_DELAY_MS`);
`crates/space/src/member.rs` (`recover_keyring`).

## 16. Metering

- **Relays** count, per space, what they hold now: member entries, changes, waiting items and hot
  segments, each as a count and bytes (`GET /v1/meter`, for an operator key). Traffic is not
  counted yet.
- **The coordinator** bills each live segment per epoch to the platform account named in a
  **billing grant**: a claim the platform signs for one member key of one space (the grant desk
  above issues it). It credits
  each holder for the pieces it holds (an anchor through its operator, a light node as a small
  credit to its platform), and credits relay and repair traffic to itself.
- **Settlement.** At each epoch the coordinator settles usage into the ledger and stores a
  settlement record with a Merkle commitment over the payout lines, so each party can be given a
  proof of its own line. Before booking a report, the ledger re-derives every line of it from
  the report's own numbers and refuses any that differ, so a coordinator cannot, for example,
  turn one platform's charge into another's credit. The ledger can recount a settlement from the
  raw records; the recount compares the whole report, including its epoch, and reports every
  difference. The ledger still takes the work each node did, and which platform owns a space,
  from the coordinator.
- Everything is in integer micro-dollars with one rounding rule (down, remainder to the
  network's own account). Nothing is charged; there is no payment system. The numbers in the
  code are placeholders, and no prices are set.

Code: `crates/relay/src/relay.rs` (meter); `crates/coordinator/src/coordinator.rs`;
`crates/ledger/src/settlement.rs`, `commitment.rs`, `recount.rs`, `usage.rs`.

## 17. Releases

Node software rolls out by release group (15 groups, each node's group fixed by its id). The
coordinator refuses to open more than **4 of the 15** groups to a new version until a full
epoch has passed and no node on the new version has failed an audit. Nodes report which
versions they are ready for; they do not upgrade themselves.

**Why 4:** a release group holds at most 3 pieces of a segment, so 4 groups hold at most 12. A
segment waiting at 23 pieces keeps 11. The design first said 6; the simulator showed 6 groups
can take 18 pieces and leave 5 (see [DURABILITY.md](DURABILITY.md)).

How the network's own software and rules change beyond this is designed, but there is no live
network to govern.

Code: `crates/coordinator/src/coordinator.rs` (rollout); `crates/node/src/core.rs`.
