# haystash-device: notes

Status: prototype. Local only, not audited. Built against design 01 §3–§4 and decisions D0–D5.
Routes: `API.md`.

## What it is

`DeviceNode`: one member device of one space. Keys in `vault`, the log in the space crate's
`SqliteStore` (`<dir>/space.db`), the record state in a `Replica` (per-field last-writer-wins)
rebuilt in memory at unlock. Talks to relays with `haystash_relay::client` and to the cold tier
through the `ColdStore` trait. Every rule on a signed object is the space crate's (`sync::{heads,
plan, apply, behind}`, `member::Device`, `segment::open_changes`, `chain::resolve`) and
`haystash_pieces::Manifest` for manifests.

## Choices where the design was silent

- **Keys at rest.** The device's root is a `custody::UserKeys` (its signing and box keys are the
  device keys), wrapped with `custody::Wrap::Device` under a device factor (file
  `device-factor.key`; in a real app the OS keystore) and a gate factor kept by the platform's
  `GateService`. The space keyring is stored sealed to the device's own box key
  (`Keyring::seal_all`). Freeze = the gate refuses the factor at unlock (design 01 §4.3: the
  network neither knows nor enforces it).
- **Gate requests are signed by an unlock key derived from the device factor**, not by the
  device's identity key: that key is itself locked behind the gate factor. A stolen gate
  database opens nothing; a stolen disk opens nothing while the device is frozen (the device
  factor is a file, so an unfrozen stolen disk does open: see `SECURITY-REVIEW.md`). Each
  request carries a nonce and is taken once; a factor request carries a one-time box key and
  the factor comes back sealed to it (security review).
- **The device generates the gate factor**, deposits it at enrolment, wraps, and drops it.
  Enrolment is first-wins per `(space, device)` and needs the enrolment token
  (`NodeConfig::enroll_token`, `escrow_enroll_token`); a gate or escrow started without one takes
  no enrolment over HTTP.
- **Freeze while running.** The sync loop asks the gate again every 10 minutes (device clock,
  `GATE_RECHECK_MS`). On `frozen` the device drops its keys and record state from memory, stops
  syncing and answers `Frozen` to everything; nothing on disk changes. An unreachable gate does
  not lock it.
- **Nothing plaintext on the device's disk.** The local store holds sealed change claims,
  sealed deliveries and public member entries; the device's own records (meta, snapshot base)
  are sealed with `core::local` under a key derived from its root. The record state lives in
  memory only, rebuilt from the log at unlock (fine at prototype sizes, slow for big spaces).
  Exports are plaintext on purpose. Test 11 scans the device directory, relay directory and
  every cold piece for a marker.
- **Inbox.** A delivery becomes one change carrying `from_delivery` that sets the record
  `_inbox/<sender>/<id>` (`kind, sender, sent_ms, payload`; payload as JSON if it parses, else
  base64url). The replica's rule (first change in total order carrying a delivery wins) makes
  two devices taking it converge; the app gets an `inbox` event when the record first appears.
  Deliveries are acked after the push; the "already taken" check uses the replica's taken set,
  so an app deleting an `_inbox` record does not bring it back.
- **Records API.** `put` = delete + set in one change (fields not given disappear); `patch` =
  set; `delete` = tombstone. One change per call (the design's "group edits within a second" is
  not done; `write_ops` takes several ops as one transaction).
- **Sync.** Each round runs with every configured relay: `hello` → `sync::apply(Replicated)` →
  open inbox → `plan` → push → ack. The first relay is the member relay (member writes go there
  only, per D5 "revisions during the build"). Changes go to every relay reachable, so failover
  needs no switch-over. The background loop (`spawn_sync`) syncs, does segment upkeep, then
  long-polls the first relay up (`wait`), woken early by local writes; offline it retries every
  2 s. Writes never wait for the network.
- **Warnings** (status and events): `relay-down`; `relay-behind` (the relay's heads lack
  changes or member entries this device already held, `sync::behind`; also shows transiently
  while replication lags); `relay-rollback` (a relay shows less of this device's own chain than
  it showed or accepted before, tracked per relay key id, so a relay restored from an old copy
  is caught); `member-fork` ("this relay showed a different member list", the fork claims are
  kept sealed in the device's meta); `chain-fork`; `unreadable`; `push-refused`; `delivery`;
  `recovery-announced` (from the escrow's public announcements); added by the security review:
  `recovery-used` (a kit opened through the platform's gate, which records it publicly),
  `rekey-pending` (the line ends on a revoke whose rekey has not arrived: writes wait),
  `recovery-kit-dropped` (the device that registered the kit was revoked: register it again with
  `register_recovery_kit`, or make a new kit), `restore` (a snapshot or cold segment refused, or
  holes found), `snapshot-rollback`, `gate-unreachable`, `frozen`.
- **Limits on what a relay sends** (security review): at most 5,000 changes, 5,000 deliveries
  and 2,000 member entries per batch; a round that brings nothing new ends the sync; at most 64
  member-signed fork claims kept as evidence.
- **Event numbers** keep rising across restarts (persisted, and at least clock × 1000), so an
  app's `after` cursor stays valid. Events are a live feed: at start an app should list
  `_inbox` for items it has not handled.
- **Member writes** follow the space builder's sequence: sign on the view, push to the member
  relay, store only once accepted; on `not-head` pull and re-sign (up to 6 tries).
- **Joining.** The new device makes keys, enrols with the gate, and shows the approval code;
  its public keys travel as a `JoinRequest` (text) by any channel. The approver types the code;
  `custody::approval_code_matches` checks its key part against the request, and
  `add_device_approved` binds the code's secret part into the sealing of every secret. The new
  device accepts only such an add (`join_approved`), so a relay or a revoked device cannot hand
  it a made-up one. The code is kept sealed under the device's root (`approval.sealed`) until
  joined, so a restart shows the same code.
- **Segments: each device archives its own chain.** No coordination, no duplicates. Closing:
  unarchived own changes ≥ `segment_max_bytes` (4 MB) or oldest ≥ `segment_max_age_ms` (7 days),
  both configurable, checked after each sync; also at a snapshot and on request. The manifest
  is `pieces::Manifest::prepare` with the default 10-of-30, signed with the full hybrid key; the
  sidecar holds the covers sealed under the epoch's content key (members read it; the
  coordinator cannot yet). `placed_epoch` is asked of the cold tier. Upload: every relay
  reachable + `ColdStore::store_segment`; then a signed space head.
- **Snapshots** by member devices, chunked (4 MB), uploaded the same way, then the snapshot head
  and space head. Cadence is manual (`make_snapshot`, `POST /v1/snapshot`); the design's
  "half the snapshot's size, or monthly" is not automated.
- **gc**: after the newest snapshot plus the grace (30 days, configurable), a member signs `gc`
  for every changes segment the relays list; each relay drops what the snapshot covers.
- **Restore.** `Joining::finish_with(RestoreFrom::Hot)`: member line from the relay's public
  route, then the newest snapshot any relay shows that opens (head + chunks,
  `Device::open_snapshot`; one signed by a revoked device is skipped with a `restore` warning,
  and the next older one, or none, is used), then a sync for the changes since.
  `RestoreFrom::Cold`: member line only, then every changes segment from the cold tier
  (`archive::cold_changes_checked`: manifest's hybrid signature by a device of the line →
  `fetch_segment` → `segment::open_changes` against the manifest's change list → every change
  the signer's own). A refused segment is skipped and reported; holes in a chain are reported.
  Archived changes are stored with their stripped (classical) signature.
- **Recovery kit.** A fresh recovery identity, registered with `set_recovery` (so it gets every
  secret now and every later rekey), wrapped with `custody::Wrap::Recovery` under the
  printable `RecoveryCode` and a kit factor. The kit factor is deposited with the platform's gate
  and with an escrow (`GateService` in `Escrow` mode, meant to be run by someone other than the
  platform). **72-hour rule:** the gate releases at once unless the platform froze the space
  (and records the release publicly, so members see `recovery-used`); the escrow releases only
  72 hours after a public announcement, for 7 days, and cannot be frozen. Requests are signed by
  a key derived from the code. If the device that registered the kit is revoked, the line drops
  the kit; `register_recovery_kit(kit, code)` registers the same kit again.
- **What the kit does:** reads everything (`member::recover_keyring`, every epoch), exports, and
  starts a new space from the recovered records (`Recovered::into_new_space`). It cannot sign,
  so writing on in the same space after losing every device is not possible; the design does not
  define it.
- **Time** comes from `Clock` (the relay crate's trait; `SystemClock`, `ManualClock`).
  Long-poll timeouts and retry sleeps use real time.

## Simplified or left out

- **The kit reads only what is in the cold tier.** Relays serve changes only to logged-in
  members, and the kit cannot log in, so changes not yet in a closed segment (up to 7 days with
  the default age) are not readable by a kit. Fix needs a relay route authenticated by the
  recovery key (relay crate) or a shorter segment age.
- **Cold restore replays changes segments only**; it does not use snapshot chunks, so the
  device does not delete cold copies on gc (cold-tier gc is not built). A cold-only restore
  after cold gc would need the snapshot head reachable without the hot tier (space head on
  anchors, design §3.10).
- **Retired/revoked devices' unarchived tails** are not archived by anyone else.
- **LAN sync (design §4.2) is not built.** `sync::plan/apply` would carry it, but it needs a
  peer-authenticated endpoint and discovery; left out.
- **No 2-of-3 "network-durable" tracking** (receipts are not collected or shown).
- **Schema skew** (§4.6): writes schema 1; pending changes are the replica's; "only the newest
  schema may snapshot" is not enforced.
- **Clock-skew warning** (device clock > 1 minute off) is not built.
- **Deliveries replicated to a second relay** after an ack at the first stay there until its
  30-day sweep (relay replication of acks covers the common case).
- **No typed Rust client for the local API** (front-ends are JS; tests use `reqwest`).
- **CLI**: covered by `tests/cli.rs` (init, put, join, approve, get, list, status, recovery-kit,
  recover, export run as a real process). `serve`, `sync` and `gate` are not run by a test
  (`serve` is the library's `api::serve` + `spawn_sync`, both tested). The CLI's cold tier is
  `MemCold::in_dir` (pieces as files) unless `--coordinator` is given (see the last section).

## What I would not trust yet

- **Concurrency.** One mutex per device over state and SQLite; sync rounds for one device can
  overlap (background loop plus an explicit `sync`). Sync is idempotent, so this should be safe,
  but it is tested only lightly (two devices racing, two member writes racing).
- **Rebuilding the replica from the whole log at every unlock and at every member-list change**
  is O(history).
- **Open findings of the security review** (`SECURITY-REVIEW.md`): the device factor is a file
  (a stolen, unfrozen disk opens); a kit and its code open everything at once through the
  platform's gate (visible, not prevented); nobody can cancel an escrow announcement.
- **"relay-behind" is noisy** with several relays while replication catches up; "relay-rollback"
  is the strong signal.
- **A brand-new device trusts the member line its relay shows it** (space crate limit), checked
  only by the approval code.
- **The escrow is a single service.** Who runs it, and how deletion reaches it, is open
  (design 01 §12 item 10).

## The coordinator-backed cold tier (`cold_coordinator.rs`, added by the devnet builder)

- **`CoordinatorCold`** implements `ColdStore` with `haystash_coordinator::client`: the
  epoch from `info`, `submit_segment` with the device's own member-signed manifest, `locate`,
  `fetch_segment` (anchors directly, light nodes relayed; every piece checked, the result
  compared with the manifest the caller checked against the member line), `delete` on a
  member-signed `gc` claim. The `ColdStore` trait does not pass the device key, so the store is
  given it after the device opens: `attach(&node)` (or `attach_joining(&j)` before
  `finish_with(.., RestoreFrom::Cold)`); `set_reader(key, grant)` for a kit's reader key.
  Signed coordinator requests are stamped with the device's clock.
- **The billing grant** names the device key. The device asks the platform backend for it at
  its first segment and again after a refusal: `POST /cold/v1/grant {space, member_key, proof}`,
  the proof a `cold-grant-request` claim signed by that key within 5 minutes.
- **The segment list.** The coordinator cannot list a space's segments, and a space head on a
  relay lists only the segments of the device that signed it. So the device keeps
  `cold-index.json` (segment, blind id, manifest) and reports each blind id to the platform's
  **`GrantDesk`** (`POST /cold/v1/index`; `GET /cold/v1/index/{space}`), which first checks
  that the coordinator holds it for this platform (its own key may `locate` only its own
  segments) and that the manifest names this space. A wiped device or a recovery kit asks the
  desk for the list and the coordinator for each manifest. The platform sees blind ids only.
- **`GrantDesk`** (platform side, like `GateService`): signs a grant only for a key that is an
  active device of the space on the space's relays (public member line), billed as
  `platform/space`, site = the space id.
- CLI: `init`/`join` take `--coordinator URL --platform URL` (saved in `config.json`); with
  them the cold tier is the coordinator's. `recover` still reads a `--cold-dir`.

Limits: a recovery kit without the platform (the escrow path) has no grant, so it cannot read
the coordinator's cold tier: D5's "the kit works without the platform" holds only for the gate
path here. The platform must also stop granting to a revoked device; the coordinator still
lets the key that signed a manifest read that segment.
