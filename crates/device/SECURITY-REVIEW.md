# Security review: haystash-device

Independent review, 10–11 December 2026, of `crates/device`, read against decisions D0–D5, the
space and relay review (`crates/space/SECURITY-REVIEW.md`) and the builder's own notes. Two jobs:
move the crate to the safer calls the space and relay review added, and review the crate itself
as a malicious relay, a malicious platform or gate, a thief with the laptop, local malware that
can only make HTTP requests to 127.0.0.1, a web page open in the user's browser, and a removed
member. Tests for every fix: `tests/review.rs` and one unit test in `src/node.rs`
(`a_revoke_without_its_rekey_holds_writes_until_it_arrives`).

## Adopted from the space and relay review

| What | Where |
|---|---|
| Approving uses `add_device_approved` with the full typed code; joining uses `join_approved` with the device's own `ApprovalSecret`. A wrong code fails on both sides: the approver refuses a code for other keys (`WrongCode`), the new device refuses an add made with another secret half. The code is kept sealed under the joining device's root (`approval.sealed`, removed once joined), so a restart shows the same code and can still check an add made with it (before, `Joining::resume` made a new one). | `node.rs` (`approve`, `Joining`), `vault.rs` |
| The test sender takes the box key from the member line it checks itself (`RelayClient::view` + `Sender::deliver_in`), never from `/box`. Nothing else in the crate delivers. | `test_util.rs` |
| `[revoke, rekey]` always go in one push, also on the retries after `not-head` (the closure re-makes both on the new view). Checked; no change needed. | `node.rs` (`revoke`, `commit_member`) |
| `REKEY_PENDING`: a write is refused with a `rekey-pending` warning and wakes the sync loop; the inbox waits (it no longer fails the whole sync); segment closing and snapshots pull the member list once and retry. The local API answers `503 rekey-pending`. | `node.rs`, `archive.rs` (`settle_rekey`), `api.rs` |
| Revoking the device that registered the recovery kit: `recovery-kit-dropped` warning in `warnings()`, `status()` and the local API; `DeviceNode::register_recovery_kit(kit, code)` and `POST /v1/recovery-kit/register` register the same kit again (proving the kit is held: the factor is fetched and the identity opened). | `node.rs`, `recovery.rs`, `api.rs` |
| `open_snapshot` refuses snapshots signed by revoked devices: hot restore now asks every relay, tries the newest head first and falls back to older ones, then to a plain replay of changes, with a `restore` warning. | `archive.rs` (`restore_from_hot`) |
| Relay `429 quota` (login, new space): shown as `429 relay-busy` with the relay's reason by the local API. Sessions were already cached per relay; no request opens its own. | `api.rs` |
| Before `segment::open_changes` on any restore path: the manifest's full hybrid signature by a device of the line, then every change in the segment must be the signer's own and count in the line (a revoked signer's only up to `last_ok`). | `archive.rs` (`cold_changes_checked`) |

## Fixed

| Severity | Problem | Fix |
|---|---|---|
| High | **A captured gate request could be replayed for 5 minutes** and returned the gate factor in the clear. | Proofs carry a 16-byte nonce and are taken once (ids kept until their window ends). Factor requests carry a one-time box key; the factor comes back sealed to it, bound to that request. |
| High | **Gate enrolment was open unless a token was configured.** Anyone could fill the gate and pre-empt a device's enrolment (its id is public in genesis before it enrols). | Enrolment over HTTP needs the token; a service started without one refuses every enrolment. `NodeConfig::escrow_enroll_token` added for the escrow; CLI `--enroll-token`, `--escrow-enroll-token`. |
| High | **A kit opened through the platform's gate was silent.** The gate releases a kit's factor at once (by design), so a thief with kit and code read everything with no 72-hour wait and nobody saw it. | The gate records every kit release in its public announcement list; member devices read it each sync and show `recovery-used`. (Still not prevented: see below.) |
| High | **Escrow announcements never expired.** After one announcement the kit's factor could be fetched at any time later, with no new wait and no fresh warning. | An announcement is good for 7 days after the delay (`RELEASE_WINDOW_MS`); then announce again and wait again. Expired ones leave the public list. |
| High | **The local API answered any web page.** CORS was permissive; there was no `Host` check (DNS rebinding) and no `Origin` check. The token stopped most of it, but any token leak to a page meant full access. | No permissive CORS. `Host` must be a loopback name. Any `Origin` header is refused unless explicitly allowed (`api::serve_with_origins`), and only that origin gets CORS headers. Writes need `Content-Type: application/json`. Bodies capped at 1 MiB; at most 8 waiting long-polls. Frozen device answers `403 frozen`. |
| Medium | **A frozen device kept running** with keys and plaintext state in memory until restart. | The sync loop asks the gate again every 10 minutes (device clock). On `frozen` it drops its keys and record state from memory, stops syncing, and every call answers `Frozen`. Nothing on disk is touched, so unfreezing and reopening works. A gate that cannot be reached does not lock (offline work goes on; `gate-unreachable` warning). |
| Medium | **One bad cold segment stopped a whole restore** (a malicious cold store could block every restore), and gaps went unreported. | Bad segments are skipped and listed; holes in any device's chain are listed; both as `restore` warnings (and `Recovered::warnings` for a kit). |
| Medium | **A malicious relay could make sync loop or fill memory and disk**: no cap on batch sizes, `more = true` followed for ever, and every member-fork claim it sent kept in the sealed meta (re-sealed on every write). | Batches over 5,000 changes / 5,000 deliveries / 2,000 member entries are refused; a round that brings nothing new ends the sync; at most 10,000 rounds; only member-signed fork claims are kept, at most 64, and one warning per relay. |
| Medium | **Event numbers restarted at 1 after a restart**, so an app resuming with its `after` cursor missed new events (inbox included). | Numbers start above everything handed out before (persisted, and at least clock × 1000). |
| Low | **Secret files were briefly world-readable** (written, then `chmod`); the data directory and plaintext exports used the default mode. | Files are created 0600 from the start; the data directory is 0700; CLI exports are 0600. |
| Low | **Panics on a changed relay list**: indexing relay slots while `set_relays` shrank the list could panic and poison the state mutex. | Slot access by `get`, answering `Offline` when gone. |
| Low | The local storage key stayed in memory after the device was dropped. | Wiped on drop (keys themselves already wipe themselves in `haystash-core`). |

## Not fixed

| Severity | Attack | What a fix needs |
|---|---|---|
| High | **A stolen data directory opens everything while the platform has not frozen the device.** `device-factor.key` is a file in the data directory, and the unlock key is derived from it, so a thief with the disk can ask the gate for the gate factor. Same for malware running as the user (it can read the file and the API token). Checked: the gate factor alone, the device factor alone, and a stolen directory with the device frozen each open nothing. | The device factor in the OS keystore (Keychain, DPAPI, Secret Service, TPM-bound), as the vault notes already say; the platform freezing lost devices quickly. |
| High | **A thief with the kit and its code reads everything at once through the platform's gate** (unless the platform froze the space). Now visible to members (`recovery-used`), not prevented. | The gate should release a kit's factor only after the platform's own sign-in (the platform mounts the router and can wrap the route), or always apply a delay. A platform decision. |
| Medium | **Nobody can cancel an escrow announcement.** Members see it for 72 hours but can only make a new kit and rekey, which cuts off future data, not the history the old kit already opens. | A cancel signed by an active member device, which the escrow checks against the member line (it would need to read the line from the space's relays). |
| Medium | **The escrow address comes from the platform's configuration.** A platform could point "escrow" at a service it runs itself and so keep the frozen-customer exit closed. | A published list of escrows the client library accepts, or the escrow's key pinned in the code. |
| Medium | **The relay client reads whole responses without a size limit** (`haystash_relay::client`). A malicious relay can answer with a huge body and exhaust memory before the device's batch caps apply. | A response size cap in the relay crate's client. |
| Medium | **Devices and senders added by a revoked device stay** (space crate limit). | The UI lists what the revoked device added and offers to revoke those too. Not built here. |
| Low | **A snapshot base already taken is trusted later** even if its signer is revoked afterwards (it is rechecked only at restore). | Keep the snapshot head with the base and recheck its signer at unlock; fall back to replay. |
| Low | **Undecryptable deliveries stay in the local store** and re-warn every sync (bounded by the relay's sender quota). | Drop or quarantine them after a number of tries. |
| Low | Plaintext record state in memory (`serde_json` values) is not wiped on drop or freeze; only dropped. | Zeroising containers; small value against an attacker who can read process memory. |
| Low | The local API token never rotates; the enrolment token sits in `config.json` (0600). | Rotate on each `serve`; keep tokens in the OS keystore. |
| Low | Gate proofs name no audience. A kit's proof for the gate could be replayed once to the escrow; the escrow still needs its announcement and wait, and seals the factor to the requester's key, so nothing is gained. | Put the service's id in `GateProof`. |
| Low | The gate's announcement list is public: anyone can see which spaces announced or used a recovery. | Accepted (members must see it without signing in), or list by an unguessable handle. |
| Low | Concurrent first requests can log in to a relay twice (no single-flight on the session cache); the relay's 16-sessions cap ends the oldest. | A per-relay login lock. |
| Low | No clock-skew warning; a device clock far ahead shows only as `push-refused` (`too-far-ahead`). | Compare with the relay's time on each hello. |

## Checked and found sound

- Keys at rest: the device root only under `Wrap::Device` (device factor + gate factor); the
  keyring only sealed to the device's own box key; meta and snapshot base sealed with
  `core::local` under a key derived from the root; the approval code sealed under the root.
  `device.json` holds only public values. No key material in errors, logs (the library does not
  log), the API or the kit route (the kit route returns the code and kit once and says so).
- Test: no plaintext in the device directory after writes, a snapshot and a restart (and, as
  before, none on relays or cold pieces).
- Sync: changes for another space are refused (`verify_change` checks the space against the view;
  genesis must match); a relay serving less of this device's chain than before is reported
  (`relay-rollback`), as are withheld entries (`relay-behind`) and member-line forks.
- Restore: snapshot head signature and signer (not revoked), chunk ids and order, covers equal
  to the sealed snapshot; segment bytes against the manifest's hash; changes against the
  manifest's list; each change's signature and membership.
- Inbox: a delivery taken twice (two devices, or a crash before the ack) gives one change and
  one event; acked only after the push.
- Local API: binds to loopback only; token compared in constant time; token file 0600.
