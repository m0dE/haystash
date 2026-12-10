# Haystash Network: security

*This page is for a security-minded reviewer deciding whether the network's claims are honest.
It gives the threat model in one table, each guarantee with the tests that check it, what the
internal reviews found, every known limit, and how to report a problem. Where something is not
built or not tested, it says so. How each mechanism works is in [PROTOCOL.md](PROTOCOL.md).*

**Status: research prototype, not audited.** It runs as a local test network on one machine.
Nothing is deployed and there is no public network, no desktop app and no installer. Four
internal reviews were run (see [below](#what-the-internal-reviews-found)); they were done inside
the project on the days the code was written, and they are not an audit. The tests named here
are the project's own.

## In one paragraph

A space's data is sealed on its member devices under a key that only those devices and the
space's recovery kit hold. Relays, storage nodes and the coordinator store and pass sealed bytes
and check signatures; none of them holds a key that opens anything. Every change is signed by
the device that made it, so nobody outside the space can add or alter data without being
caught, and the member list decides which devices count. A removed device gets no new key. The
platform holds a factor that can freeze a device, not one that can read. What the network does
**not** give: protection from a compromised member device or a malicious update of the
platform's app; hiding sizes, timing and who-talks-to-whom; or a guarantee against loss, which
rests on churn nobody has measured.

## Threat model

"Data" means the sealed content of a space: records, inbox items, segments and snapshots.

| Who | What they have | What they can read | What they can change or destroy |
|---|---|---|---|
| **A relay** | Every space it serves: genesis, the member list, change envelopes, inbox items, hot segments, snapshot and space heads | No data. It sees public keys, device and sender ids, clock stamps, the region, item labels, sizes and timing (limit 24) | Cannot forge or alter a change, item or member entry: all are signed by devices or senders. Can refuse, withhold, show a stale view, or delete what it holds; a device detects rollback against its own chain, and withholding only by comparing with a second relay (limit 6). With a removed device's help it can give a brand-new device a false member list after its add (limit 1) |
| **A storage node** (anchor) | Pieces: blind id, index, root and size; the segment's epoch number | No data. A piece is under a tenth of a sealed segment. A whole-space delete order shows it the space id and segment ids (limit 18) | Can drop or corrupt pieces; audits catch it over time (limit 15) and repair replaces them. Cannot pass off other bytes: every piece is checked against its root and every rebuild against the member-signed hash. Serves pieces to anyone who knows a blind id (limit 15) |
| **Another customer's PC holding pieces** (light node) | As a storage node, at most one piece per segment from any one site | As a storage node | As a storage node. Its traffic cap and "never listens" rule are enforced only by its own code (limit 21) |
| **The coordinator** | The node list, the open manifests (which segments belong to which space and which platform account), billing grants, health, settlement records | No data. It learns space-to-segment links and each account's volume, and publishes per-account usage (limit 17) | Can lose data: misplace pieces, skip repairs, send delete orders with an old `delete` claim (limit 18). Cannot change data: rebuilds are checked against the member-signed hash. Cannot frame an honest node, or book a settlement report whose lines do not follow from its own numbers. Is the only auditor and one process (limit 14); the ledger takes its word for work done and for which platform owns a space (limit 26) |
| **The platform's servers** | The gate factor of every device and kit; the non-sensitive data its app sends it; its senders' keys; it signs billing grants and light-node vouches; its grant desk keeps each space's list of blind segment ids | Its open data, and each inbox item once, when its sender creates it. No stored data | Can freeze a device, a space and its kit at the gate; cannot freeze the escrow's release of the kit factor, but can refuse the kit the read grant it needs for backup pieces (limit 28). Can stop paying, after which the coordinator refuses new segments under its account. Grants and vouches it signed cannot be withdrawn (limit 19) |
| **A listed sender** | Its own signing key and the space's public box key | Only the items it creates. Nothing stored | Can post items within its labels and daily quota, per relay (limit 11). After removal, a sender with a relay's help can still slip in items dated before the removal (limit 10) |
| **A removed member** (revoked) | Everything it held before: the space secrets up to its revoke, `S_0`, its signing key | Everything up to the revoke, and any later change sealed by a device that had not yet seen the rekey. Nothing sealed under a later epoch | Its changes after `last_ok` do not count, whatever their stamps. Cannot back-date an entry into a device that holds the line. Devices and senders it added stay members unless revoked too (limit 8). A retired device keeps the current key (limit 9). Can still fetch from the coordinator the segments it signed itself (limit 19) |
| **A thief with a device** | The device's disk, including its device factor file | Everything that space holds, if the platform has not frozen the device: the prototype's device factor is a plain file and the gate releases its factor to anyone holding it (limit 30). After a freeze: nothing; a running device locks itself within 10 minutes | As a member, until revoked |
| **A thief with the recovery kit** | The kit file and the printed code (either one alone opens nothing) | Every closed segment of the space: at once through the platform's gate unless it froze the space, which members see as a `recovery-used` warning but cannot stop; or after a public 72-hour wait through the escrow (limit 29) | Cannot write: the kit cannot sign. Can export and start a new space |
| **A network attacker** | The path between devices, relays, nodes and the coordinator | Without TLS: sizes, timing, envelopes and session ids, still no data. With TLS: sizes and timing | Cannot forge signed objects. Signed requests to the coordinator, anchors and the gate carry a nonce, are accepted once and only within 5 minutes; the gate's factor travels sealed to a one-time key. Without TLS: can reuse a stolen relay session to read sealed data (limit 23) |
| **The platform's app release process** | The code that runs on every customer device with the keys | Everything the app can read, for customers who install the update | Everything the app can do. This is the one broad risk the network does not remove, and it sits with each platform (limit 31) |

A member device is trusted: malware on it sees what the device sees.

## Guarantees and their tests

Test paths are relative to `crates/` (so `relay/tests/relay.rs` is
`crates/relay/tests/relay.rs`). This page was written from the code and its notes; the tests
were not run again for it.

| # | Guarantee | Tests |
|---|---|---|
| N1 | Relays, nodes and the coordinator write no plaintext to disk; the relay's checks need no key. | `relay/tests/relay.rs` `restart_keeps_everything_and_no_plaintext_on_disk`; `coordinator/tests/network.rs` `no_plaintext_anywhere_on_disk`; `device/tests/device.rs` `no_plaintext_on_relays_pieces_or_device_disk`; `space/tests/properties.rs` `keys_are_never_needed_by_relay_functions` |
| N2 | A revoked device cannot open anything sealed after the rekey, including through a recovery key it registered; a revoke without its rekey is refused and blocks writing. | `space/tests/properties.rs` `removed_member_cannot_open_after_rekey`; `space/tests/review.rs` `a_revoked_devices_recovery_key_gets_no_new_epoch`, `a_revoke_without_its_rekey_is_refused_and_blocks_writing`; `device/tests/device.rs` `revoke_rekeys_refuses_counter_revoke_and_retries_on_not_head` |
| N3 | The member list is one line: a back-dated counter-revoke is a fork everywhere; the first entry a relay takes wins; a device keeps its line and reports another; any arrival order gives the same view. | `space/tests/member_line.rs` `back_dated_counter_revoke_is_a_fork_in_every_ingress`, `race_at_a_relay_first_applied_wins_then_retry`, `a_device_keeps_its_line_and_reports_another_relays`, `a_fresh_store_resolves_a_forked_batch_deterministically`, `sync_converges_after_adds_revoke_and_rekey`; `space/tests/properties.rs` `one_line_any_arrival_order_same_view`, `mutual_revoke_resolves_the_same_everywhere`, `mutual_revoke_at_a_store_first_applied_wins`; `relay/tests/relay.rs` `member_line_one_writer_wins_and_back_dated_counter_revoke_is_refused`; `devnet/tests/stories.rs` `removed_device_tries_to_come_back` |
| N4 | The same changes in any order, any number of times, give the same state; an inbox item takes effect once. | `space/tests/properties.rs` `same_changes_any_order_same_state`, `a_delivery_takes_effect_once`; `space/tests/flows.rs` `sync_device_relay_device_converges_and_is_idempotent`; `device/tests/device.rs` `two_devices_converge_per_field_and_live`, `inbox_three_deliveries_once_each_with_two_devices_racing` |
| N5 | Clock rules: stamps more than 5 minutes ahead are refused; no backdating along a device's own chain; nothing after `last_ok` counts. | `space/tests/properties.rs` `future_stamps_refused`, `no_backdating_along_own_chain`, `nothing_after_last_ok_counts` |
| N6 | A relay accepts exactly the changes a member would count. | `space/tests/properties.rs` `relay_accepts_exactly_what_a_member_accepts` |
| N7 | Only listed senders within quota get items in; a sender seals to the key in the member list, not the relay's word; replays do nothing. | `space/tests/properties.rs` `unlisted_or_over_quota_senders_refused`; `space/tests/review.rs` `deliver_in_seals_to_the_lines_box_key`; `relay/tests/review.rs` `verified_space_box_is_the_lines_key`; `relay/tests/relay.rs` `inbox_delivery_quota_ack_and_replay`; `space/tests/attacks.rs` `inbox_flood_is_bounded`, `replay_is_a_no_op` |
| N8 | Any altered byte of a change, segment, manifest or piece is detected; a recut must match the member-signed hash. | `space/tests/properties.rs` `segment_round_trip_and_alteration`, `tampering_any_byte_is_detected`; `pieces/tests/guarantees.rs` `manifest_with_any_altered_field_fails`, `corrupted_piece_is_excluded`, `recut_must_match_the_segment_hash`; `coordinator/tests/network.rs` `wrong_pieces_and_wrong_manifests_are_refused` |
| N9 | Rollback and withholding by a relay are detected when there is something to compare with. | `space/tests/attacks.rs` `rollback_and_withholding_are_detected`; `relay/tests/relay.rs` `rollback_and_withholding_are_detected_with_behind`; `device/tests/device.rs` `two_relays_failover_and_stale_relay_warning` |
| N10 | Any 10 of 30 pieces rebuild a segment, fewer never; repair works after 9 losses; 21 losses are unrecoverable from pieces. | `pieces/tests/guarantees.rs` `any_k_rebuild_fewer_never`; `coordinator/tests/network.rs` `store_across_30_nodes_and_restore_from_any_10`, `repair_after_losing_nine_and_unrecoverable_after_21` |
| N11 | Placement never breaks a limit it can meet, reports under-spread when it cannot, is the same for every caller, and does not move when the node list changes; fake nodes are bounded by their group's limit. | `pieces/tests/guarantees.rs` `no_legal_placement_breaks_a_cap`, `one_platform_one_operator_is_under_spread`, `same_placement_from_two_callers`, `membership_change_does_not_move_pieces`, `attack_sybil_is_bounded_by_the_caps`, `trigger_survives_two_group_losses`, `residency_and_anchor_only_are_respected`; `coordinator/tests/network.rs` `spread_rule_holds_and_too_few_nodes_is_under_spread` |
| N12 | An honest node passes audits, a damaged one fails with provable evidence, silence is never "proof", replayed answers are refused, and an honest answer cannot be framed. A node that refuses every audit is declared lost. | `pieces/tests/guarantees.rs` `audit_honest_passes_damaged_fails`, `an_honest_answer_cannot_be_framed_and_silence_is_not_provable`, `attack_discarding_node_is_caught`, `attack_replayed_audit_answers_are_refused`, `attack_fault_cannot_be_forged_by_storing_other_bytes`; `coordinator/tests/network.rs` `audits_pass_prove_faults_and_time_out_silence`; `coordinator/tests/attacks.rs` `attack_polling_but_refusing_audits_ends_in_loss` |
| N13 | Requests to the coordinator, orders to anchors and requests to the gate are refused when replayed, stale, or addressed to someone else; nobody can move a node's address; the gate's factor comes back sealed to a one-time key, and the gate and escrow take enrolments only with their token. | `coordinator/tests/attacks.rs` `attack_replayed_stale_and_misaddressed_requests_are_refused`, `attack_hijacking_an_anchor_address_is_refused`; `node/tests/anchor_auth.rs` `attack_anchor_orders_need_a_fresh_coordinator_signature`; `node/src/auth.rs` `replayed_stale_and_future_requests_are_refused`, `binds_route_body_and_recipient`; `device/tests/review.rs` `gate_requests_are_once_only_bound_and_enrolment_needs_a_token` |
| N14 | Nodes delete only on a member-signed claim and return signed receipts; the pieces are gone. | `coordinator/tests/network.rs` `deletion_produces_receipts_and_pieces_are_gone`; `node/src/core.rs` `deletes_only_with_a_member_signed_request` |
| N15 | Freeze stops unlock, and a running device locks itself when it next asks the gate; unfreezing restores it; the gate factor alone opens nothing. | `device/tests/device.rs` `freeze_blocks_unlock_and_the_gate_factor_alone_opens_nothing`; `device/tests/review.rs` `a_running_device_stops_when_frozen`; `devnet/tests/stories.rs` `stolen_laptop` |
| N16 | The recovery kit reads everything in closed segments; the escrow waits 72 hours, and an announcement expires after 7 days; a kit opened through the platform's gate shows members a warning; a kit dropped with a revoked device can be registered again. | `device/tests/device.rs` `recovery_kit_reads_everything_and_the_72_hour_rule_holds`; `device/tests/review.rs` `an_escrow_announcement_expires_and_must_be_made_again`, `revoking_the_kit_registrar_warns_and_the_same_kit_can_be_registered_again`; `space/tests/flows.rs` `rekey_and_recovery_kit` |
| N17 | A new device joins only with the code it shows, and gets the full history. A wrong code fails on both sides, and the code survives a restart. | `device/tests/device.rs` `join_by_approval_code_gets_full_history`; `device/tests/review.rs` `the_approval_code_is_checked_on_both_sides_and_survives_a_restart`; `space/tests/review.rs` `join_approved_needs_an_add_made_with_the_code` |
| N18 | Snapshots signed by a revoked device, or with false covers, are refused, and a device restoring falls back to older ones or to a replay; snapshot plus late changes equals a full replay. | `space/tests/review.rs` `snapshots_from_revoked_devices_or_with_false_covers_are_refused`; `device/tests/review.rs` `hot_restore_falls_back_when_the_snapshot_signer_was_revoked`; `space/tests/flows.rs` `snapshot_restore_plus_late_changes_equals_full_replay` |
| N19 | Restore works from the hot tier and from pieces alone; a cold restore refuses manifests not signed by a member, and changes a revoked device made after its removal, and reports what it skipped. End to end, a recovery kit rebuilds the exact state from pieces held by anchors and light nodes, through the coordinator, with the platform's grant. | `device/tests/device.rs` `segments_to_hot_and_cold_restore_from_each`; `device/tests/review.rs` `cold_restore_refuses_non_member_and_post_revoke_manifests`; `relay/tests/relay.rs` `hot_tier_round_trip_hash_check_and_gc`; `devnet/tests/stories.rs` `backup_and_loss` |
| N20 | The local API answers only on loopback, only with its bearer token, only to a loopback `Host`, to no web page unless its origin was allowed, to writes only as JSON, and within body and long-poll caps. | `device/tests/device.rs` `local_api_needs_the_token_and_loopback`; `device/tests/review.rs` `local_api_refuses_browser_attacks` |
| N21 | Light nodes work without listening and stay within their caps. | `coordinator/tests/network.rs` `light_nodes_work_without_listening_and_caps_hold` |
| N22 | Rollout opens at most 4 of 15 release groups until a full audit cycle has passed; a segment survives losing a whole platform. | `coordinator/tests/network.rs` `group_loss_rollout_hold_and_version_signals` |
| N23 | Abuse limits: challenges, sessions and new spaces are capped; replicated claims from revoked devices and heads from the future are refused; odd codes, huge segments and absurd capacities are refused or harmless. | `relay/tests/review.rs` `challenges_per_space_and_sessions_per_caller_are_capped`, `new_spaces_per_minute_are_capped`, `a_peer_cannot_slip_in_a_revoked_devices_claims`, `a_space_head_from_the_future_is_refused`; `coordinator/tests/attacks.rs` `attack_odd_codes_and_huge_segments_are_refused`, `attack_absurd_capacity_claims_do_not_crash_ticks`, `attack_oversized_status_reports_are_refused`, `attack_coordinator_outage_does_not_lose_live_anchors`, `attack_public_status_does_not_reveal_segment_or_customer` |
| N24 | The bookkeeping conserves money, caps light-node credits and self-dealing, and a recount catches any altered record. | `ledger/tests/properties.rs` `settlement_conserves_and_caps`, `recount_matches_and_catches_tampering`, `commitment_proofs`; `ledger/tests/attacks.rs` `self_dealing_is_bounded_by_the_fee`, `fake_light_nodes_are_bounded_by_the_offset_cap` |
| N25 | A forged settlement report is refused before booking: every line must follow from the report's own numbers. The recount sees a change to any field, and to the epoch. Huge inputs never overpay or stop the price round. | `ledger/tests/review.rs` `forged_negative_net_due_is_refused`, `forged_coordination_line_is_refused`, `recount_sees_every_field_and_the_epoch`, `huge_space_months_or_audits_never_overpay`, `market_survives_huge_capacity_demand_and_prices`; `devnet/tests/stories.rs` `the_bill` |
| N26 | Nobody else can read, end to end: a marker in a guest's details, written on the property's devices and delivered by the hotel example's booking fetcher, is on no disk of a relay, the coordinator, any storage node, the gate, the escrow, the grant desk or the platform, as raw bytes, hex or base64. The device's own directory holds no plaintext after a restart, and its secret files are owner-only. | `devnet/tests/nobody_else_can_read.rs` `nobody_else_can_read`; `demo-pms/tests/flow.rs` `booking_while_offline_reaches_both_desks_and_the_platform_keeps_no_guest_details`; `device/tests/review.rs` `secrets_are_owner_only_and_no_plaintext_after_restart` |
| N27 | The whole network works end to end on one machine: two desks converge after working offline; bookings that arrive while the property is closed are taken once; sync carries on when a relay goes down; pieces meet the spread rule, pass audits and are repaired after 9 losses; the grant desk signs only for active devices of the space. | `devnet/tests/stories.rs` `two_front_desks`, `booking_while_closed`, `a_relay_goes_down`, `backup_and_loss`, `the_grant_desk_refuses_strangers` |

What these tests do **not** cover:

- The end-to-end stories (`crates/devnet`) cover each main path once. They are not property
  tests and inject no random faults. Most tests above run one crate, or a device against real
  relays with a stand-in cold tier. `scripts/net-dev.sh --smoke` is run by hand, not by a test.
- "No plaintext" tests scan data directories and pieces for a marker. Only the smoke run looks
  at a log (the platform's, for the guest's name).
- Concurrency is tested lightly: two devices racing, two member writes racing. Nothing runs
  under load.
- The space library's member-list rules ("void" rules after a revoke) are tested but new; no
  model checker has explored many concurrent adds, revokes and rekeys.

To run them: `cargo test -p haystash-space` (and `-pieces`, `-relay`, `-node`, `-coordinator`,
`-device`, `-ledger`, `-sim`, `-devnet`, `-demo-pms`).

## What the internal reviews found

Four reviews were run on 10–11 December 2026: one of `crates/space`, `crates/relay` and the
additions to `crates/core`; one of `crates/pieces`, `crates/node` and `crates/coordinator`; one
of `crates/device`; and one of `crates/ledger`. Their full reports are
[`crates/space/SECURITY-REVIEW.md`](../../crates/space/SECURITY-REVIEW.md),
[`crates/coordinator/SECURITY-REVIEW.md`](../../crates/coordinator/SECURITY-REVIEW.md),
[`crates/device/SECURITY-REVIEW.md`](../../crates/device/SECURITY-REVIEW.md) and
[`crates/ledger/REVIEW.md`](../../crates/ledger/REVIEW.md). `crates/sim`, `crates/devnet` and
`crates/demo-pms` were not reviewed.

Fixed, each with a test that fails without the fix.

Spaces and relays:

- **A relay could read every inbox item.** Senders sealed to the box key the relay handed them.
  Now they take it from the member list, checked against the space id.
- **The approval code protected only one side.** A relay working with a revoked device could
  hand a fresh device a made-up `add` and read what it then wrote. Now the code's secret part is
  bound into the `add`, the new device accepts only such an `add`, and the device crate uses it.
- **A revoked device kept receiving new keys** through a recovery key it had registered. Now
  revoking that device drops its recovery key.
- **A snapshot signed by a revoked device was accepted on restore.** Now refused, as are
  snapshots whose public list of covered changes differs from the sealed one.
- **A revoke could be pushed without its rekey,** leaving devices writing under a key the
  revoked device holds. Now refused, and devices will not write until the rekey arrives.
- **A peer relay could slip in claims signed by a revoked device,** and heads stamped far in the
  future blocked all later ones. Both refused now.
- **One space could lock every space out of a relay** by filling its challenge table. Now capped
  per space, with caps on sessions and on new spaces a minute.

Pieces, nodes and the coordinator:

- **Signed requests to the coordinator and anchors could be replayed for ever,** and anchor
  routes took any caller. Now each request names its recipient, carries a nonce, is accepted
  once and only within 5 minutes, and anchor orders need the coordinator's signature.
- **Anyone could re-register a node at their own address.** Registration is now signed by the
  node.
- **The public status route revealed the segment id and the customer.** With the segment id, a
  node could compute the padding of a small segment's pieces and pass audits holding nothing.
  Removed from the public route.
- **A compromised coordinator could frame an honest node** with fault evidence. Challenges now
  name the root, and nodes answer only for the root they were ordered to store.
- **A node could drop everything and refuse every audit for ever** without being declared lost.
  Now it is lost after its timeout.
- Smaller: a coordinator outage over 24 hours marked every anchor lost; any erasure code and any
  segment size were accepted; `gc` orders could be reused for other segments; absurd capacity
  claims crashed the weekly price round; oversized status reports; integer overflow on peer
  positions.

The device:

- **A gate request seen in transit could be replayed for 5 minutes** and returned the gate
  factor in the clear. Now each request carries a nonce and is accepted once, and the factor
  comes back sealed to a one-time key.
- **Gate enrolment was open** unless the platform set a secret, so anyone could take a device's
  place at the gate before it enrolled. Now enrolment needs a token.
- **A kit opened through the platform's gate was silent.** Now the gate records it publicly and
  members see a `recovery-used` warning. It is still not prevented (limit 29).
- **Escrow announcements never expired,** so one announcement released the kit factor for ever.
  Now each is good for 7 days after the wait.
- **The local API answered any web page.** Now it checks `Host` and `Origin`, requires JSON on
  writes, and caps bodies and waiting long-polls.
- **A frozen device kept running** with its keys in memory until it restarted. Now it asks the
  gate again every 10 minutes and locks itself when frozen.
- **One bad backup segment stopped a whole restore,** and gaps went unreported. Now bad segments
  are skipped and listed, and gaps are reported.
- **A malicious relay could make sync loop or fill memory and disk.** Now batches are capped, a
  sync ends when nothing new arrives, and the evidence kept is bounded.
- Smaller: event numbers restarted after a restart, so an app could miss new events; secret
  files were briefly readable by other users; a shrinking relay list could crash the device; the
  local storage key stayed in memory after the device closed.

The ledger:

- **A forged settlement report could pass the check.** It could give one platform a negative
  charge, booked as credit paid for by another platform, or pay lines out of the wrong pool.
  Now every line of a report is re-derived from its own numbers before it is booked.
- **The recount compared only some fields,** so a coordinator could change the rest (including
  the epoch's dates) and still get "exact". Now it compares the whole report and its epoch, and
  "within 1%" also needs the same parameters and prices.
- **Huge inputs broke the arithmetic.** Shares of very large totals were overpaid, and the price
  round failed on huge offers or demand, which let any one party hold the price at the floor. Now
  such totals are refused or capped.
- Smaller: very small offers counted towards switching the price round to an auction; penalties
  too large to compute could not be applied, and an offender could name itself to get part of
  its own penalty back; overdue days counted from the wrong debt; a light node's credit could
  show on another platform's statement; a platform named as auditor, or a light node under an
  unknown platform, stopped an epoch from being booked; read-only totals could overflow; credit
  settings were not checked; the same report could be billed twice on one invoice; a huge
  allowance failed instead of covering all usage.

Not fixed: the reviews' open findings are all in the known limits below.

**This is not an external audit.** The reviewers had the same repository and documents as the
builders and may share their blind spots.

## Known limits

Membership and relays:

1. **A brand-new device trusts the member entries that come after its own add.** The approval
   code now lets it check the `add` itself. But with no history it cannot tell real later
   entries from ones a relay made up with the help of a device revoked after the add: the relay
   can withhold the revoke and let that device append a rekey sealed to a key it knows. Fixing
   it needs a quorum of relays, a LAN peer, or a member countersigning the list a new device
   starts from.
2. **Membership writes go to one relay, and there is no quorum design.** If two relays took
   entries on the same head, the space would split; devices keep the line they got first and
   report the other, and a person must choose. Which relay takes member writes is
   configuration.
3. **The last-resort rule still uses signer-written stamps.** A store with no entries yet that
   is handed a forked batch picks a line in stamp order, so a revoked device's back-dated branch
   wins there if a relay hands it over.
4. **A compromised member wins a real race.** Two members revoking each other on the same head:
   the first the relay takes wins. Freeze is the backstop.
5. **Members are trusted writers.** A member can stamp up to 5 minutes ahead and win conflicts,
   backdate relative to other devices, and sign a change nobody can open (relays cannot check
   payloads).
6. **A relay can refuse, withhold or show a stale view.** It cannot get a forged or back-dated
   entry into a device that holds the line. Withholding is detected only by comparing with a
   second relay; LAN sync is not built.
7. **A compromised member can empty a relay's hot tier** with a snapshot head claiming false
   covers followed by `gc`. Relays never delete the changes themselves, members hold full
   copies, and pieces remain (cold-tier `gc` is not built).
8. **Revoking a device leaves the devices and senders it added.** The app must list them and
   offer to revoke them too. The device warns when the revoked device had registered the
   recovery kit, so a member can register it again or make a new one.
9. **Retiring a device does not change the key.** Revoke any device that may be in the wrong
   hands.
10. **Removed senders can back-date.** Members accept an item from a removed sender if its
    sender-written `sent_ms` is before the removal. A stolen sender key plus a malicious relay
    can still inject items after removal.
11. **Quotas are per relay.** A sender posting to three relays gets three times its quota.
12. **Smaller relay issues:** a login answer is not bound to the relay that asked for it, so a
    malicious relay can reuse it at another relay (it gains only reads of sealed data);
    replication claims carry no destination or time; a revoked device can fork below its
    `last_ok` while the real change there is withheld; open long-polls and open spaces have no
    ceiling; anyone may create spaces, up to 60 a minute per relay. The device reads a relay's
    whole answer before its own caps apply, so a malicious relay can exhaust its memory.
13. **The manifest check for archived changes is the caller's.** The space library accepts
    classical-only changes for exactly the hashes the caller gives it. The device takes them
    from a member-signed manifest; another caller that does not would lose post-quantum
    integrity for archived changes.

Storage, coordinator and nodes:

14. **The coordinator is the only auditor and one process.** Peer checkers are not built, so
    audit honesty rests on it. It is also the repairer. There is no failover: one process, one
    SQLite file.
15. **Anchors serve pieces to anyone who knows a blind id.** That makes rebuild-on-demand
    cheating cheaper for a light node (fetch 10 pieces, rebuild its own, pass the audit). Audits
    sample 8 blocks of about 4 pieces a node per epoch; a node keeping part of a piece is caught
    by repetition, not at once.
16. **ISP and capacity are self-declared.** A node can claim any internet provider, which
    weakens that part of the spread rule; the group limit still holds.
17. **The coordinator knows which segments belong to which space and account, and its
    settlement records are public.** Anyone can read each customer account's usage per epoch.
    The platform's grant desk also keeps each space's list of blind segment ids, so the
    platform learns how many segments each customer has and when they are made.
18. **Whole-space delete orders cannot be checked by nodes,** and they show nodes the space id and
    segment ids. The member's `delete` claim names only the space, so a compromised coordinator
    can attach an old one to a delete order for any segment (it can only lose data, which it
    could anyway).
19. **Billing grants and light-node vouches do not expire and cannot be withdrawn.** A removed
    device can keep submitting and reading sealed bytes under its platform's account; a
    platform cannot withdraw one node short of marking its whole group lost. The coordinator
    also lets the key that signed a manifest read that segment, even after the device is
    revoked (it held the keys to that data anyway).
20. **The beacon can be steered** by the coordinator choosing which registrations to admit or
    delay. A public randomness source is not built.
21. **Light nodes are less isolated than designed.** They are a separate process with their own
    key and folder, but the low-privilege account, the sandbox, and the rules about metered
    connections, mains power and free disk are not built. "Never listens" is how the code is
    written, not enforced by the system. The traffic cap is enforced by the node's own code.
    A light node trusts the first coordinator key it sees unless one is pinned. The node binary
    has not been run outside tests; the local test network runs every storage node as a task in
    one process.
22. **The coordinator cannot list a space's segments.** Each device keeps a list of its own, and
    the platform's grant desk keeps one per space. A wiped device or a recovery kit gets the list
    from the platform. Without the platform, finding a space's segments is not built.
23. **No TLS inside any server.** Relays, nodes, the coordinator, the gate and the hotel example
    speak plain HTTP; a post-quantum TLS terminator must sit in front. Without it a network
    attacker can take session ids and read sealed data, and see the example's admin token.
24. **Sizes, timing and some labels are visible.** Relays see device and sender ids, public
    keys, clock stamps, item labels, the region and code version, sizes and when each device is
    online. Storage nodes see piece sizes, epoch numbers and when they are asked. Pieces are
    padded but sizes are not hidden.
25. **Smaller storage issues:** a coordinator outage longer than 7 days marks every light node
    lost on restart; a 24-hour anchor timeout turns a day-long operator outage into a rebuild of
    everything it holds; an anchor's disk-cap check and write are not atomic; an operator can
    point its anchor address at internal hosts; readers can inflate their own platform's relay
    traffic count; nodes self-report which versions they are ready for; a deleted segment cannot
    be stored again. Graceful draining, cold-tier `gc`, the hot tier on anchors and switching to
    another erasure code are not built.

Bookkeeping:

26. **The ledger takes the coordinator's word for some things.** It checks that a report is
    consistent with itself, but not the work each node is said to have done (a duplicated or
    inflated work record pays), nor which platform owns a space. Only one report per epoch can be
    booked, so a second coordinator is not supported. Independent groups of operators are taken
    as given. The rest, with what a fix needs, is in
    [`crates/ledger/REVIEW.md`](../../crates/ledger/REVIEW.md).

Devices and recovery:

27. **The recovery kit reads only closed segments and cannot write.** Changes not yet in a closed
    segment (up to 7 days of them) are not readable by a kit, because it cannot log in to a
    relay. It can export and start a new space, not continue the old one.
28. **The recovery kit needs the platform's help to restore from backup pieces.** The escrow
    releases the kit factor after 72 hours without the platform. But the coordinator serves
    pieces only under a grant the platform signs, the grant desk signs only for active devices,
    and the segment list is the platform's (limit 22). In the end-to-end test the platform gives
    the kit a grant by hand. So "recovery works without the platform after 72 hours" does not
    hold end to end yet. The command line's `recover` reads only a folder of pieces.
29. **The kit file plus the code open everything at once through the platform's gate,** unless
    the platform froze the space. Members now see this as a `recovery-used` warning, but cannot
    stop it. The 72-hour public wait applies only to the escrow path. Nobody can cancel an escrow
    announcement; members can only make a new kit and rekey, which protects future data, not
    history. The escrow is one service, who runs it is not decided, and its address comes from
    the platform's configuration, so a platform could point it at a service of its own.
30. **A stolen device that has not been frozen can be opened.** The prototype's device factor is
    a plain file, and the gate releases its factor to whoever holds it. Malware running as the
    user can read the same file and the local API token. Freezing stops it; the device factor
    belongs in the operating system's key store, which is not built.
31. **The platform's app is trusted.** A malicious update reads everything the app can, for
    customers who install it. No network rule can prevent that; release groups apply to node
    software, not to the platform's app.
32. **Lose every device and the recovery kit, lose the data.** Nobody else holds a key.
33. **Smaller device issues:** a snapshot already in use is trusted even if its signer is revoked
    later (it is rechecked only at restore); inbox items no key opens stay and warn on every
    sync; plaintext records in memory are dropped, not wiped; the local API token never changes;
    the gate's list of recoveries is public, so anyone can see which spaces used one; gate
    requests do not name the service they are for.
34. **Not built on the device:** LAN sync, automatic snapshots, tracking when a change is held by
    2 of 3 relays, the clock-skew warning, and the "only the newest schema may snapshot" rule.
    The device rebuilds its whole state from its log at every unlock, which is slow for large
    spaces.

The hotel example:

35. **The example has no sign-in.** Whoever reaches the platform first can claim a property,
    and the gate's enrolment token is handed out just as freely. Anyone who can reach the platform can read any
    property's availability and room status, report false room status or take rooms with fake
    walk-ins. The front desk page has no sign-in either; it listens only on `127.0.0.1`, so any
    program on that PC can read the bookings. Guest details pass through the platform's memory
    while one booking is handled and are dropped, not wiped.

Durability, law and status:

36. **Durability depends on churn nobody has measured:** how often customers' PCs disappear for
    good. Until it is measured, a sealed safety copy in ordinary cloud storage is part of the
    design. One platform and one operator cannot meet the spread rule. See
    [DURABILITY.md](DURABILITY.md).
37. **A deletion receipt is a promise.** Nobody can prove a stranger's disk is wiped; leftover
    pieces are useless because the key is gone.
38. **Legal questions are unreviewed.** Whether storing other customers' sealed pieces on a
    customer's PC makes that customer a processor of others' data (for example under the GDPR)
    has not been reviewed by counsel. Residency is per segment at submit time; there is no
    per-space policy and no location check of light nodes.
39. **Not audited.** A research prototype, version 1 of every format, with no outside review.

## Reporting a vulnerability

Report privately, as described in the repository's [`SECURITY.md`](../../SECURITY.md). Do not
open a public issue. The network crates are in scope: `crates/space`, `crates/pieces`,
`crates/relay`, `crates/node`, `crates/coordinator`, `crates/device`, `crates/ledger`,
`crates/sim`, `crates/devnet` and `crates/demo-pms`. A failing test, or a change to one of the
tests above that shows a guarantee does not hold, is the most useful report. New ways to make a
known limit worse are in scope.
