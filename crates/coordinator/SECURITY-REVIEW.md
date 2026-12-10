# Security review: pieces, node, coordinator

Independent review of `crates/pieces`, `crates/node` and `crates/coordinator`, done on the night
of 10 December 2026 against the decision sheet (D0, D3) and design 01 §5, §7 and §9. Nobody
could be asked; decisions are written down here. Prototype code, local only.

Roles considered as attackers: a storage node, a platform, another customer's device, a
network attacker, a compromised coordinator.

## Fixed tonight

Each fix has a test that fails without it (`crates/coordinator/tests/attacks.rs`,
`crates/node/tests/anchor_auth.rs`, `crates/pieces/tests/guarantees.rs`, unit tests in
`crates/node/src/{auth,core}.rs`).

| # | Severity | Attack | Fix |
|---|---|---|---|
| F1 | high | Signed requests had no freshness, no nonce and no recipient. A captured request could be resent for ever: replaying a light node's poll kept a dead node "seen", replaying `set_rollout` rolled a release back, a request signed for one coordinator worked on any other. | The signed claim now covers `to` (coordinator key id, or anchor node id) and a random `nonce`. Servers accept it only within 5 minutes of their own (injected) clock and only once per `(signer, nonce)` (`auth::ReplayGuard`, bounded; full = refuse). Done on the coordinator and on anchors. |
| F2 | high | The anchor's `POST /v1/pieces`, `/v1/audit`, `/v1/delete` took any caller. A captured store order (coordinator-signed, never expiring) could be resent after the piece was deleted, putting deleted data back and making the deletion receipt false. | Those routes need a coordinator-signed request addressed to that node, fresh and unused (`AnchorClient::with_auth`). |
| F3 | high | `/v1/node/register` was unsigned and the anchor `url` is covered by no signature. Anyone holding a node's record and vouch (both are sent in the clear to the coordinator and are not secret) could re-register it with their own address and receive its orders and its readers. | Registration must be signed by the node's own key. The URL must be plain `http(s)://`, at most 512 characters. |
| F4 | high | The public `GET /v1/segments/{blind}/status` returned the segment id, the platform and the billing id to anyone with a blind id. A holder could then compute the padding keystream of a small segment's data pieces (it is derived from the segment hash), keep nothing and still pass audits, and could link its blind ids to a customer. | The public status leaves out the segment id (all zero), platform and billing id. The submit reply and `locate` (signed, reader-checked) still carry them. |
| F5 | high | Fault evidence could be forged against an honest node by a compromised coordinator: a node checks stored bytes only against the root in its store order, so the coordinator could store other bytes under a blind id and later present the node's honest, signed audit answer as a "wrong answer" against the manifest's root (slashable). | A `Challenge` now names the piece root and size, and its id covers them. A node answers only challenges for the root it was ordered to hold; `verify_answer` refuses (not evidence) an answer whose challenge root differs from the verifier's. |
| F6 | high | A node could drop all its pieces, keep polling (or answering status pings) and refuse every audit. Refusals were only "timeouts", pieces stayed "offline" (healthy), were paid for, were never repaired, and the node was never lost, because polls reset its loss timer. | A node that holds pieces and has left every audit unanswered for its loss timeout (7 days light, 24 hours anchor) is declared lost, whatever its polls say. A passed audit resets the clock. |
| F7 | medium | A coordinator outage longer than the anchor loss timeout (24 h) marked every anchor lost for good on restart, because anchors were only pinged after losses were declared. An attacker able to keep the coordinator down for a day could trigger a network-wide rebuild. | Anchors are pinged before losses are declared. (Light nodes: see O9.) |
| F8 | medium | A member could submit with any erasure code. 1-of-256 makes the coordinator cut and write 256 copies of the whole segment (memory and disk blow-up); segments up to the 32 MB body limit were accepted. | Only the 10-of-30 code (D3) and segments up to 8 MiB are accepted, checked before any cutting. |
| F9 | medium | A `gc` delete order was followed for any blind ids, as long as some member-signed `gc` claim was attached; a buggy or compromised coordinator could reuse one member's `gc` to delete other segments. | For `gc`, a node deletes only blind ids that are `blind_id(s)` of a segment `s` the claim names. |
| F10 | medium | Offered capacity is each node's own number. Light nodes claiming near `u64::MAX` made the weekly price round overflow and panic, failing every tick. | Capacities are summed with saturation. |
| F11 | low | A node's status report (version, ready versions) was stored as sent, up to the 32 MB body limit, on every poll and ping. | Version at most 64 bytes, at most 16 ready versions; larger reports are refused, and a ping reply naming another node is ignored. |

## Not fixed: design questions and work for later

| # | Severity | Attack | What a fix needs |
|---|---|---|---|
| O1 | high | A whole-space `delete` order carries the member's `delete{space}` claim, which names only the space. A node cannot check that the blind ids it is told to delete belong to that space, so a compromised coordinator can attach any old `delete` claim to a delete order for any segment. (Within D0: it can only lose data, which a coordinator can do anyway, but design 01 §7.3 says nodes never delete on a coordinator's word alone.) | The member's `delete` claim should list the blind ids (or a Merkle root over them) it covers, so nodes can check. Owned by the space crate's claim format. |
| O2 | medium | Delete orders send the member's `delete`/`gc` claim to every holder. It contains the space id and the segment ids, so nodes learn which of their pieces belong to one space and the segment ids (D0 says cold nodes see blind ids and sizes only). Mostly after the fact, since the pieces are being deleted. | Same as O1: the claim given to nodes should carry blind ids, not space and segment ids. |
| O3 | medium | Anchors serve `GET /v1/pieces/{blind}/{index}` to anyone. A light node that dropped a piece can rebuild it on demand from 10 pieces fetched from anchors and pass its audit; the light traffic cap is enforced by the honest node's own code only. Design 01 §7.1 accepts rebuild-on-demand as an economic deterrent; open anchor reads make it cheaper. | Rate-limit reads per caller IP on anchors, or require a reader token from the coordinator; or accept and rely on the anchor 30-second deadline and repeated audits. |
| O4 | medium | The ISP (ASN) is self-declared by the node and the capacity is self-declared. A node can pick any ISP group, which weakens the ISP cap of the spread rule (the platform/operator cap still holds). | Derive ASN from the observed IP (design 01 §5.5); bound light capacity by the platform's declared cap. |
| O5 | medium | Billing grants never expire and cannot be revoked. A device removed from a space keeps submitting and reading (sealed bytes only) under the platform's bill until the platform stops paying. | Add an expiry or a revocation list per platform; check it on submit and read. |
| O6 | medium | Vouches never expire and cannot be revoked; a platform cannot withdraw one node short of the admin "group lost" route. | Vouch expiry or a per-group revocation list in the registry. |
| O7 | medium | Settlement records (`/v1/settlements/{e}`) are public and list usage per `platform/billing_id`, so anyone can see each customer's volume. | Publish only the commitment and per-party proofs; keep inputs for the recount auditor. |
| O8 | medium | Beacon: the coordinator signs it deterministically over the list root, so it cannot re-sign to grind, but it can still grind by choosing which registrations to admit or delay (noted by the builder). | A public randomness beacon or settlement-chain randomness (design 01 §5.4, Phase 4). |
| O9 | medium | A coordinator outage longer than the light loss timeout (7 days) still marks light nodes lost on restart (they cannot reach it while it is down). | Credit coordinator downtime: record when the coordinator last ran and do not count the gap. |
| O10 | low | A light node first trusts the coordinator key it is shown (trust on first use) unless one is pinned. | Ship the coordinator key with the app. |
| O11 | low | Anchor disk-cap check and write are not atomic: two concurrent stores near the cap can both pass. | One lock around check and write. |
| O12 | low | The anchor URL is chosen by the node (now signed by it) and the coordinator calls it: an operator could point it at internal addresses (SSRF with fixed JSON bodies). | Resolve and refuse private and loopback addresses in production builds. |
| O13 | low | Readers authorised for a segment (member, platform, granted key) can call `/v1/relay` repeatedly; each cached hit is metered to the space's relay usage and credited to the coordinator. A member can inflate its own platform's bill. | Count relay traffic per piece once per reader per epoch. |
| O14 | low | Node version signals (`ready_versions`) are self-reported; a node can signal readiness for any version, which feeds governance activation counts. | Stake-weight or attest the signal (D9 says stake-weighted). |
| O15 | low | A segment that was deleted cannot be stored again: a re-submit of the same bytes returns the old, deleted record. | Refuse with a clear error, or allow a new placement. |

## Checked and found sound

- Every piece is checked against its root on store (node), on relay and repair (coordinator),
  and on restore (client); the rebuilt segment is checked against the member-signed hash; a
  repair recut keeps the member-signed roots, so it cannot substitute content.
- A manifest cannot be replaced for the same blind id (segment id = segment hash, unique).
- Submit, locate, relay and delete check that the grant names the same platform, space and
  member key; a grant for one space does not open another.
- Deletion receipts are node-signed and bound to the request hash.
- Admin routes verify against the admin key only; a node or member key gets 401.
- File names for pieces are `base64url(blind id).index`, never caller strings; all SQL is
  parameterised (column lists are constants).
- Audit challenges come from a beacon published after registration closes; a wrong answer is
  provable only when node-signed, silence never is.
