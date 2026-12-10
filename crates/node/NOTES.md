# haystash-node: build notes

Choices I made where the design was silent, and what is simplified. Written overnight with no one to ask.

## Choices

- **Storage.** Pieces are plain files, `pieces/{blind_b64}.{index}`. `index.sqlite` holds the piece roots, sizes and traffic per day. SQLite runs in WAL mode with `synchronous=NORMAL`; with an fsync per commit it was far too slow.
- **Root check on store.** A piece is stored only when its bytes match the root in the coordinator-signed `store-order`, and only when the order names this node. Anything else is refused (400).
- **Missing or damaged piece under audit.** The node still signs an answer from whatever it has on disk (empty for a missing piece). That answer fails `verify_answer`, so the fault is provable.
  - A piece the node was never asked to store returns `NotFound`. The coordinator treats that as a refusal, not a proof.
- **Deletion.** The node deletes only on a coordinator `delete-order` that carries the member's signed `delete`/`gc` claim. It checks two things: the claim is signed by the key named in the order, and the claim lists the piece.
  - The node cannot check that this key really belongs to the space. It relies on the coordinator, which checked the member key against the manifest.
  - The node returns a `pieces::deletion::sign_receipt` receipt.
- **Coordinator key.** A light node trusts the coordinator key on first use unless a pinned key is passed. An anchor learns it at registration.
- **Release slot.** The slot comes from the node id (`registry::release_slot`, 15 slots). `may_upgrade` reads the rollout sent with each poll's `Work`.
  - The node only reports its readiness to upgrade (`ready_versions`). It does not upgrade itself; that is the packaging's job.
- **Light mode has no listening socket by construction.** The light code path never binds. There is no OS-level check.
- **Traffic cap.** Store and serve bytes are counted per UTC day, against the injected clock.

## Simplified or missing

- Signed requests (security review, 10 December): each names its recipient (`to`), carries a random nonce, and is accepted only within 5 minutes of the server's clock and only once (`auth::ReplayGuard`). The anchor's store, audit and delete routes need such a request from the coordinator. See `crates/coordinator/SECURITY-REVIEW.md`.
- A node answers an audit only if the challenge names the root and size it was ordered to store; otherwise it refuses (no evidence).
- A `gc` delete order is followed only for segments the member's `gc` claim names. A whole-space `delete` cannot be checked by the node.
- The ISP comes from configuration, not from the observed IP address.
- No graceful drain: a node that wants to leave just goes dark and is repaired around.
- There is no peer-checker role. The coordinator is the only auditor.
- `main.rs` compiles but has never been run. The tests drive the library directly.
