# Haystash: design and security argument

This document is the specification. The code implements exactly what is written here, and
each security property is derived from a short list of assumptions, the way 1 + 1 = 2.
If a property does not follow from these rules, it is not claimed.

## 1. Assumptions (the axioms)

| # | Assumption |
|---|---|
| A1 | AES-256-GCM is a secure authenticated cipher: without the key, ciphertext reveals nothing beyond its length, and cannot be forged or altered undetectably. |
| A2 | Ed25519 **or** ML-DSA-65 (FIPS 204) is unforgeable. A hybrid signature counts only if **both** halves verify, so forging one requires breaking both. |
| A3 | X25519 **or** ML-KEM-768 (FIPS 203) is secure. The sealing key is derived from **both** shared secrets, so opening a sealed box requires breaking both. |
| A4 | SHA-256 is collision-resistant, and HKDF-SHA256 / Argon2id behave as pseudo-random functions. |
| A5 | Secrets come from the OS random generator and stay on the device that made them, unless this document says they leave, and then only in the forms it lists. |
| A6 | Of the nodes that hold a stream, or that witness a key log, a majority are honest. This assumption is used only for availability and anti-equivocation, never for confidentiality. |

A2 and A3 are what make the system post-quantum: a large quantum computer breaks Ed25519 and
X25519, but not ML-DSA and ML-KEM, and AES-256 and SHA-256 keep a 128-bit margin.

## 2. Mechanisms (the only moving parts)

**Six primitives:** `random`, `hash`, `kdf`, `aead`, `sign`/`verify` (hybrid), `seal`/`open` (hybrid).
Nothing else touches key material. Implementations:
- AES-256-GCM, HKDF and HMAC from RustCrypto
- Ed25519 and X25519 from dalek
- ML-DSA-65 and ML-KEM-768 from [libcrux](https://github.com/cryspen/libcrux) (Cryspen), a
  library developed with formal verification tooling. See its documentation for exactly which
  properties are verified for each algorithm.

All of them live in `core::crypto` and nowhere else.

**M1 Claim.** The single signed object:
`Claim { kind, body: bytes, signer: public key, sig }`, with
`sig = sign(signer, "haystash-claim:v3" ‖ kind ‖ body)`. Every signed thing in the system is a claim:
op, receipt, statement, shard, tree head, cosignature, unlock proof, device proof, approval,
directory entry and access-log head. There is one `verify`, and the body is **parsed only after it
verifies and only as the type registered for its kind** ("verify, then parse"). The
signature covers exactly the bytes that get parsed, so there is no canonicalization step to
get wrong. `id(claim) = hash(claim)`.

**M2 Stream.** A stream secret `s` gives a content key `K = kdf(s, "content")`, a signing key
`W = kdf(s, "sign")`, and `stream id = hash(public(W))`. An op is a claim of kind `op`,
signed by `W`, whose body carries `aead(K, payload, aad = stream ‖ version ‖ kind)`.
- **Rule N (nodes):** store an op if and only if the claim verifies and `hash(signer) = stream`.
- **Rule R (readers):** apply an op if and only if the claim verifies, `hash(signer) = stream`, and the AEAD opens.

**M3 Custody.** A user's root `r` is random, and everything the user can read derives from it.
`r` exists outside a device only as `aead(kdf(a ‖ b), r)` for these factor pairs:

| Wrap | Factor a | Held by | Factor b | Held by |
|---|---|---|---|---|
| device | device secret | the device | gate secret | the platform's Key Gate |
| recovery | recovery code | the user | gate recovery secret | the Key Gate |
| escape | recovery code | the user | Argon2id(password) | the user (the platform sees the password at sign-in) |

**M4 Export rule.** A stream secret leaves a device only as `seal(member public key, s)`, or
inside another stream's AEAD (child keys in a workspace index, entries in the user's keyring).
In Rust this is enforced by the type system: `Secret` has no serializer, and only `seal`,
`wrap` and `aead` accept it.

**M5 Membership change = new secret.** Removing a member creates `s'`, copies the state
under `s'`, and sends `s'` to the remaining members only, sealed. Only one admin rotates at a
time: the platform grants a short claim to the first admin who asks, because two concurrent
rotations would split the key epoch. A member's write can reach the old stream after the copy
was taken. Once that member's device holds `s'`, it re-applies **its own** such writes under
`s'` (`DocStore::own_writes_missing_from`), so no acknowledged write is stranded. It never
carries anyone else's writes, so a removed member, who still holds `s`, can't get data into
`s'` through someone else.

**M6 Quorum.** The node registry is static configuration (node ids are fixed before any node
starts, never discovered at runtime). In Phase 3 it is an on-chain
registry with a randomness beacon. A stream's node set `P` is computed from the stream id
and the registry. A write is durable when `q = ⌊|P|/2⌋ + 1` nodes of `P` return receipts; the
client returns at that moment and the rest of `P` receives the op by gossip. Readers ask every
reachable node in `P`. Latency is therefore one round trip to the `q`-th closest node of `P`,
which is why a deployment keeps each stream's `P` within one region (see "Regions and latency"
in `OPERATORS.md`).

**M7 Key transparency.** Directory claims are appended to a Merkle log. Its tree head is
a claim signed by the gate. A witness cosigns a tree head only if it is a consistent extension
of the last head it cosigned. Clients accept a key only with an inclusion proof, plus
cosignatures from a majority of witnesses on heads consistent with the one they were shown.

**M8 Evidence.** A node commits writes in batches and signs one receipt per batch: the Merkle
root over `leaf(stream, ops)` for every write in the batch. Each writer gets the signed root and
an inclusion path for its own leaf, so a receipt proof binds N to "I stored these ops of this
stream" exactly as an individual signature would (by collision resistance, A2). A receipt
from node N for op X, plus a later statement from N that X is absent (with no valid snapshot
claim covering X), is a fault proof.

## 3. Properties and why they hold

**P1 Confidentiality.** *No one without `s` learns anything about a stream's contents:
not nodes, not the platform, not the network.*
Outside the devices of key holders, `s` appears only in the forms allowed by M3 and M4 (A5).
Each of those requires a key the outsider lacks:
- `aead(K, …)` without `K` reveals nothing (A1).
- `seal(pk, s)` without the matching private key reveals nothing (A3).
- `aead(kdf(a ‖ b), r)` without both factors reveals nothing (A4, A1).

Every outsider lacks at least one of these keys, so it learns only ciphertext lengths, which
are padded to fixed buckets. ∎

**P2 Integrity.** *No one without the stream key can add, change, replace or delete a stream's
data.*
Nodes (Rule N) and readers (Rule R) act only on claims signed by `W`. Producing one requires
`W` or a forgery (A2). Replacing ciphertext changes `hash(claim)` and breaks both the AEAD
associated data and the signature (A1, A4). Deletion happens only through a snapshot claim,
which is also signed by `W`. ∎

**P3 No single party can unlock a user.** Each wrap in M3 needs two factors held by different
parties:
- The Key Gate holds `b` for the device and recovery wraps, and can learn the password, but
  never holds a device secret or a recovery code.
- A stolen device holds a device secret, but not the gate secret.
- A stolen recovery code lacks both the gate secret and the password.

So every single party lacks at least one factor of every wrap (A4, A1). ∎

**P4 The platform controls access without having it.** A device unlocks only if the gate
releases `b` after its policy checks. Revoking a device deletes its `b`, so that device's wrap
can never be opened again (A1). The only path that bypasses the gate is the escape wrap, which
needs two user-held factors. That is deliberate (§4), and the platform can disable it by policy. ∎

**P5 Removed members lose access to new data.** After M5, `s'` exists only inside seals
addressed to the remaining members (M4). Reading new data requires `s'`, and therefore
breaking A3. ∎ (What a member already decrypted cannot be taken back. Nothing can do that.)

**P6 A platform cannot show different people different keys for the same user without being
caught.**
Suppose users U and V accept different keys for X. Then they accepted tree heads `H_U` and
`H_V`, and neither is a consistent extension of the other: they disagree about X's entry,
and consistency proofs are binding (A4). Each acceptance needed cosignatures from a majority
of witnesses. Two majorities of the same set share at least one member (pigeonhole). That
witness cosigned both heads, which it does only for consistent extensions: a contradiction.
Under A6 at least one witness in the overlap is honest, so equivocation is either impossible
or recorded as a signed fork. ∎

**P7 Acknowledged writes survive.** (With `|P| = 3`, `q = 2`: each stream keeps working
through the loss of any one of its three nodes. Erasure-coded archives with `k = 3, m = 2`
survive any two of their five.) A durable write has receipts from `q` nodes of `P`. A reader
that hears from `q` nodes of `P` overlaps those `q` holders in at least one node, because
`q + q > |P|`. Gossip spreads every op to all of `P`, and a node cannot discard an op without
creating evidence (P8). ∎

**P8 Honest nodes cannot be framed.** A fault proof contains two claims that must verify under
the accused node's key. Fabricating them requires forging that node's signature (A2). ∎

**P9 Post-quantum.** Every asymmetric step is hybrid (A2, A3), and every symmetric step uses
256-bit keys or SHA-256 (A1, A4). ∎

## 4. Deliberate trade-offs

- **Escape hatch:** recovery code plus password opens the data without the platform. Users
  are never locked out of their own data. The cost is that the platform cannot block someone
  who holds both of those factors. The platform can switch it off by policy.
- **Revocation can't reach the past.** What a member already decrypted cannot be erased.
- **Writing to a stream with the key is writing as the stream.** All members of a stream can
  write to it. Authorship inside the ciphertext is a separate hybrid signature by the user,
  checked by readers (Rule R′).

## 5. Outside the axioms (stated, not hidden)

- **Endpoints.** Malware on a user's device sees what the user sees. In the browser, scripts
  running in the page can read WebAssembly memory. Keys never pass through the app's own
  JavaScript, but a cross-site-scripting attack inside the page is still an endpoint compromise.
- **Client code.** The platform ships the app. Reproducible builds and a pinned, isolated key
  frame are the mitigation; until then this remains a trust point.
- **Metadata:**
  - Nodes see stream ids, sizes (padded to buckets) and timing.
  - The platform sees who belongs to which workspace.
  - Version tags are per stream, so a node cannot link one device's writes across streams.
- **Availability** needs A6 and the network. Nothing can force an unreachable node to answer.
  Not answering is not provable, so it lowers reputation rather than slashing.
- **Side channels and implementation bugs.** The audited RustCrypto/dalek implementations are
  used, plus tests and fuzzing. An external audit is still needed.

## 6. Machine-checked

The custody, sharing, removal, integrity and device-approval parts of the protocol are modeled
in ProVerif ([`proofs/haystash.pv`](proofs/haystash.pv)). The attacker controls the whole network and
every node, plus either the platform's entire database (gate secrets, recovery secrets,
passwords, all wraps) or a stolen device. Results ([`proofs/RESULTS.txt`](proofs/RESULTS.txt)):

| Query | Result |
|---|---|
| Root secret vs. a fully compromised platform (P3) | proved |
| Root secret vs. a stolen device (P3) | proved |
| Stream content secrecy (P1) | proved |
| Readers accept only what a key holder wrote (P2) | proved |
| Removed member can't read data written after removal (P5) | proved |
| Device approval can't be hijacked by a relaying platform | proved |
| Sanity: the honest reader does accept the note | reachable (model is not vacuous) |

**Negative controls** ([`proofs/negative_controls.pv`](proofs/negative_controls.pv)) break the
design on purpose. ProVerif finds the attack in each case:
- both wrap factors given to the attacker
- device approval without the user comparing codes

Writing the model also forced a change: the approval code was 30 bits, short enough that a
relaying platform could generate keypairs until one matched. It is now **80 bits**
(`XXXX-XXXX-XXXX-XXXX`). The symbolic model treats hashes as ideal, so this is checked by
reasoning about the length, not by ProVerif.

P6 (key-log non-equivocation) is a quorum-intersection argument and P7 is a counting argument,
so they are exercised by tests rather than by ProVerif. Every property P1–P9 had a test of the
same name in `apps/casefile/tests/properties.rs`, run against the real system; that demo app and
its tests were removed in December 2026 and remain in the repository's history.

## 7. Where each rule lives

| Rule | Code (the only place it is decided) |
|---|---|
| M1 claim sign/verify | `core::claim::{Claim::sign, Claim::open}` |
| Rule N | `core::stream::check_op` (used by node, SDK and browser) |
| Rule R / R′ | `core::stream::Replica::ingest` |
| M3 wraps | `core::custody` |
| M4 export rule | `core::crypto::Secret` (no `Serialize`) |
| M6 placement / quorum | `core::placement` |
| M7 tree heads / consistency | `core::kt` |
| M8 evidence | `core::audit::{issue_receipts, ReceiptProof::verify, check_evidence}` |
| Gate release decision | `gate::custody::decide_unlock` |
| Device approval code | `core::custody::approval_code_matches` (80 bits) |
| One rotation at a time | `casefile` API `rotation/claim` |

There is one implementation of the client protocol (`crates/sdk`, Rust). Native apps call it
directly; browsers call the same code compiled to WebAssembly. The JavaScript does no
cryptography and makes no protocol decisions.
