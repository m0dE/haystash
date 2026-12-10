# Is Haystash quantum-proof?

No. No product is: nobody can promise that the mathematics will not move. The accurate claim is
**post-quantum encrypted**. Every scheme that a quantum computer could break pairs a classical
algorithm with a post-quantum one, so an attacker has to break both.

Haystash is a research prototype. It runs as a local test network on one machine, nothing is
deployed, and nobody outside the project has audited it.

## Which algorithm protects what

All of it is in `haystash-core` ([`crates/core/src/crypto.rs`](../crates/core/src/crypto.rs)).
The network crates add no primitives.

| What | Algorithm | Where it is used |
|---|---|---|
| Data | AES-256-GCM | Every change and every segment, sealed under the space's content key; each device's local copy on its own disk; keys wrapped under two factors |
| Sealing to a public key | X25519 + ML-KEM-1024 (FIPS 203) | Space secrets sent to member devices, inbox deliveries from senders, the gate's answer when a device unlocks. The key is derived from both shared secrets |
| Signatures | Ed25519 + ML-DSA-87 (FIPS 204) | Every signed object: changes, member-list entries, inbox deliveries, segment manifests and the rest. A signature counts only if both halves verify |
| Hashes and key derivation | SHA-256, HMAC-SHA256, HKDF-SHA256 | Ids, Merkle roots, proofs of storage, deriving keys |

**Archived changes** keep only the classical (Ed25519) half of their signature, to save space.
They are accepted only if their hash is in a segment manifest that carries a full hybrid
signature, and the device checks both ([`crates/device/src/archive.rs`](../crates/device/src/archive.rs),
[`crates/space/src/segment.rs`](../crates/space/src/segment.rs)). So forging an archived change
still means forging ML-DSA-87.

## What sealed data stolen today is worth later

Relays and storage nodes hold sealed changes, sealed segments and pieces of segments. Someone
could copy them today and keep them until a large quantum computer exists. To read them, that
person would need one of two things:

- **Break AES-256 directly.** The best known quantum attack halves its strength, to about 128
  bits. That is still out of reach.
- **Recover the space's key.** The space secret only travels sealed to member devices, with
  X25519 + ML-KEM-1024. A quantum computer breaks X25519, but ML-KEM-1024 would still stand.

Forging signatures is a live attack, not a stored one: it needs breaking Ed25519 and ML-DSA-87
at the time of the attack.

## Limits

- **The post-quantum algorithms are young.** ML-KEM and ML-DSA were standardised in 2024. That
  is why every scheme is doubled: if one half falls, the other still holds.
- **The library is not certified.** The post-quantum halves come from libcrux (Cryspen) 0.0.12.
  It is not a FIPS 140-3 validated module.
- **No outside audit.** Nobody outside the project has reviewed this code.
- **Transport.** On the local test network every service talks plain HTTP on `127.0.0.1`. The
  services do not serve TLS themselves. The content is sealed either way, but plain HTTP does
  not hide the envelope (which device wrote, when, to which space). When a client connects to an
  `https://` address, it uses rustls with aws-lc-rs and offers and prefers the hybrid key
  exchange X25519MLKEM768 ([`crates/core/src/tls.rs`](../crates/core/src/tls.rs));
  `scripts/pq-tls-check.py` checks whether a server offers it.
- **Sizes and timing are visible** to relays and storage nodes. Data is padded to size buckets,
  so a length says little about the content, but not nothing.
- **None of this protects a compromised device or a malicious app update.** A device holds the
  space key and reads its customer's data, and so does malware on it. A malicious update to the
  platform's app can read what the app can.
