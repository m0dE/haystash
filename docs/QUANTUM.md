# Is Haystash quantum-proof?

No. No product is: nobody can promise that the mathematics will not move. The accurate claim is
**post-quantum encrypted**. Every scheme that a quantum computer could break pairs a classical
algorithm with a post-quantum one, so an attacker has to break both.

Haystash is a research prototype. Nothing is deployed, and nobody outside the project has
audited it.

## Which algorithm protects what

All of it is in `haystash-core` ([`crates/core/src/crypto.rs`](../crates/core/src/crypto.rs)).
The other crates add no primitives.

| What | Algorithm | Where it is used |
|---|---|---|
| Data | AES-256-GCM | Every change a device writes and every blob, sealed under the epoch's content key |
| Sealing to a public key | X25519 + ML-KEM-1024 (FIPS 203) | Deliveries from senders, each epoch's secret sealed to each device and to the root, the answer to a new device. The key is derived from both shared secrets |
| Signatures | Ed25519 + ML-DSA-87 (FIPS 204) | Every entry in a log, every request to the store, every receipt from it. A signature counts only if both halves verify |
| Hashes and key derivation | SHA-256, HKDF-SHA256 | Entry ids, the chain, deriving an epoch's keys from its secret |

## What sealed data stolen today is worth later

The store holds sealed entries and sealed blobs. Someone could copy them today and keep them
until a large quantum computer exists. To read them, that person would need one of two things:

- **Break AES-256 directly.** The best known quantum attack halves its strength, to about 128
  bits. That is still out of reach.
- **Recover an epoch's secret.** It only travels sealed to devices and to the root, with
  X25519 + ML-KEM-1024. A quantum computer breaks X25519, but ML-KEM-1024 would still stand.
  The same holds for a delivery, which is sealed to the epoch's public key the same way.

Forging signatures is a live attack, not a stored one: it needs breaking Ed25519 and ML-DSA-87
at the time of the attack.

## Limits

- **The post-quantum algorithms are young.** ML-KEM and ML-DSA were standardised in 2024. That
  is why every scheme is doubled: if one half falls, the other still holds.
- **The library is not certified.** The post-quantum halves come from libcrux (Cryspen) 0.0.12.
  It is not a FIPS 140-3 validated module.
- **No outside audit.** Nobody outside the project has reviewed this code.
- **Transport.** The store serves plain HTTP and expects a TLS-terminating proxy in front of it
  (`deploy/caddy.sh` sets one up that offers the hybrid key exchange). The content is sealed
  either way, but plain HTTP does not hide the envelope (which key wrote, when, to which log).
  When the library connects to an `https://` address, it uses rustls with aws-lc-rs and offers
  and prefers the hybrid key exchange X25519MLKEM768
  ([`crates/core/src/tls.rs`](../crates/core/src/tls.rs)); `scripts/pq-tls-check.py` checks
  whether a server offers it.
- **Sizes and timing are visible** to the store. Data is padded to size buckets, so a length
  says little about the content, but not nothing.
- **None of this protects a compromised device or a malicious app update.** A device holds the
  log's keys and reads its customer's data, and so does malware on it. A malicious update to the
  platform's app can read what the app can.
