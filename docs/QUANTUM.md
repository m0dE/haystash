# Is Haystash quantum-proof?

First assessed on 6 December 2026, against `main` at `d8aaaa7` and the live `haystash.com`.
Updated the same day, after the gaps below were closed in code.

## Short answer

**Yes for locked data, and yes in transit once this release is deployed.**

- Locked data (locked columns, streams, keys) is encrypted end to end with hybrid post-quantum
  cryptography.
- Every TLS connection Haystash serves or makes now offers and prefers the hybrid post-quantum
  key exchange X25519MLKEM768. haystash.com gets it with the next deploy, which upgrades Caddy
  and then probes the site. The deploy fails if the site doesn't offer it.

Some things are outside Haystash's control or are a deliberate choice. Those are listed under
"Still open" below.

## What is quantum-safe

| Part | Why it holds |
|---|---|
| Encryption of data | AES-256-GCM. A quantum computer only halves its strength, to 128 bits, which is still out of reach. |
| Sealing keys to a person or device (`box_seal`, `seal_secret`) | Hybrid X25519 + ML-KEM-768 (FIPS 203). The key is derived from both shared secrets, so an attacker must break both. |
| Signatures (ops, receipts, device proofs, manifests, key log) | Hybrid Ed25519 + ML-DSA-65 (FIPS 204). A signature counts only if both halves verify. |
| Locked cells in the hosted database | Device cells: AES-256 under the user's key. Sealed cells: hybrid `box_seal`. Reads return ciphertext, and the device opens it. |
| TLS: haystash.com | Caddy 2.10+ from Caddy's own repository, which offers X25519MLKEM768 by default. the production server scripts installs it, and the production server scripts runs `scripts/pq-tls-check.py` after it. |
| TLS: Haystash's own servers and clients | rustls with the `aws-lc-rs` provider and `prefer-post-quantum`, so X25519MLKEM768 comes first. This covers the node, TLS to Postgres, and every outgoing HTTPS client (gate, keeper, node, sdk, cloud, Stripe, Neon, SMTP). The `ring` TLS provider is gone, so nothing falls back to classical TLS without anyone noticing. Tests: `crates/node/tests/pq_tls.rs`, which runs a real handshake offering only X25519MLKEM768, and `postgres_tls_prefers_x25519mlkem768` in `crates/db/src/tls.rs`. |
| Key Gate secrets, integrity MACs, master keys | Symmetric: 256-bit keys, HMAC-SHA256, HKDF. |
| Passwords and recovery codes at rest | Argon2id / bcrypt. A quantum computer adds little against these. |
| Passkeys | The server never checks a passkey signature, which would be classical ECDSA. It uses only the passkey's PRF output, which is a symmetric secret. |
| Post-quantum private keys in memory | Wiped when the last copy of a key is dropped. This was added in this release; before it they were not wiped. |
| No old classical-only formats | The code has no X25519-only or Ed25519-only path. Nothing accepts a downgrade. |

## What changed, gap by gap

1. **HTTPS key exchange was classical.** Closed in code, as the table above shows. On the live
   site it closes at the next deploy. Until then, haystash.com refuses X25519MLKEM768: the probe
   gets a `handshake_failure` alert from it, and a HelloRetryRequest naming 0x11ec from
   cloudflare.com and google.com.
2. **Traffic sent before the fix.** Recorded traffic can't be protected after the fact. After
   the first deploy with post-quantum TLS, **rotate every project's service key and the admin
   token** (see the production server scripts). Treat passwords typed before then as recorded, which
   matters only if someone reuses them.
3. **The documents claimed more than was true.** `docs/db/SECURITY.md` limit 33 now says what is
   covered, and the homepage says plainly that only locked columns are end-to-end encrypted.
4. **Post-quantum private keys stayed in memory.** Closed: they are wiped on drop. The working
   copies the library makes on the stack during each operation are still not reached.

## Still open, and why

- **Columns you don't lock are not end-to-end encrypted.** They travel over post-quantum TLS,
  but the server can read them, as in any Postgres. That is the product's trade-off, not a
  quantum issue: lock the columns that need it.
- **Sign-in proofs from other companies.** The Keeper, which is off by default, trusts Google
  and Apple sign-in tokens (RS256/ES256). Website certificates (Let's Encrypt) and SSH host keys
  are also classical signatures. A quantum computer could forge these in real time, but nobody
  can record them now and break them later. Haystash can't change them; it depends on Google,
  Apple, browsers and certificate authorities moving to post-quantum signatures. Adopt those
  when they ship.
- **Strength level, waiting for the owner's decision.** ML-KEM-768 and ML-DSA-65 are NIST
  level 3, the level NIST recommends by default. The US government's CNSA 2.0 suite asks for
  ML-KEM-1024, ML-DSA-87 and SHA-384. Moving there changes key, signature and ciphertext sizes
  and every stored format, so existing data would need a versioned migration. It is a
  compliance label, not a known weakness.
- **Library certification.** libcrux 0.0.12 was built with formal-verification tooling but is
  not a FIPS 140-3 validated module, and it is what runs in the browser (WebAssembly). Today's
  FIPS-validated post-quantum libraries (such as AWS-LC) don't target the browser. TLS now runs
  on AWS-LC.

## How the live check works

`scripts/pq-tls-check.py <host>` sends a TLS 1.3 ClientHello that lists only X25519MLKEM768
(0x11ec) and no key share, which forces the server to answer:

- a server that supports the group replies with a HelloRetryRequest naming it (exit 0);
- a server that doesn't replies with a `handshake_failure` alert (exit 1).

Run with `python3 -I` on 6 December 2026, before the deploy:

| Server | X25519MLKEM768 |
|---|---|
| haystash.com | refused (alert 40) |
| cloudflare.com | offered |
| www.google.com | offered |
