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
| Sealing keys to a person or device (`box_seal`, `seal_secret`) | Hybrid X25519 + ML-KEM-1024 (FIPS 203, NIST level 5). The key is derived from both shared secrets, so an attacker must break both. |
| Signatures (ops, receipts, device proofs, manifests, key log) | Hybrid Ed25519 + ML-DSA-87 (FIPS 204, NIST level 5). A signature counts only if both halves verify. |
| Locked cells in the hosted database | Device cells: AES-256 under the user's key. Sealed cells: hybrid `box_seal`. Reads return ciphertext, and the device opens it. |
| TLS: haystash.com | Caddy 2.10+ from Caddy's own repository, which offers X25519MLKEM768 by default. The production server's setup installs it, and every deploy runs `scripts/pq-tls-check.py` after it. |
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
   token**. Treat passwords typed before then as recorded, which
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
- **Strength level: level 5 since 7 December 2026, without SHA-384.** Locked data moved from
  ML-KEM-768 and ML-DSA-65 (NIST level 3) to ML-KEM-1024 and ML-DSA-87 (level 5), the sizes the
  US government's CNSA 2.0 suite asks for. It was a clean break: keys, signatures and sealed
  boxes of the old sizes are refused, and nothing was migrated, because no real data existed.
  CNSA 2.0 also asks for SHA-384; Haystash keeps SHA-256, HMAC-SHA256 and HKDF-SHA256, which
  have no known quantum weakness. Switching them would change every derived key and log chain
  for a compliance label, so it waits until a customer needs it.
- **TLS stays at X25519MLKEM768.** That is the hybrid group browsers and Caddy offer; there is
  no widely supported level-5 TLS group yet. TLS protects traffic in transit, and locked data
  is end-to-end level 5 regardless.
- **Library certification.** libcrux 0.0.12 was built with formal-verification tooling but is
  not a FIPS 140-3 validated module, and it is what runs in the browser (WebAssembly). Today's
  FIPS-validated post-quantum libraries (such as AWS-LC) don't target the browser. TLS now runs
  on AWS-LC.

## December 2026: "AI broke RSA"

Checked on 7 December 2026 from public reporting. Nothing below changes the code.

**What happened.** On 28–29 November a post on X claimed an AI lab had broken RSA-2048. It named
no lab and gave no evidence. On 30 November Anthropic published four papers on lattice
mathematics, the math under ML-KEM and ML-DSA. One gives a quantum algorithm that is faster in
theory but, in Anthropic's words, "not practical for the parameter sets of ML-KEM and ML-DSA".
Trail of Bits, Cloudflare and the UK NCSC agree that nothing deployed is broken. On 2 December
the NSA, CISA and ONCD said AI companies had privately disclosed findings that affect "some
cryptography currently in use", without naming it, and that these "do not present an immediate
and widespread threat". They and eight large companies urged a faster move to post-quantum
cryptography. The largest RSA number factored in public is 896 bits, with AI help on GPUs.

**What it means for Haystash.**

- **RSA.** Locked data never uses RSA. The only RSA is the Keeper checking Google and Apple
  sign-in tokens, and the Keeper is off by default (see "Still open").
- **Hybrid was the right call.** Locked data needs X25519 *and* ML-KEM broken to open,
  and Ed25519 *and* ML-DSA broken to forge. The new lattice papers cast doubt on the
  post-quantum half in the long run; some read the NSA advisory as doubt about 256-bit curves,
  the classical half. Neither is broken, and an attacker would need both.
- **AES-256, HMAC, HKDF, Argon2.** Not affected by any of this.
- **What changes.** Two things are now more pressing than on 6 December:
  1. *Strength level.* The new lattice attack gets stronger as the ring degree grows. The
     standards keep the degree fixed and add rank for higher levels, so ML-KEM-1024 and
     ML-DSA-87 keep more margin. The NSA now asks vendors to move to CNSA 2.0 immediately,
     and its buying rule starts on 1 January 2027. **Done the same day:** Haystash moved to
     ML-KEM-1024 and ML-DSA-87 as a clean break, before any real data existed (see "Still
     open").
  2. *Swapping algorithms.* Being able to replace an algorithm without breaking stored data is
     now expected. Each locked cell starts with a format tag (`hs1`), so a stronger format can
     be added beside it and both read. Cells already written keep their old strength until
     their owner's device rewrites them, so an upgrade is a migration, not a setting.
- **Wording.** "Quantum-proof" claims more than any cryptographer would. "Post-quantum
  encrypted" or "quantum-resistant" says the same thing without promising the math can't move.

Sources: [Trail of Bits](https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/),
[CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities),
[industry statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography).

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
