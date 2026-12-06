# Is Haystash quantum-proof?

Assessment of 6 December 2026. It covers the code on `main` at `d8aaaa7` and the live
`haystash.com`.

## Short answer

**Partly.** Locked data (locked columns, streams, keys) is protected against a future quantum
computer. **Everything else that travels to the server is not.** That traffic is protected only
by ordinary HTTPS, which today uses classical key exchange. An attacker can record it now and
decrypt it once a large quantum computer exists ("harvest now, decrypt later").

Closing the main gap is a configuration change, not a redesign (gap 1 below).

## What is already quantum-safe

| Part | Why it holds |
|---|---|
| Encryption of data | AES-256-GCM. A quantum computer only halves its strength, to 128 bits, which is still out of reach. |
| Sealing keys to a person or device (`box_seal`, `seal_secret`) | Hybrid X25519 + ML-KEM-768 (FIPS 203). The key is derived from both shared secrets, so an attacker must break both. Checked in `crates/core/src/crypto.rs`. |
| Signatures (ops, receipts, device proofs, manifests, key log) | Hybrid Ed25519 + ML-DSA-65 (FIPS 204). A signature counts only if both halves verify. Checked in the same file. |
| Locked cells in the hosted database | Device cells: AES-256 under the user's key. Sealed cells: hybrid `box_seal`. Reads return ciphertext, and the device opens it. |
| Key Gate secrets, integrity MACs, master keys | Symmetric: 256-bit keys, HMAC-SHA256, HKDF. |
| Passwords and recovery codes at rest | Argon2id / bcrypt. A quantum computer adds little against these. |
| Passkeys | The server never checks a passkey signature (which would be classical ECDSA). It uses only the passkey's PRF output, which is a symmetric secret. |
| Browser storage | AES-256-GCM through WebCrypto. |
| No old classical-only formats | The code has no X25519-only or Ed25519-only path. Nothing accepts a downgrade. |

## Gaps, most important first

### 1. HTTPS key exchange is classical (main gap)

Live check on 6 December 2026: `haystash.com` refuses `X25519MLKEM768`, the hybrid
post-quantum TLS group, and accepts plain `X25519`. The same probe gets `X25519MLKEM768` from
cloudflare.com and google.com, so the probe works. The cause is the Debian `caddy` package that
the production server's setup installs. It is older than Caddy 2.10, the first version that
offers the hybrid group by default.

The servers' own TLS has the same gap: the node, the hosted database's TLS to Postgres and the
Casefile demo all use rustls with the `ring` provider, which has no ML-KEM group.

**What a recording of today's traffic would expose later:**

- **unlocked columns**, which is most of an app's data in the hosted database (for the pilot app,
  everything that isn't locked);
- **passwords** sent at sign-in;
- the **admin token** and **service key** if they are sent and not rotated afterwards. These
  last until someone rotates them. A session token expires, so it matters less;
- values written to a column while it is still being locked (Waiting cells), and emails;
- the Key Gate's half of a user's key. That half alone does not open locked data, because the
  device's half never crosses the network.

**Not exposed:** locked values and keys. Those are hybrid end to end, whatever TLS does.

**Fix (small):**

- `haystash.com`: install Caddy 2.10 or later from Caddy's own apt repository, not Debian's.
  It offers `X25519MLKEM768` by default, and browsers (Chrome, Firefox, Safari, Edge) already
  use it.
- Rust servers: switch rustls from the `ring` provider to `aws-lc-rs`, which offers
  `X25519MLKEM768` by default. This applies to `crates/node/src/lib.rs`, `crates/db/src/tls.rs`
  and the workspace `Cargo.toml` features. The cost is a C/CMake build dependency.
- Then run the probe above again and add it to the deploy checks.

### 2. Data written before the fix stays exposed

Recorded traffic cannot be protected after the fact. Once gap 1 is closed, rotate the service
keys and admin tokens. Treat passwords typed before the fix as recorded, which matters only if
someone reuses them.

### 3. The hosted database's security page doesn't mention quantum at all

`docs/THREAT_MODEL.md` §5.11 already describes gap 1 for the storage network. The hosted
database's `docs/db/SECURITY.md` does not, and the README says "post-quantum hybrid
cryptography" without saying it covers locked data only. A customer could fairly read it as "all
my data". This change adds a limit there (limit 33). Until gap 1 is closed, the README claim
should be narrowed to locked data.

### 4. Sign-in proofs that a quantum computer could forge (future, active attack)

These can't be recorded and broken later. They only matter once a quantum computer exists,
because the attacker would have to forge in real time.

- **The Keeper** (off by default) trusts Google and Apple sign-in tokens, which are signed with
  RS256 or ES256. Someone who can forge those can open the accounts that have a Keeper copy.
  Haystash can't fix this alone, because it depends on Google and Apple moving.
- **Website certificates** (Let's Encrypt, ECDSA/RSA) and the deploy SSH key (Ed25519) have the
  same problem across the whole web. The SSH key *exchange* is already post-quantum in current
  OpenSSH.

Nothing to do now. Watch for post-quantum certificates and sign-in tokens, and adopt them when
browsers and providers support them.

### 5. Compliance labels, not security holes

- **Strength level.** ML-KEM-768 and ML-DSA-65 are NIST level 3, which is fine for most uses.
  The US government's CNSA 2.0 suite requires ML-KEM-1024 and ML-DSA-87 (level 5), and SHA-384.
  A customer that asks for CNSA 2.0 would fail this check. The primitives sit in one file, so
  switching is contained, but it changes key and signature sizes and every stored format.
- **Library maturity.** libcrux 0.0.12 is pre-1.0, and it is not a FIPS 140-3 validated
  module. It was built with formal-verification tooling, but "FIPS validated" can't be claimed.
- **Memory hygiene.** The ML-KEM and ML-DSA private keys are not wiped from memory after use,
  because libcrux has no way to do it. This is already listed in `docs/db/SECURITY.md`.

## Suggested order

1. Caddy 2.10+ on `haystash.com`, then confirm with the probe. *(hours)*
2. rustls → `aws-lc-rs` in node and db. *(a day, mostly build and CI)*
3. Rotate the service key and admin token, and narrow the README claim until 1 and 2 ship.
4. Later, and only if a customer asks: a CNSA 2.0 parameter set, and a FIPS-validated PQ library.

## How the live check was done

The probe sends a TLS 1.3 ClientHello that lists a single group and no key share, which forces
the server to answer. A server that supports the group replies with a HelloRetryRequest that
names it. One that doesn't replies with a `handshake_failure` alert.

| Server | `X25519MLKEM768` (0x11ec) | `X25519` (0x001d) |
|---|---|---|
| haystash.com | alert 40, not offered | offered |
| cloudflare.com | offered | — |
| www.google.com | offered | — |
