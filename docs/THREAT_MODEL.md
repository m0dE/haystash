# Haystash threat model

*Status: draft for the 0.x line. Not independently audited (see [`SECURITY.md`](../SECURITY.md)).
The specification and the security argument (assumptions A1–A6, properties P1–P9) are in
[`DESIGN.md`](DESIGN.md); the machine-checked protocol model is in [`proofs/`](proofs/). All
mechanisms described here are implemented. If the code and these documents disagree, treat it
as a bug and report it.*

The one-line goal: **an attacker who fully compromises the storage network or the platform's
servers gets ciphertext and metadata, not user data.** The rest of this document says exactly
how far that holds, and where it stops.

---

## 1. System overview

```
 user device                     platform backend                 Haystash nodes (N operators)
 ─────────────────────────       ─────────────────────────        ──────────────────────────
 user root key                   Key Gate: gate secrets (HSM),    signed ciphertext ops per
 device secret                   wrapped roots, policy, devices,  stream; verify → store →
 stream keys                     mailbox, grants, access log,     signed receipt; gossip;
 local plaintext                 key transparency log             witness key-log tree heads
```

| Component | Code | Role |
|---|---|---|
| Client SDK (native or WASM) | `crates/core`, `crates/sdk`, `crates/wasm` | All encryption, signing, merge and verification. The only place plaintext exists. |
| Haystash node | `crates/node` | Stores and relays signed ciphertext. Never holds key material. |
| Key Gate | `crates/gate` | The platform's share of every split key, plus policy, devices, recovery, mailbox, consent grants, access log and key transparency log. |
| Casefile | `apps/casefile` | Demo SaaS showing how a platform embeds the gate and SDK. |

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| **User content** (plaintext) | User devices only (and in memory while in use) | The thing being protected. |
| **User root key** | Device memory after unlock; at rest only as wrapped blobs | Derives the user's signing key, box key and keyring stream. |
| **Stream keys** | User keyring stream (encrypted); sealed copies in the gate mailbox | Each one decrypts and authorizes writes for one stream. |
| **Device secret** | Device storage, protected by a non-extractable WebCrypto key or passkey PRF in browsers, the OS keystore natively | One of two factors for daily unlock. |
| **Gate secrets** (per device, plus a recovery secret per user) | Gate database, encrypted under the gate master key (HSM/KMS in production) | The platform's factor. |
| **Recovery code** (160-bit) | Held by the user (written down) | Factor for recovery and for the escape hatch. |
| **User public keys** | Gate directory and key transparency log | Who you encrypt to. Substituting one means reading shared data. |
| **Integrity of history** | Ops on nodes, receipts on clients, access log at the gate | Detects dropped, forged, reordered or rewritten data and log entries. |
| **Availability** | Nodes (replicas), gate | Users must be able to reach their data. |
| **Metadata** | Nodes (stream ids, sizes, timing, IPs); platform (accounts, devices, memberships, logs) | Can reveal relationships and activity even without content. |

## 3. Security mechanisms (summary)

| Mechanism | What it gives |
|---|---|
| **Client-side AES-256-GCM** with AAD binding each ciphertext to its stream, version and kind | Confidentiality; ciphertext can't be moved between streams, versions or kinds without detection. |
| **Size padding** to fixed buckets (256 B, 1 KiB, 4 KiB, 16 KiB, 64 KiB, then 64 KiB multiples) | Lengths reveal a bucket, not an exact size. |
| **Self-certifying streams**: `stream id = H(stream public key)`; every op signed by the stream key; op id = hash of its contents | Nodes and clients can verify any op with no directory; only key holders can write. |
| **Author signatures inside the ciphertext** | Members can verify who wrote what; nodes learn nothing about authors. |
| **Signed, time-bounded, scoped read requests** | Nodes serve a stream only to holders of its key. |
| **Signed node receipts** and quorum writes | A write is durable once a quorum signs for it; the receipt is evidence if the node later denies it. |
| **Set-union gossip with re-verification** | Replication without consensus or trust between nodes; every replicated op is checked again. |
| **Hybrid post-quantum crypto**: X25519 + ML-KEM-768 for all key sealing; Ed25519 + ML-DSA-65 hybrid signatures for ops, receipts, identities and gate log heads | Breaking a seal or forging a signature requires breaking **both** the classical and the post-quantum scheme. |
| **Split-key custody**: root wrapped under `KEK(device secret ‖ gate secret)`; recovery wrap under `KEK(recovery code ‖ gate recovery secret)` | Neither the platform nor a device alone can unwrap the root. |
| **Escape hatch**: root wrapped under `KEK(recovery code ‖ Argon2id(password))`, stored on Haystash nodes | Users keep access if the platform disappears. A platform may disable it by policy. |
| **Key Gate policy and risk checks** | Password session, device signature with fresh timestamp, device and account status, rate limits, offline grace, lockout, recovery limits. |
| **Device approval** by an existing device (codes compared by the user) or by recovery | The platform cannot add a device to an account on its own. |
| **Hash-chained, signed access log** per user | Unlocks, devices, recoveries, grants and their use are recorded; clients verify the chain and signature. |
| **Consent grants** | Scoped, time-limited keys for a named platform service, created only by the user, logged on use. |
| **Member removal = key rotation** | Removed members can't read anything written after removal. |
| **Key transparency log**: Merkle tree of user public keys, signed tree heads, inclusion and consistency proofs; Haystash nodes act as witnesses that cosign tree heads | A platform can't show different keys to different users without being detected. |
| **Node accountability**: signed storage statements, random storage audits, reputation | Provable misbehavior produces cryptographic evidence; unprovable failures (downtime) affect reputation. |
| **TLS, per-IP rate limits and storage quotas** on nodes and the gate | Transport confidentiality and basic abuse resistance. |
| **Rendezvous-hash placement** of streams on nodes | Placement is a deterministic function of stream id and node id, not an operator's choice. |
| **Browser device-secret protection**: non-extractable WebCrypto key, passkey PRF where available | Script can use, but not copy out, the device secret's wrapping key. |

## 4. Trust boundaries

| # | Boundary | Crossing it | What is trusted across it |
|---|---|---|---|
| B1 | **Device ↔ everything else** | Only ciphertext, signatures, public keys and wrapped blobs leave the device | Nothing. Everything received is verified. |
| B2 | **Client ↔ Haystash node** | Signed ops, signed read requests, receipts, realtime pings (content-free) | Nodes are trusted only for availability; integrity and confidentiality are checked by the client. |
| B3 | **Node ↔ node** | Gossip of signed ops (cluster token on the replication feed); witness cosignatures | Nothing; peers re-verify every op. |
| B4 | **Client ↔ Key Gate** | Password, device signatures, gate secrets (released after policy checks), wrapped roots, sealed key shares, log heads, key log proofs | The gate is trusted to enforce policy and to release its share; it is **not** trusted with plaintext or with honest key distribution (key transparency checks that). |
| B5 | **Platform ↔ platform code shipped to the device** | The app and SDK that run on the device | **Trusted.** This is the main remaining trust assumption; see section 7. |
| B6 | **Gate ↔ HSM/KMS** | Gate master key operations | The HSM protects the master key at rest; the gate process can use it while running. |

---

## 5. Actors

Each actor lists what they get, what stops them, and the residual risk.

### 5.1 Curious node operator

Runs a node honestly but reads everything it can.

- **Gets:** ciphertext; stream ids; op ids and sizes (padded buckets); op version strings (hybrid
  logical clock timestamp plus a short writer tag); when and how often streams are written
  and read; which streams a client reads together; client IP addresses; signed read requests.
- **Stopped by:** client-side encryption (keys never reach nodes); opaque stream ids; author
  identity only inside ciphertext; padding; rendezvous placement (the operator doesn't choose
  which streams it holds).
- **Residual risk:** metadata analysis. Timing, size buckets and co-access patterns can
  suggest which streams belong together. **The writer tag in op versions is derived from the
  device id in the current SDK**, so a node can link one device's writes across streams, and
  anyone who also has the platform database can map them to accounts. Client IPs are visible
  until an Oblivious HTTP relay exists.

### 5.2 Malicious node operator

Modifies its node or its database arbitrarily.

- **Gets:** the same as 5.1, plus the ability to drop, withhold, delay, replay or corrupt what
  it stores, and to lie in responses.
- **Stopped by:**
  - Signatures and content-addressed op ids: forged or edited ops are rejected by clients and
    by other nodes. Replays are harmless (set union is idempotent).
  - AAD binding: ciphertext swapped between streams, versions or kinds fails to decrypt.
  - Quorum writes: a write is not durable until a quorum of nodes signs receipts; the device
    keeps it in its outbox until then.
  - Multi-node reads and gossip: other replicas fill in what one node withholds.
  - Accountability: a signed receipt for an op plus the same node's signed statement that it
    doesn't have that op is cryptographic evidence of misbehavior. Random storage audits
    catch nodes that stop storing.
- **Residual risk:** a node can be **slow or down**, and that is not provable (node or
  network?). It is handled by reputation and fewer assignments, not penalties. If every node
  holding a stream colludes, they can withhold it (but not read or forge it). Until Phase 3
  there is no bond to lose, so evidence leads to removal from the operator set, not slashing.
  Node ids are chosen by operators today, so an operator who already knows a target stream id
  could grind node keys to rank high for it in rendezvous placement; this gains only
  ciphertext and the ability to withhold one replica. Verifiable, registry-assigned placement
  is planned for Phase 3.

### 5.3 Malicious peer node

Another node that gossips with this one.

- **Gets:** whatever the replication feed serves (ciphertext ops), if it has the cluster token.
- **Stopped by:** every op received through gossip is re-verified against its stream key before
  it is stored; invalid ops are dropped. The cluster token keeps strangers off the bulk feed.
  Rate limits and storage quotas bound how much a peer can push. Witness cosignatures are only
  given for tree heads consistent with what the witness has already seen.
- **Residual risk:** a peer holding the cluster token can download all ciphertext its peer
  holds (metadata exposure, see 5.1). It can waste bandwidth and CPU within the configured
  limits. The cluster token is a shared secret; rotate it when an operator leaves.

### 5.4 Network attacker

Can observe, block, delay or modify traffic between any parties.

- **Gets:** without TLS, everything a curious node sees, plus read requests it could replay. With
  TLS, endpoints, timing and volumes.
- **Stopped by:** TLS on nodes and the gate; end-to-end encryption and signatures regardless of
  TLS (a modified op or receipt fails verification); read requests are signed, scoped to one
  stream and action, and valid for a short window; unlock requests carry a fresh, signed
  timestamp.
- **Residual risk:** traffic analysis and denial of service. Within the read-request window,
  a captured request (only possible without TLS) can be replayed to fetch the same ciphertext.

### 5.5 Compromised platform database

An outside attacker dumps the gate database (classic breach).

- **Gets:** accounts and emails, password hashes (Argon2), device lists, workspace membership,
  access logs and security events, **wrapped** roots, gate secrets **encrypted under the master
  key**, sealed key shares in the mailbox, consent grant records, public keys.
- **Stopped by:** wrapped roots need the device secret or the recovery code; gate secrets are
  encrypted under a master key held in an HSM/KMS; mailbox entries are sealed to user public
  keys; the database contains no content keys in the clear.
- **Residual risk:** all platform-side metadata is exposed (who uses the service, who is in
  which workspace, when they unlocked). Password hashes can be attacked offline, but a
  password alone never decrypts anything. If the attacker also obtains the master key, they
  still need each user's device secret or recovery code.

### 5.6 Malicious platform insider

An administrator or engineer with access to the running gate and its HSM.

- **Gets:** everything in 5.5, the ability to decrypt gate secrets through the HSM, and the
  platform's admin powers: suspend, sign out, revoke devices, delete accounts (crypto-shred),
  change policy, invite users, view consented data through support grants the user created.
- **Stopped by:**
  - Split key: gate secrets plus wrapped roots are not enough; the device secret or the
    recovery code is also required.
  - Device approval: a new device must be approved by an existing device (the user compares
    codes) or enrolled with the recovery code, so the platform can't add its own device.
  - Consent grants are created on the user's device; the platform cannot mint one.
  - The access log is hash-chained and signed; clients remember the head they last saw and
    detect rewritten or removed entries.
  - Key transparency (5.7) prevents quietly substituting a user's public key.
- **Residual risk:** denial of service against its own users (lockout, deletion) is by design
  within the platform's power. A consent grant hands over a key; expiry is enforced by policy,
  not by math, so an insider can keep a copy of granted data. A client seeing the log for
  the first time can be shown a consistent but truncated history.

### 5.7 Malicious platform distributing bad keys or client code

The platform itself turns hostile (or is coerced).

- **Bad keys:** the platform could hand out its own public key in place of a user's so that
  others share keys with it.
  - **Stopped by:** the key transparency log. Every user public key is a leaf in a Merkle tree;
    the platform publishes signed tree heads; clients check inclusion proofs for the keys they
    use and consistency proofs between heads they have seen. Haystash nodes act as **witnesses**:
    they cosign a tree head only if it is consistent with every head they have cosigned
    before, so the platform cannot show one tree to Alice and another to Bob. Users' devices
    monitor their own entries and flag keys they did not create.
  - **Residual risk:** a substituted key is **detected, not prevented**; data shared before
    detection is exposed. Detection depends on clients monitoring and on witnesses being
    independent of the platform.
- **Bad client code:** the platform ships the app and SDK.
  - **Stopped by:** nothing in the protocol. Open source code makes a backdoor visible to
    anyone who looks, not impossible.
  - **Residual risk:** **high.** A malicious update can read keys and plaintext after unlock.
    See section 7.

### 5.8 Stolen or seized device

- **Gets:** the device secret (protected by the OS keystore, a non-extractable WebCrypto key, or
  a passkey), any locally cached plaintext, and the gate secret if it was cached for offline
  use.
- **Stopped by:** the gate requires a valid password session and a signed request from the
  device, and refuses revoked devices and suspended accounts. The user or platform revokes the
  device; with offline grace set to zero the device can't unlock at all without the gate.
  Device approval stops the thief from enrolling another device without the recovery code.
- **Residual risk:** data already on the device (local database, caches) is as safe as the
  device's own disk encryption and screen lock. Within the offline grace window a device that
  knows the password can unlock without contacting the gate. If the escape hatch is enabled,
  a thief who also has the **recovery code and the password** can unlock without the gate.

### 5.9 Phished password

- **Gets:** a password session at the gate.
- **Stopped by:** a session alone releases nothing useful: unlock also needs an enrolled
  device's secret and signature. A new device needs approval from an existing device or the
  recovery code. Login lockout, unlock rate limits and recovery limits apply; new devices and
  recoveries are logged as security events and visible in the user's access log.
- **Residual risk:** a user tricked into **approving the attacker's device** (code comparison
  exists to prevent this, but users can be talked into it), or phished for both the password
  and the recovery code, gives the attacker full access. Passkeys reduce password phishing.

### 5.10 Removed team member

- **Gets:** everything they could read while a member, and keys they may have copied.
- **Stopped by:** removal rotates the workspace index key and every case key they knew. History
  is carried into the new streams as an encrypted snapshot under the new keys; the old streams
  are left with a pointer. New writes use keys the removed member never receives.
- **Residual risk:** **revocation can't reach the past.** They keep whatever they saw or
  exported, and the old streams' keys still decrypt the old ciphertext (which is content they
  already had). This is true of every system.

### 5.11 Future quantum adversary ("harvest now, decrypt later")

Records ciphertext and key exchanges today to break them with a quantum computer later.

- **Gets (today):** recorded ciphertext, sealed key shares, signed ops and receipts.
- **Stopped by:** content is encrypted with AES-256-GCM (symmetric; not meaningfully weakened by
  known quantum attacks at 256 bits). All key sealing uses hybrid X25519 + ML-KEM-768, so
  recorded sealed keys stay protected unless ML-KEM-768 is also broken. Signatures are hybrid
  Ed25519 + ML-DSA-65.
- **Residual risk:** data sealed **before** the hybrid scheme was deployed (X25519 only) is
  exposed to a future quantum adversary; re-key long-lived streams after upgrading. Post-quantum
  schemes are young; the hybrid construction keeps classical security if one turns out weak.
- **Residual risk (transport):** TLS key exchange is classical only. The node's built-in TLS uses
  the rustls `ring` provider (X25519, P-256, P-384; no ML-KEM group), and the reference
  deployment uses the distribution's Caddy package, which may not offer X25519MLKEM768. A
  recorded TLS session therefore exposes transport metadata and signed read requests to a future
  quantum adversary, but **not** content or keys: those are end-to-end hybrid regardless of TLS.
  To close this, offer X25519MLKEM768 on TLS (an ML-KEM-capable rustls provider, or Caddy built
  with Go 1.24 or later).
  Checked live on 6 December 2026: `haystash.com` does not offer X25519MLKEM768. For the hosted
  database, unlocked columns, sign-in passwords and API tokens rely on TLS alone; see
  [`QUANTUM.md`](QUANTUM.md).

**Review note (December 2026, "AI broke RSA" reports).** No RSA-2048 key has been publicly
factored, and no new factoring algorithm has been published. The 2026 records (RSA-260, RSA-270,
RSA-896) used existing algorithms on GPUs; they retire RSA-1024, not RSA-2048. Haystash uses no
RSA in its protocol, so neither result affects it. The related November 2026 papers give a
*quantum*, quasi-polynomial attack on some Module-LWE instances (the problem under ML-KEM and
ML-DSA). Its authors and the reviewing group (CIRG) describe it as impractical for the standard
parameter sets. It also scales poorly as the module rank `k` grows, and ML-KEM-768 and ML-DSA-65
use `k` = 3 and above. Even if it improves, a break of ML-KEM or ML-DSA alone does not break
Haystash: by A2 and A3 the attacker must also break X25519 or Ed25519, which needs a large
quantum computer. This is the case the hybrid design exists for. Keep watching for improvements
to the attack, and keep the primitives replaceable.

### 5.12 State compulsion

A government compels a party to hand over data or to act.

| Compelled party | What they can hand over |
|---|---|
| Node operator | Ciphertext and node metadata (5.1). |
| Platform | Platform metadata and gate secrets (5.5, 5.6). Not plaintext, not root keys. |
| Platform, ordered to add a key | Possible, but visible in the key transparency log (5.7). |
| Platform, ordered to ship a targeted malicious client | **Possible.** This is the strongest attack on the design (section 7). |
| User | Their device and recovery code: everything. |

The access log records unlocks, grants and recoveries performed through the gate; compelled
actions that go through the gate leave entries, but a gag order may prevent the platform from
telling the user anything beyond that.

---

## 6. Platform-independent recovery (escape hatch)

The root is also wrapped under `KEK(recovery code ‖ Argon2id(password))` and stored on Haystash
nodes, so users can still unlock if the platform and its Key Gate disappear. No device is needed.

| | With escape hatch | Without |
|---|---|---|
| Platform shuts down | Users with their recovery code and password keep (read) access | Users are locked out |
| Platform control | The platform **cannot** block a user who holds both the recovery code and the password | Every unlock passes through the gate |
| Thief with recovery code + password | Can unlock | Still needs the gate |

The recovery code is 160 random bits, so the blob stored on nodes can't be brute-forced
offline. Platforms choose by policy; regulated platforms that must be able to block access
may disable it, and that choice should be disclosed to users.

### 6.1 Lost or wiped device

Data lives on the storage nodes as well as on the device, so losing a device loses only what it
never synced (its outbox). Keys are what matter. What a user needs to get everything back:

| The user still has | Way back in |
|---|---|
| Another enrolled device | Approve the new device from it (codes compared). No recovery code needed. |
| The recovery code and the password | Sign in on the new device and enroll it with the recovery code (gate recovery wrap). |
| The recovery code and the password, platform gone | Escape hatch: read access straight from the nodes. |
| The password only | Nothing. The platform can't help: it never holds a factor that opens the root on its own. |

A user who loses the recovery code while still holding a device should **replace it at once**
(`Session::replace_recovery_code`, "Create a new recovery code" in Casefile). Otherwise
losing that device later loses everything. Replacing needs a signed-in device and the password:

- The device signs a `recovery` claim with the user key, carrying the new recovery wrap and the
  gate's ticket for the new gate recovery secret (requested just before). The gate swaps them in
  only if that claim verifies and is fresh, so a stolen password session can't replace or wipe
  out a user's recovery code, and a replayed old claim can't bring an old code back.
- A new escape copy is stored under the new code before the swap. The account's encrypted home
  stream records where the escape copy lives, so the old copy is then overwritten and
  compacted away: nodes delete the op that held it. Accounts created before this record existed
  can't locate their old copy; it keeps opening with the old code **and** the password.
- The replacement is logged (`recovery_replaced`) in the user's verified access log.

---

## 7. Out of scope / cannot be prevented

These are limits of the design, not bugs. Reports that make them **worse** are welcome.

- **Malware on the user's device.** Anything that runs with the user's privileges can read
  plaintext and use keys while the app is unlocked. A non-extractable WebCrypto key stops
  copying the key out, not using it.
- **Data a removed member already saw.** Revocation protects the future only.
- **Metadata.** Nodes see timing, padded size buckets, stream ids, op version strings, client
  IPs and co-access patterns. The platform sees accounts, devices, unlock times and
  **who is in which workspace**. Encryption hides content, not relationships.
- **The platform shipping a malicious client.** Until reproducible builds and an isolated
  key-handling frame (a separate-origin iframe on the web, the secure enclave on mobile)
  exist, users must trust the code their platform ships. The honest claim is: hackers and
  insiders can't read the data, and the platform can't without visibly shipping a backdoor.
- **Weak device security**: no screen lock, no disk encryption, a shared OS account.
- **Users who lose every device and their recovery code.** Their data is gone by design.
- **Availability against a platform that chooses to lock users out**, when the escape hatch is
  disabled.

## 8. Not yet done

| Item | Effect of not having it |
|---|---|
| **External security audit** | No independent review of the cryptography, protocol or implementation. Don't use for production data. |
| **Staking and slashing** (Phase 3: USDC bonds on Solana, slashing only for provable faults) | Evidence of node misbehavior leads to removal from a vetted operator set, not financial penalties. |
| **Oblivious HTTP relay** | Nodes see client IP addresses. |
| **Erasure coding** | Each node holds whole ciphertext ops, not fragments. |
| **Native mobile SDKs** (Swift, Kotlin) | Mobile apps can't yet use the secure enclave for the device secret. |
| **Reproducible builds** (and an isolated key frame, signed build-hash registry) | Users can't verify that the client they run matches the published source. |

## 9. Assumptions

- The cryptographic primitives (AES-256-GCM, SHA-256, HKDF, HMAC, Ed25519, X25519, ML-KEM-768,
  ML-DSA-65, Argon2) and the libraries implementing them behave as specified.
- Devices produce good randomness.
- Clocks are roughly correct (read requests and unlocks use short validity windows).
- At least one witness node is honest and independent of the platform.
- At least one node holding each stream is reachable and honest about availability.
- The gate master key is protected by an HSM or KMS in production deployments.
