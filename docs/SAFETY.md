# Safety mechanisms: key compromise, and what else can go wrong

*Status: proposal, 3 December 2026; trimmed 9 December 2026, when the earlier network design
was deleted (its "pilot mode" section went with it). Nothing here is built unless
[`db/SECURITY.md`](db/SECURITY.md) says so. It assesses one idea from the team and adds risks
the idea doesn't cover.*

## 1. Recovering when the platform's keys are compromised

**The idea:** a recovery phrase, stored securely, that lets the platform reset its keys after a
compromise.

**Verdict: this fills a real gap, but it should not be one phrase that regenerates a key.**

### 1.1 What the platform holds today

| Secret | What it does | If stolen |
|---|---|---|
| **Gate master key** | Encrypts every device's gate secret in the gate database, **and** is the seed of the gate's signing key | With the database: the attacker holds the platform's half of every user's key. They still need a device or recovery code to read anything, but device revocation no longer works against them. They can also sign as the gate. |
| **Service keys** (e.g. support) | Open the keys users granted to that service | The attacker can read whatever that service could read. |
| **Admin token** | Authorises every admin action | The attacker can suspend, sign out and **delete** users (§2.1). |

**Gaps in the code today:**
- One master key does two jobs. Stealing it both exposes the gate secrets and lets the attacker
  sign as the gate.
- There is no rotation for the master key, the gate secrets or the signing key.
- A client learns the gate's signing key by asking the gate. Nothing above that key says which
  key is the right one, so there is nothing to anchor a reset to.
- Admin actions are authorised by a single token.

### 1.2 The design

1. **A root key that stays offline and only authorises other keys.** Apps are built with the
   root's public key. The root signs the gate's working keys. After a compromise, the root
   signs new working keys and revokes the old ones, and clients accept the change because the
   root signed it. This is the standard design for software update systems and certificate
   authorities.
   - A phrase that *regenerates the same key* would be useless here: the attacker already has
     that key. The reset must produce a new key and prove it is legitimate.
2. **Split the root across people instead of one phrase.** "Lose it and you're finished"
   creates the single point of failure the product exists to remove. Use, for example, any 2 of
   3 holders with hardware keys. Losing one is survivable, and stealing one is not enough.
3. **Log every key change publicly.** Root-signed changes go into a public append-only log, so
   a stolen root can't be used silently. (The earlier key-transparency log was deleted with the
   network code; this would need a new one.)
4. **Separate the jobs.** One key encrypts gate secrets, another signs. Keep both where they
   can be used but not copied (HSM or KMS, as the threat model already assumes).
5. **Rotate gate secrets device by device.** After a suspected compromise, each device gets a
   new gate secret and re-wraps the user's root at its next unlock. This needs no action from
   the user. It completes as devices come online, so the console shows progress.
6. **Rotate service keys on a schedule,** not only after an incident, so a stolen key has a
   short useful life.

**What a reset can't do:** undo what was read while the key was stolen, or help if nobody
notices the compromise (§2.3).

## 2. What the idea misses

### 2.1 Destruction: an attacker who can't read can still lock everyone out

- Deleting a user in the gate destroys that user's gate secrets and wrapped keys. It is
  irreversible by design (crypto-shredding).
- It is authorised by the single admin token. Someone with that token, or with write access to
  the gate database, could delete every user, or wipe the database for ransom.
- Users would then be locked out of both normal unlock and recovery-code recovery, since both
  need the gate. Nothing works without the gate: the old escape hatch (recovery code plus
  password, no gate needed) was deleted with the network code on 9 December 2026.

**So the gate is a single point of failure for access, even though it is not one for secrecy.**
That gap sits directly under the product's main claim.

Mitigations:
- **Circuit breakers on destructive actions:** a rate limit on deletions, and a second
  person's approval for bulk actions.
- **An undo window:** deletion takes effect after a short delay during which it can be
  cancelled. How long is compatible with erasure rules needs counsel.
- **Gate backups, done carefully.** A restored backup also brings back gate secrets for devices
  revoked since the backup, so revocations must be kept in a separate append-only record and
  replayed after a restore.

### 2.2 Active takeover of the app

The [threat model](db/SECURITY.md) already rates this as the highest remaining risk. Stealing a database is
passive. An attacker who controls the platform's web server can serve altered app code, and
that code sees everything a user sees after they unlock. No key reset helps.

This matters for marketing: "even if the platform is compromised, user data is safe" is true
for stolen databases and stolen servers at rest. It is not yet true for an attacker who can
change what the app serves.

Mitigations, in rough order of effort:
- Native apps, where releases are signed and reviewed by an app store.
- Signed releases with a public log of build hashes, so a changed build is detectable.
- Key handling in an isolated frame served from a separate, locked-down origin (already in
  the project plan).

### 2.3 Detection and rehearsal

- **Detection.** A reset only helps if someone knows to use it. The project plan describes tripwires
  (decoy records that legitimate clients never request). Add alerts on the admin and unlock
  patterns that indicate misuse.
- **A lockdown switch.** One action that pauses all unlocks while an incident is investigated.
  Devices inside their offline grace period keep working.
- **Rehearsal.** Rehearse "gate keys stolen" and "gate database wiped", so the recovery path
  is tested before it is needed.

## 3. Order

1. **Circuit breakers on admin deletion, and gate backup guidance** (§2.1). Small, and it
   closes the most damaging gap.
2. **Split the master key's two jobs and add the root key** (§1.2, items 1 to 4). Do this
   before any real deployment, because changing a root of trust after launch is hard.
3. **Gate-secret and service-key rotation** (§1.2, items 5 and 6).
4. **Release signing and the build log** (§2.2), with the external audit.
