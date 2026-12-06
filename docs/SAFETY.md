# Safety mechanisms: learning permissions, key compromise, and what else can go wrong

*Status: proposal, 3 December 2026. Nothing here is built. It assesses two ideas from the team
and adds risks that neither idea covers. It builds on [`PLATFORM_ACCESS.md`](PLATFORM_ACCESS.md)
and [`THREAT_MODEL.md`](THREAT_MODEL.md).*

## 1. Learning the permissions instead of guessing them

**The idea:** run with broad access for a while, watch what the platform's services actually
use, suggest the smallest set of permissions, and apply it with one click. After that the
platform can no longer reach what it didn't need.

**Verdict: a good idea with a proven precedent, built as "pilot mode", with four conditions.** Cloud providers
generate least-privilege policies from recorded activity, browsers have a report-only mode for
security policies, and phones remove permissions that apps stop using. Developers adopt
security that tunes itself far more readily than security they must design up front.

### 1.1 Four conditions

1. **One mode, called pilot mode, with a hard end date.** While a project is in pilot mode
   the platform's services have broad access and the SDK records what they use. There is no
   separate sandbox mode: a developer who wants to learn without exposing real data runs
   pilot mode on a project that holds only test data, before launch.
   - **The cost, stated plainly:** if pilot mode runs on real users' data, that data is
     readable by the platform's servers for the whole pilot, and the product's main claim
     does not hold for that project until "apply".
   - So pilot mode is **labelled** (users and the public log show "this app's servers can
     currently read X, until <date>") and **time-limited** (it ends on its date and the
     suggested permissions apply automatically unless someone extends it, which is also
     logged). "Temporary" broad access that nobody removes is how most systems end up
     over-permissioned.
2. **Tightening cannot reach the past.** Anything a service read before "apply" may have been
   copied. The claim is "the platform's servers have been unable to read this since
   <date>", never "they never could". The date is provable, because every permission change
   is in the public log.
3. **"Apply" is not instant.** Access is removed by each user's device re-keying its data
   (M5), which happens when that device is next online. The console must show progress ("83%
   of users re-keyed"). The old ciphertext must also be deleted from the nodes, or a service
   that kept the old key could still fetch the old data.
4. **"Perpetually impossible" needs a ratchet.** As designed so far, the platform could
   publish a wider permission list later and devices would hand over keys again. The rule
   should be: **narrowing is automatic; widening needs approval** from the user (or the
   workspace admin) and is recorded in the public log. This answers open question 1 in
   `PLATFORM_ACCESS.md`. The limit: the platform ships the app, so a malicious update could
   approve on the user's behalf (§3.2).

### 1.2 How it would work

| Step | What happens |
|---|---|
| **Pilot mode: observe** | The server-side SDK records, for each service: table, action, fields, and when it was last used. The servers can't see inside user data, but the platform's own services know what they asked for. The record stays with the platform. |
| **Suggest** | The console proposes the smallest permission list that covers what was observed, with the evidence ("billing-worker never read `orders` in 60 days"). |
| **Dry run** | The proposed list runs in report-only mode for a set period. Nothing is blocked; anything that would have been blocked is listed. |
| **Canary** | Apply to a small share of users first and watch for failures. |
| **Apply** | Devices re-key, old ciphertext is deleted from the nodes, and the change is logged publicly. |
| **Keep learning** | A permission unused for N days is flagged and can expire automatically. This handles drift, which a one-time review does not. |

**The known weakness is rare jobs.** A yearly billing run, a refund path or a disaster-recovery
script won't appear in a 60-day window. After tightening, such a job fails with a clear error
and a "request access" flow, which goes through the approval in condition 4. Developers can
also mark a permission as "needed but rare" so it isn't suggested for removal.

**A side benefit:** the public log of permission changes can drive a page any platform can show
its customers: "what this app's servers can read, and since when".

## 2. Recovering when the platform's keys are compromised

**The idea:** a recovery phrase, stored securely, that lets the platform reset its keys after a
compromise.

**Verdict: this fills a real gap, but it should not be one phrase that regenerates a key.**

### 2.1 What the platform holds today

| Secret | What it does | If stolen |
|---|---|---|
| **Gate master key** | Encrypts every device's gate secret in the gate database, **and** is the seed of the gate's signing key | With the database: the attacker holds the platform's half of every user's key. They still need a device or recovery code to read anything, but device revocation no longer works against them. They can also sign as the gate. |
| **Service keys** (e.g. support) | Open the keys users granted to that service | The attacker can read whatever that service could read. |
| **Admin token** | Authorises every admin action | The attacker can suspend, sign out and **delete** users (§3.1). |

**Gaps in the code today:**
- One master key does two jobs. Stealing it both exposes the gate secrets and lets the attacker
  sign as the gate.
- There is no rotation for the master key, the gate secrets or the signing key.
- A client learns the gate's signing key by asking the gate. Nothing above that key says which
  key is the right one, so there is nothing to anchor a reset to.
- Admin actions are authorised by a single token.

### 2.2 The design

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
3. **Log every key change publicly.** Root-signed changes go into the key-transparency log, so
   a stolen root can't be used silently.
4. **Separate the jobs.** One key encrypts gate secrets, another signs. Keep both where they
   can be used but not copied (HSM or KMS, as the threat model already assumes).
5. **Rotate gate secrets device by device.** After a suspected compromise, each device gets a
   new gate secret and re-wraps the user's root at its next unlock. This needs no action from
   the user. Like §1.1, it completes as devices come online, so the console shows progress.
6. **Rotate service keys on a schedule,** not only after an incident, so a stolen key has a
   short useful life.

**What a reset can't do:** undo what was read while the key was stolen, or help if nobody
notices the compromise (§3.3).

## 3. What both ideas miss

### 3.1 Destruction: an attacker who can't read can still lock everyone out

- Deleting a user in the gate destroys that user's gate secrets and wrapped keys. It is
  irreversible by design (crypto-shredding).
- It is authorised by the single admin token. Someone with that token, or with write access to
  the gate database, could delete every user, or wipe the database for ransom.
- Users would then be locked out of both normal unlock and recovery-code recovery, since both
  need the gate. Only the escape hatch (recovery code plus password) still works, and only for
  users who kept both and where the platform left it enabled.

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
- **Escape hatch on by default,** and tell users at sign-up why their recovery code matters.

### 3.2 Active takeover of the app

The threat model already rates this as the highest remaining risk. Stealing a database is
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

### 3.3 Detection and rehearsal

- **Detection.** A reset only helps if someone knows to use it. The project plan describes tripwires
  (decoy streams that legitimate clients never request). Add alerts on the admin and unlock
  patterns that indicate misuse.
- **A lockdown switch.** One action that pauses all unlocks while an incident is investigated.
  Devices inside their offline grace period keep working.
- **Rehearsal.** The stress suite kills nodes on purpose. It should also rehearse "gate keys
  stolen" and "gate database wiped", so the recovery path is tested before it is needed.

## 4. Order

1. **Circuit breakers on admin deletion, and gate backup guidance** (§3.1). Small, and it
   closes the most damaging gap.
2. **Split the master key's two jobs and add the root key** (§2.2, items 1 to 4). Do this
   before any real deployment, because changing a root of trust after launch is hard.
3. **Gate-secret and service-key rotation** (§2.2, items 5 and 6).
4. **Permission learning** (§1), after the three permission levels exist. Start with pilot
   mode (observe and suggest, with the end date); add dry run, canary and expiry later.
5. **Release signing and the build log** (§3.2), with the external audit.
