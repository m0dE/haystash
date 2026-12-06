# Platform access: tables, permissions and third-party integrations

*Status: proposal. Nothing here is built yet. It answers two questions from the team:*

> **Revised 3 December 2026.** A market review changed the
> build order: start with three permission levels (private, service can write, service can
> read and write) and add the per-action capabilities in §3.3 only when a customer needs them.
> The closest competitor found that developers struggled with permissions enforced by keys.
> The design below still stands as the target; §8's order does not.

1. *"The platform needs to integrate with third-party services (e.g. Stripe) and be able to
   modify customers' data. How do we handle this?"*
2. *"Should Haystash become more of a database than general storage, so a platform gets
   specific permissions on specific tables, like 'insert, edit on table A' and 'read, delete on
   table B'?"*

**Short answer: yes to both. Most of the pieces already exist.**
- **Tables become first-class.** Each table gets its own permissions.
- **The keys enforce those permissions, not a server.** Nodes stay dumb, and queries stay on
  the device.
- **The platform's access is visible.** It is declared up front, shown to users, written to the
  access log, and revoked by key rotation.
- **Every table the platform can read is no longer zero-knowledge.** That is a choice made per
  table and shown to the user, never a hidden default.

---

## 1. What we already have

| Need | Already in the code | Gap |
|---|---|---|
| Tables | The built-in engine (`core::doc`) is a document store: `DocChange { col, doc, set, del }`. `col` is a table, `doc` is a row, and fields are columns. | There is no schema, no table API in the SDK, and no per-table permission. |
| Per-unit access | A **stream** is the unit of encryption. Casefile already gives every case its own stream (`create_child`). | Permissions are all-or-nothing per stream. |
| Platform services | The gate publishes service box keys (`services`, e.g. `support`). Users can seal a stream key to a service (`Session::grant`), and every grant and every use is in the access log. | Grants are per stream, time-limited and read-oriented. There is no standing "the billing worker may update billing" grant. |
| Who wrote what | Rule R′: an op can carry an author signature, and readers verify it. | Readers verify authorship but never check whether that author was **allowed** to make the change. |
| Write without read | The gate mailbox delivers sealed key shares to a user. | It isn't used for data. |

### Two problems to fix first

Both matter as soon as a service holds anything less than full access.

1. **A "read" grant hands over write access today.** `Session::grant` seals the full stream
   secret `s`, and `s` derives both the content key `K` (read) and the signing key `W` (write).
   So the support service in Casefile, described as "may read one stream", can also write to it.
2. **Anyone with `W` can make nodes delete data.** A snapshot claim signed by `W` lists the ops
   it `covers`, and nodes delete those ops (`node::store`, Rule N). That's fine while every
   holder of `W` is a full member. Once a service holds `W` only to insert rows, it could
   still erase the stream's history from the nodes.

The design below fixes both.

---

## 2. Should Haystash be a database?

**Yes for the developer, no for the network.**

- **For developers:** present Haystash as an *encrypted database*. Developers declare tables,
  call `insert`, `update`, `delete` and `list`, and attach permissions to tables. That is what
  app builders want to buy: "Supabase, but your servers can't read it", not "encrypted
  storage". It also matches the project plan's top risk: developers find raw streams and keys too
  hard.
- **For the network:** don't build a server-side database that checks ACLs and runs queries.
  - A server can only check "may the billing worker touch table A?" if it can see which table
    an op touches. Today nodes can't, because table names are inside the ciphertext.
  - A server-checked ACL is only as strong as the server, and an honest server is exactly the
    assumption we sell against.
  - Queries stay on the device, as in the project plan.

So the permission model has to be **cryptographic**:

> **The stream is the unit of read permission. A signed capability is the unit of write
> permission.**

### 2.1 How to build it: not a Postgres fork

**How Supabase works.** Supabase did not build or fork a database. It runs stock Postgres and
surrounds it with open-source services: PostgREST (turns tables into an API), an auth service,
a realtime service that follows Postgres's replication stream, file storage on S3, a dashboard
and a CLI. Permissions are Postgres row-level security. What made it succeed was the developer
experience around a database that already existed.

**Why we can't copy the Postgres part.** Postgres is a server that runs queries over data it
can read. Our servers hold ciphertext, so a server-side Postgres would have nothing to query.
A fork would also mean maintaining one of the largest codebases in open source for no gain.

**What to copy instead: the approach.** Use an existing engine and build the product around
it. For us the engine runs on the device:

| Layer | Choice | Why |
|---|---|---|
| Source of truth | The encrypted op log and the existing merge (`core::doc`), unchanged | It already syncs, converges and is covered by the tests and proofs. |
| Developer API | A query builder: `db.from("notes").where(...).orderBy(...)`, live queries that re-run when data changes, and generated TypeScript types | This is what most Supabase and Firebase developers use day to day, not raw SQL. It runs on the current in-memory engine, so it ships first. |
| SQL | SQLite on the device, used as a **read view** rebuilt from the synced state | Full SQL (joins, indexes, aggregates) from a proven engine. Native apps use `rusqlite`, already a dependency; browsers use the official SQLite WebAssembly build. |
| Writes | Always through the table API, which produces `DocChange`s | Capturing arbitrary SQL writes and merging them across devices is the hard, slow part. Skipping it costs developers little. |

Because SQLite is only a view, it can be deleted and rebuilt at any time, and a bug in it
can't corrupt or leak synced data.

**Relational, with limits that every local-first database has.** Two devices can edit offline
at the same time, so nothing can be enforced globally at write time:
- No auto-increment ids. Row ids are random.
- Unique and foreign-key rules are checked on the device, and can be violated by concurrent
  edits. The app sees the conflict and resolves it.
- Schema changes must be additive (new tables and columns), versioned in the manifest.
- Each zone must fit on a device. Large apps split data per user, team or project, as
  Casefile does with one stream per case.

**Data at rest on the device.** State on the device is encrypted today, and the browser test
checks that nothing readable is stored. A plain SQLite file would break that. In the browser,
keep the SQLite view in memory and load it at unlock. On native, use an encrypted SQLite build
(`rusqlite` supports SQLCipher).

**Fastest route to a production service:**
1. **Table API and schema** (build step 1). After this the product already reads as a
   database.
2. **Fix the two key problems** (steps 2 and 3), then manifest and capabilities (4 and 5).
3. **The product around it,** which is where Supabase spent its effort and where most of our
   remaining time will go: a hosted console (projects, schema, users, usage; no data browser),
   a CLI and starter templates, a server-side SDK for services, file storage, quotas and
   billing, and documentation.
4. **SQL reads** through the SQLite view, once developers ask for joins and aggregates.
5. **Production gates:** an external cryptography audit, a migration guide, monitoring, and a
   service-level commitment on the hosted network. The stress, chaos and property tests we
   already have cover much of the reliability evidence.

### 2.2 Sync: one transport, a few merge rules

Sync is already the core of what is built, and it should be a headline feature. "One sync
mechanism for everything" is possible for one half of the problem and not the other.

- **Moving changes: one mechanism fits all.** Getting encrypted changes from one device to the
  nodes and on to other devices, in any order, with retries and realtime pings, doesn't depend
  on what the data is. The network can't read the data, so it couldn't treat it differently
  anyway. This is built.
- **Merging changes: no single rule fits all.** What should happen when two devices edit the
  same thing depends on the data. So merge is chosen per table or per column from a short
  list:

| Data | Merge rule | Status |
|---|---|---|
| Records (forms, settings, rows) | Per field, the latest write wins | Built (`core::doc`) |
| Long text edited by several people | Character-level merge from an existing library (Yjs or Automerge) | Raw-payload path is built; needs an adapter |
| Counters, tallies | Add the increments | Small addition |
| Things that need one authority (stock, bookings, balances, unique names) | No merge: a named service decides and is the only writer | Extends Rule C: the table accepts only changes authored by that service |

The last row matters for honesty: sync can't make two offline devices agree on who got the
last seat. Those tables need a service as the authority, and the permission model in §3 is how
that service gets its write access.

**The unit of sync is the zone.** A device syncs whole zones, never "the rows matching a
query", because the nodes can't filter ciphertext. This is why large apps split data per user,
team or project.

**Local-first is the best fit, not a requirement.** A device has to hold data to decrypt it,
so some local state always exists. How the app behaves on top of that is the developer's
choice:
- **Optimistic (local-first):** a write shows instantly, works offline and syncs later. This is
  the default today.
- **Confirmed:** the app waits until a quorum of nodes has acknowledged the write before
  showing it as saved. The SDK already reports this, so it is an API option, not new protocol.
- **Server-side:** a service using the SDK from a backend, always online, for integrations.

### 2.3 Scale: what "terabytes" means here

SQLite is not the limit. It is a permanent, production engine (it is the database inside most
phones and browsers), a single file can hold far more than a terabyte, and its one real
constraint, one writer at a time, doesn't matter on a device with one user. The limits come
from the design, and they differ by what kind of terabyte is meant:

| Kind of "terabytes" | Supported? | How |
|---|---|---|
| **Total across all users** (a million users with a megabyte each) | Yes | Data is already split into one stream per user, team or project, and each stream lives on 3 nodes. More data means more nodes, and no device holds more than its own share. |
| **Large files** (photos, video, documents) | Yes, once file storage is built | Files are stored as encrypted chunks and fetched when opened. Only a small row describing each file syncs to devices. Not built yet (the project plan). |
| **One team with a very large history** | Yes, with partial sync | Split by project or time period into zones, sync only the zones a device opens, and archive cold ones (erasure-coded archives exist). |
| **One dataset of terabytes that must be queried as a whole** (analytics or search over everything) | No | A device can't hold it and the servers can't read it. This is the cost of zero-knowledge, and no end-to-end encrypted system avoids it. That data belongs in an ordinary database, or in a zone a service may read. |

**What is proven today, and what is not:**
- Tested on the hosted network: 5,000 streams, about 4.5 GB on 4 nodes, 608 durable writes/s.
- Not tested: terabytes. The per-stream quota is 512 MB by default.
- Each node keeps its data in one SQLite file. That is fine at this size. At terabytes per
  node the choices are more nodes with less data each (the design already spreads streams
  across nodes), or moving ciphertext out of SQLite into files or object storage and keeping
  SQLite for the index. This is the node's storage layer and can change without touching the
  protocol or the SDK.
- A scale test at 100 GB and then 1 TB total should be added to the stress suite before the
  claim is made publicly.

### 2.4 What to take from Supabase

1. **Wrap a proven engine.** Covered in §2.1.
2. **Time to first result.** A new project works in minutes from a pasted snippet. the project plan's
   target is first sync in under 10 minutes; treat that as a launch requirement.
3. **Open source and self-hostable, with a hosted version that is easier.** Trust comes from
   the first and revenue from the second. Haystash already has both halves.
4. **"It's just Postgres" removes the fear of lock-in.** Our equivalent: an open
   specification, export to a standard format at any time, and nodes anyone can run.
5. **The dashboard is the product for most developers.** Ours can't browse data, so it has to
   be excellent at what it can show: schema, permissions, users, devices, usage and the access
   log.
6. **Ship one piece at a time.** Supabase launched with the database and API and added
   sign-in, storage and functions later.
7. **Where they are weak is our pitch.** Supabase permissions are rules the developer must
   remember to switch on, and apps have leaked data when they weren't. Haystash tables are
   unreadable unless access is explicitly granted, so the mistake fails closed.

---

## 3. The model

### 3.1 Tables, zones and the app manifest

The platform publishes a signed **app manifest**. It lists the tables and which services may
do what with each one:

```jsonc
{
  "app": "casefile",
  "version": 4,
  "tables": {
    "notes":    { "zone": "private" },
    "files":    { "zone": "private" },
    "billing":  { "zone": "billing" },   // table A in the question
    "orders":   { "zone": "orders" }     // table B in the question
  },
  "services": {
    "billing-worker": { "billing": ["insert", "update"] },        // "insert, edit for table A"
    "fulfilment":     { "orders":  ["read", "delete"] }           // "read, delete for table B"
  }
}
```

- **A zone is a group of tables with the same permissions, and each zone is one stream** in the
  user's (or team's) vault.
  - Tables that only the user can touch share the `private` zone.
  - Splitting tables into zones costs nothing in security and keeps the number of streams
    small.
- **The SDK creates zone streams from the manifest.** It keeps their keys in the user's keyring
  (M4, unchanged). App code just writes to `vault.table("billing")`.
- **Nodes still see only opaque stream ids.** They can't tell which stream is "billing".
- **The manifest is logged.** Every version is signed by the gate and appended to the
  key-transparency log (M7). Auditors can see exactly when the platform asked for more access.
  The SDK shows the user what changed, for example: "This app's servers can now update:
  Billing."

### 3.2 Splitting read from write (change to M2 and M4)

Today one secret `s` yields `K = kdf(s, "content")` and `W = kdf(s, "sign")`. We keep that, and
add two keys to each zone stream:

| Key | Lets the holder | Who holds it |
|---|---|---|
| `s` (as today) | everything, including compaction | the user's and team members' devices |
| `K` | read | members, and services with `read` |
| `W` | sign change ops that nodes will store (Rule N) | members, and services with any write action |
| `C` (new: compaction key) | sign snapshots, which make nodes delete ops | members only |
| zone box key pair (new) | public half: encrypt a change **without being able to read anything** | public half goes to write-only services; private half stays with members |

**Changes to the rules:**
- **M4.** A device may also export `K`, `W` and the zone box public key, each only as
  `seal(service public key, …)`. That gives the four combinations in the manifest: read only,
  write only, read and write, or none.
- **Rule N.** Nodes accept a change op if it is signed by `W`. They accept a snapshot (an op
  with `covers`) **only if it is signed by `C`**. This fixes the second problem in §1:
  holding `W` no longer lets a service delete history.
- **Write-only ops.** A service holding `W` but not `K` writes a *sealed change*. The payload
  is `seal(zone box public key, change)` instead of `aead(K, change)`.
  - The service can't read the table. Members' devices open the sealed change and apply it.
  - Blind writes work with the existing CRDT. Field-level last-writer-wins means "set
    `status = paid` on row `inv_123`" needs no read.
  - The cost is one hybrid KEM per op, about 1 KB extra. That's fine for webhook-rate traffic,
    and members keep using the cheap AEAD path.

### 3.3 Capabilities: insert, update, delete (new Rule C)

Nodes can't see what's inside an op, so the difference between insert, update and delete has to
be enforced by **readers**, the same way Rule R′ already checks authorship.

- **A capability is a claim signed by the vault owner's identity key:**
  `cap { grantee: service key id, zone, table, actions: [insert|update|delete], fields?: [...], epoch }`.
  The SDK writes capabilities into the zone stream, signed by the owner, when it sets the zone
  up from the manifest.
- **Rule C (readers).** For each `DocChange` in an op, apply it only if one of these holds:
  - the op's verified author (Rule R′) is a member of the zone, or
  - the author holds a capability for that table and action.

  Anything else is dropped and counted in `rejected`, like a forged op today.
- **Actions are defined so the check never depends on order:**
  - `insert`: create rows whose id is in the author's own namespace (`<author key id>:<id>`).
    Whether a row "already exists" isn't used, because it depends on the order ops arrive in.
  - `update`: `set` on any row in the table, optionally limited to `fields`.
  - `delete`: `del` (tombstone) on any row in the table.
  - `read`: not checked by Rule C. Read is having `K`.

  The decision depends only on the op, its author and the capability set. So every honest
  reader reaches the same decision in any order, and the CRDT still converges.
- **Revoking or shrinking a capability means rotating the zone** (M5, unchanged): new keys,
  sealed only to whoever is still allowed. Capability expiry is advisory, because a writer
  chooses its own op version (HLC) and could backdate it. The guarantee comes from rotation.
  This is the same honest limit the project plan states for consent grants.

### 3.4 What each permission costs in trust

| Manifest says | Service receives | What a compromised service can do |
|---|---|---|
| `insert` / `update` / `delete` only | `W` + zone box public key | Write junk that every reader drops, and use up quota (rate-limited, and quotas already exist). It **can't read anything** in the zone, and it can't delete history on the nodes. |
| `read` | `K` | Read that zone. **That zone is not zero-knowledge.** |
| `read` + writes | `K` + `W` | Read the zone, and change it within its capabilities. |
| nothing | nothing | Nothing. Other zones are untouched (P1 per zone). |

---

## 4. Third-party integrations (Stripe and others)

Integrations involve three kinds of data flow. Each one has a default answer.

### 4.1 Third party → user's data (e.g. a Stripe webhook marks an invoice paid)

1. Stripe calls the platform's webhook.
2. The `billing-worker` service (server-side SDK) writes `update billing/inv_123 { status: "paid" }`
   as a **write-only sealed change**.
3. The user's devices apply it. Rule C checks that `billing-worker` may `update` table
   `billing`.

The platform never reads the user's billing zone, let alone their notes. Stripe already knows
the invoice is paid, so the platform learns nothing new.

### 4.2 User's data → third party (e.g. send a shipping address to a carrier)

Prefer these options in order:
1. **From the device.**
   - The app calls the third party directly from the client, for example with Stripe Checkout
     or Elements and a publishable key.
   - Card numbers never touch the platform or Haystash. This is already how Stripe wants
     integrations built.
2. **A service with `read` on one zone.**
   - Put exactly the fields the integration needs in their own table and zone (e.g.
     `shipping`), and give `fulfilment` `read` on it.
   - The user sees "This app's servers can read: Shipping." Everything else stays
     zero-knowledge.
3. **Later: confidential compute.** The service runs in an attested enclave, so the user can
   check what it does with the key (the project plan).

### 4.3 The platform's own records (e.g. which plan a customer is on)

Some data belongs to the platform, not the user, and the third party is already the system of
record for it: Stripe customer ids, subscription status, invoices. That data should live in the
platform's ordinary database. Mirror only what the client needs into a platform-writable zone.
This is the "hybrid is normal" rule from the project plan.

### 4.4 The platform editing customers' data (support fixes, moderation, migrations)

- **One-off fixes:** keep today's consent grants. Make them use the split keys, so a "read"
  grant really is read-only (fixes the first problem in §1). Add an "allow edits" option that
  also seals `W`, with the actions it covers.
- **Standing edits** (e.g. an admin may update `status` on `orders`): declare them in the
  manifest as a capability. The user sees them, and every use is attributable because Rule R′
  authorship names the service.
- **Schema migrations:** run on the client. The manifest version bump tells each device to
  migrate its local tables on next open. A server can't migrate data it can't read, and
  shouldn't.

---

## 5. What we tell customers

> Zero-knowledge by default, **per table**. You choose which tables your servers may touch and
> how: write without reading, read, or edit. Your users see exactly that list, every change to
> it is logged publicly, and everything else stays unreadable to you, to us and to the
> network.

This is stronger and more honest than "your servers can never see anything", which isn't true
for apps that take payments or call third parties.

---

## 6. User ownership: direct access and verifiable deletion

"No single point of failure" protects users from attackers. Ownership is the other half: the
user can reach and remove their own data without asking the platform.

**Already built:**
- **Direct access.** The escape hatch opens a user's data straight from the storage nodes with
  their recovery code and password, with no platform involved.
- **Platform-initiated erasure.** Deleting a user in the admin console destroys the gate's key
  shares (crypto-shredding), so the ciphertext on the nodes can no longer be opened through the
  gate.
- **Node-level deletion.** A signed snapshot makes nodes delete the ops it covers. The SDK
  already uses this to erase an old escape copy.

**To add:**

| Feature | What it does |
|---|---|
| **Export** | One SDK call writes all of a user's tables to an open format (JSON or SQLite). With the table API it is a loop over tables. This is GDPR Art. 20 (portability). |
| **User-initiated "delete everything"** | The user's device (a) replaces every zone with an empty snapshot so the nodes delete the ciphertext, (b) asks the gate to shred its key shares, and (c) wipes local storage. Today only the platform can start a deletion. |
| **Deletion certificate** | After the delete, each node signs a statement that it no longer holds the stream. Nodes already sign such statements for audits (M8). The set of statements is a receipt the user or the platform can keep and show an auditor. A node that signed one and still serves the data has produced evidence against itself. |
| **Standalone data viewer** | A small app, not tied to any platform, that opens a vault with the recovery code and password and shows, exports or deletes its tables. It makes "you own your data" something a user can try. |

**What we can and can't claim about GDPR:**
- **Can claim:** erasure (Art. 17) and portability (Art. 20) become one call each, with proof.
  A breach of the platform or a node exposes only ciphertext, which normally removes the duty
  to notify users (Art. 34(3)(a)).
- **Don't claim that destroying keys alone is erasure.** No regulator found says so, and EU
  guidance from July 2026 treats data whose key was deleted as still personal data. Delete
  the ciphertext too, which is what the deletion certificate above proves.
- **Can't claim "automatically compliant".** GDPR also covers lawful basis, contracts with
  processors, and every copy outside Haystash: the platform's own database, any zone a service
  could read (it may have kept a copy), and third parties such as Stripe. Deleting from
  Haystash doesn't delete those. The manifest helps here: it is an exact list of which data
  could have left the encrypted zone, so the platform knows what else it must delete.
- Get counsel to confirm the wording before it goes on the site (as the project plan already says).

---

## 7. AI access

AI agents are another kind of service. The permission model in §3 already fits them, and it
gives an answer to a question most products can't answer: *what exactly can the AI see and
change, and can I prove it?*

1. **Agents as named, scoped services.** An agent gets a key and capabilities like any other
   service: "read `notes`, insert into `drafts`". Users see it in the same list, every read
   grant is in the access log, and removing it is a key rotation. The agent can belong to the
   platform or to the user (their own assistant).
2. **Propose, don't write.** Give an agent `insert` on a `proposals` table instead of `update`
   on the real one. It suggests changes, and the user's device applies the ones they accept.
   An agent that goes wrong, or is tricked by a prompt injection, can't change or delete
   anything.
3. **An MCP server generated from the manifest.** The manifest already lists tables and
   permissions in a machine-readable form. From it we can generate tool definitions
   (`list_notes`, `insert_draft`, ...) so any agent framework can use a vault with no custom
   code. It runs wherever the keys are: on the user's device, or inside the platform's service
   for the zones that service may touch.
4. **Encrypted memory for assistants.** A ready-made `memory` table with search done on the
   device: text and embedding indexes are built locally and synced as encrypted data like
   everything else. The server never sees memories or queries. This is the "AI assistant
   memory" launch market in the project plan.
5. **A personal vault across apps.** A user's own vault, with their preferences and memory,
   that they grant to each AI app with scoped, revocable access. Users carry their context
   between assistants instead of each vendor keeping its own copy.

**The honest limit:** whatever an agent reads is sent to wherever the model runs. If that is a
cloud model, the model provider sees that data, and Haystash can't change that. What Haystash
controls is *which* tables can be read, a log of each grant, and a clean cut-off. For data
that must not leave at all, the options are a model on the device, or later a model inside an
attested enclave (the project plan).

---

## 8. Build plan

*Superseded in order by the revised build order at the top of this page. The steps and their
properties still apply.*

Each step ships on its own and comes with a property test in `apps/casefile/tests/properties.rs`.

| # | Step | Touches | New property |
|---|---|---|---|
| 1 | **Table API in the SDK and the browser package** (`vault.table(name).insert/update/delete/get/list`), as sugar over `DocChange` | `sdk`, `wasm`, `haystash-js` | none (developer experience only) |
| 2 | **Read-only grants**: seal `K` instead of `s` in `Session::grant`; the support view needs only `K` | `core::stream`, `sdk`, `casefile` | P10: a read grant can't produce an op that any node or reader accepts |
| 3 | **Compaction key `C`**: Rule N accepts snapshots only when signed by `C` | `core::stream::check_op`, `node::store` | P11: a holder of `W` alone can't make a node delete an op |
| 4 | **App manifest and zones**: signed, logged in KT, shown to users; the SDK creates zone streams | `gate`, `core::kt`, `sdk` | P12: a manifest change is visible to every client before any new key is released |
| 5 | **Capabilities and Rule C** in `Replica::apply` | `core::stream`, `core::doc` | P13: a change outside the author's capabilities is dropped by every reader, in every order |
| 6 | **Write-only sealed changes** with the zone box key | `core::stream`, `core::crypto` (existing `seal`) | P14: a write-only service learns nothing about the zone (P1 per zone) |
| 7 | **Server-side service runtime** plus a Stripe webhook demo in Casefile (a "Billing" zone the platform writes and users read) | `sdk` (native), `casefile` | end-to-end browser test steps |
| 8 | **Proofs**: extend `docs/proofs/haystash.pv` with a service that holds one zone's write keys; add a negative control that gives it `K` | `docs/proofs` | ProVerif: zone secrecy against a write-only service |
| 9 | **Export, user-initiated delete and deletion certificates**; a standalone data viewer | `sdk`, `node`, `gate`, `apps` | P15: after a delete, no node returns any op of the user's streams, and each has signed a statement saying so |
| 10 | **Agent access**: MCP server generated from the manifest, the `proposals` pattern, and a `memory` table with on-device search | `sdk`, `packages`, `apps` | P16: an agent with `insert` on `proposals` can't alter or read any other table |
| 11 | **SQL reads**: a local SQLite view rebuilt from synced state (in memory in the browser, encrypted on native) | `sdk`, `wasm` | P17: the SQLite view never leaves readable data on the device |

Steps 2 and 3 fix existing gaps and are worth doing even if the rest waits. Steps 1, 4 and 5
are what turn Haystash into "an encrypted database with per-table permissions". Step 9 needs
only step 1, so it can ship early.

## 9. Open questions for the team

1. **Who may approve a manifest that widens access?** Options: the user every time; automatic
   approval with a notice; or automatic approval for business workspaces where an admin
   approves. The safest default is to notify and log automatically, and let a workspace admin
   turn on "require approval".
2. **Do we allow `read` on all of a user's data?** It's technically just another zone, but it
   ends the zero-knowledge story for that app. Suggestion: allow it, label it plainly in the
   user-facing list, and flag it in the platform console.
3. **Which AI feature first?** The MCP server is the cheapest and shows the permission model
   off best. Encrypted memory is the stronger product but needs on-device search.
4. **Row-level permissions** (e.g. a service may update only rows it inserted): `insert`
   namespaces already give "own rows". Wider row rules would need the row id inside the
   capability. Defer until a customer asks.
