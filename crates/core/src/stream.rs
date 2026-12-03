//! M2: streams. A stream secret gives a content key and a signing key; the stream id is the
//! signing key's id. Every change is a claim of kind `op` signed by the stream key, carrying
//! AEAD ciphertext. Rule N (`check_op`) is what nodes enforce; Rule R (`Replica::ingest`) is
//! what readers enforce.

use crate::claim::Claim;
use crate::crypto::{self, Secret, SigningKey, VerifyKey};
use crate::doc::{DocChange, DocStore};
use crate::encoding::{b64, unb64, unb64_fixed, Transcript};
use crate::error::{invalid, Error, Result};
use crate::hlc::HybridClock;
use crate::shards::Shard;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const KIND_OP: &str = "op";
pub const KIND_READ: &str = "read";
pub const KIND_AUTHOR: &str = "author";
pub const READ_SKEW_MS: u64 = 5 * 60 * 1000;

pub fn stream_id_of(key_id: &str) -> String {
    format!("s{key_id}")
}

pub fn valid_stream_id(s: &str) -> bool {
    s.len() == 25
        && s.starts_with('s')
        && s[1..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

#[derive(Clone)]
pub struct StreamKeys {
    secret: Secret,
    content: [u8; 32],
    signing: SigningKey,
    verify: VerifyKey,
    pub id: String,
}

impl StreamKeys {
    pub fn generate() -> Self {
        Self::from_secret(Secret::random())
    }
    pub fn from_secret(secret: Secret) -> Self {
        let signing = SigningKey::from_seed(&secret.derive("stream/sign"));
        let verify = VerifyKey::from_bytes(signing.public()).expect("own key");
        StreamKeys {
            content: secret.derive("stream/content"),
            id: stream_id_of(&verify.id()),
            signing,
            verify,
            secret,
        }
    }
    pub fn secret(&self) -> &Secret {
        &self.secret
    }
    pub fn public(&self) -> &[u8] {
        self.signing.public()
    }
    pub fn public_b64(&self) -> String {
        b64(self.signing.public())
    }
    pub fn verify_key(&self) -> &VerifyKey {
        &self.verify
    }
    pub fn sign_claim<T: Serialize>(&self, kind: &str, body: &T) -> Claim {
        Claim::sign(&self.signing, kind, body)
    }
    /// `x-haystash-auth` header: a `read` claim proving possession of the stream key.
    pub fn read_auth(&self, scope: &str, ts: u64) -> String {
        b64(&serde_json::to_vec(&self.sign_claim(
            KIND_READ,
            &ReadBody {
                stream: self.id.clone(),
                scope: scope.into(),
                ts,
            },
        ))
        .unwrap())
    }
}

#[derive(Serialize, Deserialize)]
pub struct ReadBody {
    pub stream: String,
    pub scope: String,
    pub ts: u64,
}

/// Node-side check of a read header against the stream's key.
pub fn check_read(
    header: &str,
    key: &VerifyKey,
    stream: &str,
    scope: &str,
    now: u64,
) -> Result<()> {
    let claim: Claim = serde_json::from_slice(&unb64(header)?)?;
    let b: ReadBody = claim.open(KIND_READ, key)?;
    if b.stream != stream
        || b.scope != scope
        || b.ts + READ_SKEW_MS < now
        || b.ts > now + READ_SKEW_MS
    {
        return invalid("read authorization does not cover this request");
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OpKind {
    Change,
    Snapshot,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OpBody {
    pub stream: String,
    pub ver: String,
    pub kind: OpKind,
    /// Snapshot only: ids of the ops merged into it. Nodes may delete exactly these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<String>,
    pub iv: String,
    pub ct: String,
}

fn aad(stream: &str, ver: &str, kind: &OpKind) -> Vec<u8> {
    let mut t = Transcript::new("haystash-op-aad:v3");
    t.str(stream).str(ver).str(if *kind == OpKind::Snapshot {
        "snapshot"
    } else {
        "change"
    });
    t.into_bytes()
}

/// **Rule N.** A node stores an op iff it is an `op` claim signed by the stream's own key.
pub fn check_op(op: &Claim, stream_key: &VerifyKey) -> Result<OpBody> {
    let body: OpBody = op.open(KIND_OP, stream_key)?;
    if body.stream != stream_id_of(&stream_key.id())
        || !crate::hlc::valid_version(&body.ver)
        || body.covers.len() > 20_000
        || body.iv.len() != 16
    {
        return invalid("op does not belong to this stream");
    }
    if body.kind == OpKind::Change && !body.covers.is_empty() {
        return invalid("only snapshots cover other ops");
    }
    Ok(body)
}

// ---- payloads (inside the ciphertext) ----------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Body {
    Changes {
        c: Vec<DocChange>,
    },
    Snapshot {
        s: DocStore,
        #[serde(default)]
        r: Vec<RawEntry>,
    },
    Raw {
        r: String,
    },
    Rotate {
        next: String,
    },
    /// Compaction whose state lives in an erasure-coded archive spread across nodes.
    Archived {
        archive: String,
        k: u8,
        m: u8,
        len: u64,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RawEntry {
    pub ver: String,
    pub author: String,
    pub data: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRef {
    pub archive: String,
    pub k: u8,
    pub m: u8,
    pub len: u64,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    /// Optional authorship: the author's public key and an `author` claim by it (Rule R′).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    a: Option<(String, Claim)>,
    b: String,
}

#[derive(Serialize, Deserialize)]
struct AuthorBody {
    stream: String,
    ver: String,
    digest: String,
}

/// Who is writing: a user's identity signing key. Readers learn the key's id; mapping ids to
/// people is done against a key-transparency-verified member list, never by trusting a name.
pub struct Author<'a> {
    pub key: &'a SigningKey,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ingest {
    Applied,
    Duplicate,
}

#[derive(Serialize, Deserialize, Default)]
pub struct ReplicaState {
    pub ops: Vec<Claim>,
    pub outbox: Vec<String>,
    pub cursors: BTreeMap<String, u64>,
}

/// Sans-IO replica of one stream: encryption, authorship, merge, outbox, quorum, compaction.
pub struct Replica {
    pub keys: StreamKeys,
    pub store: DocStore,
    pub raw: Vec<RawEntry>,
    pub rotated_to: Option<String>,
    /// Ops that failed Rule R (tampered, swapped or forged) — never applied.
    pub rejected: u64,
    pub cursors: BTreeMap<String, u64>,
    pending_archives: BTreeMap<String, ArchiveRef>,
    ops: BTreeMap<String, (Claim, OpBody)>,
    outbox: BTreeMap<String, Claim>,
    acks: BTreeMap<String, BTreeSet<String>>,
}

impl Replica {
    pub fn new(keys: StreamKeys) -> Self {
        Replica {
            keys,
            store: DocStore::default(),
            raw: vec![],
            rotated_to: None,
            rejected: 0,
            cursors: BTreeMap::new(),
            pending_archives: BTreeMap::new(),
            ops: BTreeMap::new(),
            outbox: BTreeMap::new(),
            acks: BTreeMap::new(),
        }
    }

    pub fn id(&self) -> &str {
        &self.keys.id
    }

    fn seal(
        &self,
        clock: &mut HybridClock,
        kind: OpKind,
        covers: Vec<String>,
        body: &Body,
        author: Option<&Author>,
    ) -> Result<(Claim, OpBody)> {
        let ver = clock.tick_for(&self.keys.id);
        let b = serde_json::to_string(body)?;
        let a = author.map(|au| {
            let digest = b64(&crypto::sha256(b.as_bytes()));
            (
                b64(au.key.public()),
                Claim::sign(
                    au.key,
                    KIND_AUTHOR,
                    &AuthorBody {
                        stream: self.keys.id.clone(),
                        ver: ver.clone(),
                        digest,
                    },
                ),
            )
        });
        let plain = serde_json::to_vec(&Payload { a, b })?;
        let (iv, ct) = crypto::seal(
            &self.keys.content,
            &crypto::pad(&plain),
            &aad(&self.keys.id, &ver, &kind),
        );
        let ob = OpBody {
            stream: self.keys.id.clone(),
            ver,
            kind,
            covers,
            iv: b64(&iv),
            ct: b64(&ct),
        };
        Ok((self.keys.sign_claim(KIND_OP, &ob), ob))
    }

    /// Record an op this replica just sealed. No re-verification: we hold the plaintext.
    fn commit(
        &mut self,
        sealed: (Claim, OpBody),
        body: Body,
        author: Option<&Author>,
    ) -> Result<Claim> {
        let (op, ob) = sealed;
        let by = author
            .map(|a| crypto::key_id(a.key.public()))
            .unwrap_or_default();
        self.apply(&ob, body, by)?;
        let id = op.id();
        self.ops.insert(id.clone(), (op.clone(), ob));
        self.outbox.insert(id, op.clone());
        Ok(op)
    }

    /// Record document changes locally (instantly visible) and queue them for sync.
    pub fn change(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        changes: Vec<DocChange>,
    ) -> Result<Claim> {
        if changes.is_empty() {
            return invalid("no changes");
        }
        let body = Body::Changes { c: changes };
        let sealed = self.seal(clock, OpKind::Change, vec![], &body, author)?;
        self.commit(sealed, body, author)
    }

    /// Store a secret inside this stream's ciphertext (rule M4: e.g. child stream keys).
    pub fn write_secret(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        col: &str,
        doc: &str,
        mut fields: serde_json::Map<String, Value>,
        secret: &Secret,
    ) -> Result<Claim> {
        fields.insert("secret".into(), Value::String(b64(secret.bytes())));
        self.change(clock, author, vec![DocChange::set(col, doc, fields)])
    }

    /// Read back a secret stored with `write_secret`.
    pub fn read_secret(&self, col: &str, doc: &str) -> Option<Secret> {
        let d = self.store.get(col, doc)?;
        Some(Secret::from_bytes(
            unb64_fixed(d.get("secret")?.as_str()?).ok()?,
        ))
    }

    /// Opaque payload for other engines (SQLite changesets, Yjs/Automerge updates, ...).
    pub fn append_raw(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        data: &[u8],
    ) -> Result<Claim> {
        let body = Body::Raw { r: b64(data) };
        let sealed = self.seal(clock, OpKind::Change, vec![], &body, author)?;
        self.commit(sealed, body, author)
    }

    /// Point this stream at its successor (after a member was removed).
    pub fn rotate(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        next: &str,
    ) -> Result<Claim> {
        let body = Body::Rotate { next: next.into() };
        let sealed = self.seal(clock, OpKind::Change, vec![], &body, author)?;
        self.commit(sealed, body, author)
    }

    /// Compact: one encrypted snapshot replaces every op currently known.
    pub fn snapshot(&mut self, clock: &mut HybridClock, author: Option<&Author>) -> Result<Claim> {
        let covers: Vec<String> = self.ops.keys().cloned().collect();
        let body = Body::Snapshot {
            s: self.store.clone(),
            r: self.raw.clone(),
        };
        let sealed = self.seal(clock, OpKind::Snapshot, covers, &body, author)?;
        self.compact(&sealed.1);
        self.commit(sealed, body, author)
    }

    /// Carry another replica's full state into this one as a snapshot (key rotation).
    pub fn copy_from(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        other: &Replica,
    ) -> Result<Claim> {
        self.store.merge(&other.store);
        self.raw.extend(other.raw.iter().cloned());
        self.snapshot(clock, author)
    }

    /// **Rule R / R′.** Apply an op only if it is a claim by this stream's key, the content id
    /// matches, the AEAD opens under this stream's content key, and any authorship verifies.
    pub fn ingest(&mut self, op: Claim) -> Result<Ingest> {
        let id = op.id();
        if self.ops.contains_key(&id) {
            return Ok(Ingest::Duplicate);
        }
        let opened = self.open_op(&op).and_then(|(ob, body, by)| {
            self.apply(&ob, body, by)?;
            Ok(ob)
        });
        match opened {
            Ok(ob) => {
                self.compact(&ob);
                self.ops.insert(id, (op, ob));
                Ok(Ingest::Applied)
            }
            Err(e) => {
                self.rejected += 1;
                Err(e)
            }
        }
    }

    /// A snapshot replaces exactly the ops it lists.
    fn compact(&mut self, ob: &OpBody) {
        if ob.kind == OpKind::Snapshot {
            for c in &ob.covers {
                self.ops.remove(c);
                self.outbox.remove(c);
                self.acks.remove(c);
            }
        }
    }

    /// Rule R and R′: verify the claim, decrypt, verify authorship. Pure checks, no state change.
    fn open_op(&self, op: &Claim) -> Result<(OpBody, Body, String)> {
        let ob = check_op(op, &self.keys.verify)?;
        let iv: [u8; 12] = unb64_fixed(&ob.iv)?;
        let padded = crypto::open(
            &self.keys.content,
            &iv,
            &unb64(&ob.ct)?,
            &aad(&ob.stream, &ob.ver, &ob.kind),
        )?;
        let payload: Payload = serde_json::from_slice(crypto::unpad(&padded)?)?;
        let author = match &payload.a {
            Some((key, claim)) => {
                let vk = VerifyKey::from_bytes(&unb64(key)?)?;
                let a: AuthorBody = claim
                    .open(KIND_AUTHOR, &vk)
                    .map_err(|_| Error::Crypto("forged authorship"))?;
                if a.stream != ob.stream
                    || a.ver != ob.ver
                    || a.digest != b64(&crypto::sha256(payload.b.as_bytes()))
                {
                    return Err(Error::Crypto("authorship does not match this op"));
                }
                vk.id()
            }
            None => String::new(),
        };
        Ok((ob, serde_json::from_str::<Body>(&payload.b)?, author))
    }

    /// Merge a verified (or self-written) payload into the state.
    fn apply(&mut self, ob: &OpBody, body: Body, author: String) -> Result<()> {
        match (&ob.kind, body) {
            (OpKind::Change, Body::Changes { c }) => self.store.apply(&c, &ob.ver, &author),
            (OpKind::Change, Body::Raw { r }) => {
                unb64(&r)?;
                self.raw.push(RawEntry {
                    ver: ob.ver.clone(),
                    author,
                    data: r,
                });
                self.raw.sort_by(|a, b| a.ver.cmp(&b.ver));
                self.raw.dedup();
            }
            (OpKind::Change, Body::Rotate { next }) => {
                if valid_stream_id(&next) {
                    self.rotated_to = Some(next);
                }
            }
            (OpKind::Snapshot, Body::Snapshot { s, r }) => {
                self.store.merge(&s);
                self.raw.extend(r);
                self.raw.sort_by(|a, b| a.ver.cmp(&b.ver));
                self.raw.dedup();
            }
            (OpKind::Snapshot, Body::Archived { archive, k, m, len }) => {
                self.pending_archives
                    .insert(archive.clone(), ArchiveRef { archive, k, m, len });
            }
            _ => return Err(Error::Crypto("op kind does not match its payload")),
        }
        Ok(())
    }

    // ---- erasure-coded compaction ----------------------------------------------------------

    fn archive_aad(&self, len: usize) -> Vec<u8> {
        let mut t = Transcript::new("haystash-archive:v3");
        t.str(&self.keys.id).field(&(len as u64).to_be_bytes());
        t.into_bytes()
    }

    /// Step 1: encrypt the whole state and split it into `k + m` signed shards.
    pub fn build_archive(&self, k: u8, m: u8) -> Result<(ArchiveRef, Vec<Claim>)> {
        let padded = crypto::pad(&serde_json::to_vec(&Body::Snapshot {
            s: self.store.clone(),
            r: self.raw.clone(),
        })?);
        let (iv, ct) = crypto::seal(&self.keys.content, &padded, &self.archive_aad(padded.len()));
        let blob = [iv.to_vec(), ct].concat();
        let shards = crate::shards::encode(&self.keys, &blob, k, m)?;
        Ok((
            ArchiveRef {
                archive: crate::shards::archive_id(&blob),
                k,
                m,
                len: blob.len() as u64,
            },
            shards,
        ))
    }

    /// Step 2 (after the shards are stored): a snapshot pointing at the archive.
    pub fn archive_pointer(
        &mut self,
        clock: &mut HybridClock,
        author: Option<&Author>,
        a: &ArchiveRef,
    ) -> Result<Claim> {
        let covers: Vec<String> = self.ops.keys().cloned().collect();
        let body = Body::Archived {
            archive: a.archive.clone(),
            k: a.k,
            m: a.m,
            len: a.len,
        };
        let sealed = self.seal(clock, OpKind::Snapshot, covers, &body, author)?;
        self.compact(&sealed.1);
        let op = self.commit(sealed, body, author)?;
        self.pending_archives.remove(&a.archive); // we wrote it; we already hold this state
        Ok(op)
    }

    pub fn pending_archives(&self) -> Vec<ArchiveRef> {
        self.pending_archives.values().cloned().collect()
    }

    /// Merge an archive rebuilt from shards (each shard verified under this stream's key).
    pub fn apply_shards(&mut self, archive: &str, shards: &[Claim]) -> Result<()> {
        let parts: Vec<Shard> = shards
            .iter()
            .filter_map(|c| crate::shards::check_shard(c, &self.keys.verify).ok())
            .filter(|s| s.archive == archive)
            .collect();
        let blob = crate::shards::decode(&parts)?;
        if blob.len() < 28 {
            return Err(Error::Crypto("archive too short"));
        }
        let padded = crypto::open(
            &self.keys.content,
            &blob[..12].try_into().unwrap(),
            &blob[12..],
            &self.archive_aad(blob.len() - 28),
        )?;
        match serde_json::from_slice::<Body>(crypto::unpad(&padded)?)? {
            Body::Snapshot { s, r } => {
                self.store.merge(&s);
                self.raw.extend(r);
                self.raw.sort_by(|a, b| a.ver.cmp(&b.ver));
                self.raw.dedup();
            }
            _ => return Err(Error::Crypto("archive is not a snapshot")),
        }
        self.pending_archives.remove(archive);
        Ok(())
    }

    // ---- sync bookkeeping ------------------------------------------------------------------

    pub fn observe_into(&self, clock: &mut HybridClock) {
        if let Some(max) = self.ops.values().map(|o| o.1.ver.as_str()).max() {
            clock.observe(max);
        }
    }
    pub fn pending(&self) -> Vec<Claim> {
        self.outbox.values().cloned().collect()
    }
    pub fn pending_count(&self) -> usize {
        self.outbox.len()
    }
    pub fn is_pending(&self, id: &str) -> bool {
        self.outbox.contains_key(id)
    }
    /// Record a verified receipt from `node`. Returns true once the op reached `quorum`.
    pub fn ack(&mut self, id: &str, node: &str, quorum: usize) -> bool {
        let acks = self.acks.entry(id.to_string()).or_default();
        acks.insert(node.to_string());
        if acks.len() >= quorum {
            self.outbox.remove(id);
            self.acks.remove(id);
        }
        !self.outbox.contains_key(id)
    }
    pub fn op_count(&self) -> usize {
        self.ops.len()
    }
    pub fn ops(&self) -> impl Iterator<Item = &Claim> {
        self.ops.values().map(|o| &o.0)
    }
    pub fn export(&self) -> ReplicaState {
        ReplicaState {
            ops: self.ops.values().map(|o| o.0.clone()).collect(),
            outbox: self.outbox.keys().cloned().collect(),
            cursors: self.cursors.clone(),
        }
    }
    pub fn import(keys: StreamKeys, state: ReplicaState) -> Result<Self> {
        let mut r = Replica::new(keys);
        let outbox: BTreeSet<String> = state.outbox.into_iter().collect();
        for op in state.ops {
            let id = op.id();
            r.ingest(op.clone())?;
            if outbox.contains(&id) {
                r.outbox.insert(id, op);
            }
        }
        r.cursors = state.cursors;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(doc: &str, k: &str, v: Value) -> DocChange {
        DocChange::set("notes", doc, [(k.to_string(), v)])
    }

    #[test]
    fn rule_r_rejects_everything_not_written_with_the_stream_key() {
        let keys = StreamKeys::generate();
        let mut a = Replica::new(keys.clone());
        let mut c = HybridClock::random();
        let op = a
            .change(&mut c, None, vec![set("n", "x", json!(1))])
            .unwrap();
        let op2 = a
            .change(&mut c, None, vec![set("n", "x", json!(2))])
            .unwrap();
        let mut fresh = Replica::new(keys.clone());
        // A node swaps the body of one op into another's envelope.
        let mut swapped = op.clone();
        swapped.body = op2.body.clone();
        assert!(fresh.ingest(swapped).is_err());
        // A different stream key signs a perfectly well-formed op for this stream.
        let other = StreamKeys::generate();
        let mut forged_body: OpBody = op.open(KIND_OP, keys.verify_key()).unwrap();
        forged_body.ver = c.tick_for(&keys.id);
        assert!(fresh
            .ingest(other.sign_claim(KIND_OP, &forged_body))
            .is_err());
        // The stream key re-signs ciphertext under a different version: AEAD binds the version.
        let mut relabel: OpBody = op2.open(KIND_OP, keys.verify_key()).unwrap();
        relabel.ver = c.tick_for(&keys.id);
        assert!(fresh.ingest(keys.sign_claim(KIND_OP, &relabel)).is_err());
        assert_eq!(fresh.rejected, 3);
        fresh.ingest(op).unwrap();
        assert_eq!(fresh.store.get("notes", "n").unwrap()["x"], json!(1));
    }

    #[test]
    fn authorship_is_verified_inside_the_ciphertext() {
        let keys = StreamKeys::generate();
        let alice = SigningKey::generate();
        let mut r = Replica::new(keys.clone());
        let mut c = HybridClock::random();
        r.change(
            &mut c,
            Some(&Author { key: &alice }),
            vec![set("n", "x", json!(1))],
        )
        .unwrap();
        assert_eq!(
            r.store.state("notes", "n").unwrap().last_write().unwrap().1,
            crypto::key_id(alice.public())
        );
    }

    #[test]
    fn snapshot_compacts_and_keeps_late_ops() {
        let keys = StreamKeys::generate();
        let (mut a, mut b) = (Replica::new(keys.clone()), Replica::new(keys.clone()));
        let (mut ca, mut cb) = (
            HybridClock::new("devA").unwrap(),
            HybridClock::new("devB").unwrap(),
        );
        for i in 0..40 {
            a.change(
                &mut ca,
                None,
                vec![set(&format!("d{}", i % 7), "v", json!(i))],
            )
            .unwrap();
        }
        let late = b
            .change(&mut cb, None, vec![set("late", "v", json!("kept"))])
            .unwrap();
        let snap = a.snapshot(&mut ca, None).unwrap();
        assert_eq!(a.op_count(), 1);
        let mut fresh = Replica::new(keys);
        fresh.ingest(snap).unwrap();
        fresh.ingest(late.clone()).unwrap();
        a.ingest(late).unwrap();
        assert_eq!(fresh.store, a.store);
        assert_eq!(fresh.store.doc_count(), 8);
    }

    #[test]
    fn archive_rebuilds_from_any_k_shards() {
        let keys = StreamKeys::generate();
        let mut a = Replica::new(keys.clone());
        let mut c = HybridClock::random();
        for i in 0..30 {
            a.change(&mut c, None, vec![set(&format!("d{i}"), "v", json!(i))])
                .unwrap();
        }
        let (aref, shards) = a.build_archive(3, 2).unwrap();
        let ptr = a.archive_pointer(&mut c, None, &aref).unwrap();
        let mut fresh = Replica::new(keys);
        fresh.ingest(ptr).unwrap();
        fresh
            .apply_shards(
                &aref.archive,
                &[shards[4].clone(), shards[1].clone(), shards[2].clone()],
            )
            .unwrap();
        assert_eq!(fresh.store, a.store);
        assert!(fresh.pending_archives().is_empty());
    }

    #[test]
    fn quorum_and_persistence() {
        let keys = StreamKeys::generate();
        let mut a = Replica::new(keys.clone());
        let mut c = HybridClock::random();
        let op = a
            .change(&mut c, None, vec![set("n", "x", json!(1))])
            .unwrap();
        a.append_raw(&mut c, None, b"yjs-update").unwrap();
        assert!(!a.ack(&op.id(), "n1", 2));
        assert!(!a.ack(&op.id(), "n1", 2), "same node twice doesn't count");
        assert!(a.ack(&op.id(), "n2", 2));
        let restored = Replica::import(keys, a.export()).unwrap();
        assert_eq!(restored.store, a.store);
        assert_eq!(restored.pending_count(), 1);
    }

    #[test]
    fn read_authorization_is_bound_to_stream_scope_and_time() {
        let keys = StreamKeys::generate();
        let now = 1_800_000_000_000;
        let h = keys.read_auth("read", now);
        check_read(&h, keys.verify_key(), &keys.id, "read", now).unwrap();
        assert!(check_read(&h, keys.verify_key(), &keys.id, "subscribe", now).is_err());
        assert!(check_read(
            &h,
            keys.verify_key(),
            &keys.id,
            "read",
            now + READ_SKEW_MS + 1
        )
        .is_err());
        let other = StreamKeys::generate();
        assert!(check_read(&h, other.verify_key(), &other.id, "read", now).is_err());
    }
}
