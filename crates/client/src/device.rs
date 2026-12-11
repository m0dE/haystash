//! A device: one of the customer's own. And the root key, which can always admit a new one.

use crate::http::Http;
use crate::vault::Vault;
use crate::{Error, Result};
use haystash_core::approval::{
    approval_code_matches, approval_context, full_approval_code, split_approval_code,
    ApprovalSecret,
};
use haystash_core::crypto::{self, key_id};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_log::api::ReadReply;
use haystash_log::entry::*;
use haystash_log::ids::b64bytes;
use haystash_log::keys::{self, Identity, KeyRing};
use haystash_log::state::{LogState, Resume, Role, SnapshotAt, What};
use haystash_log::H32;
use serde::{Deserialize, Serialize};

/// How many records one request asks for.
const PAGE: u64 = 500;
/// How often an entry is made again because the log moved while it was on its way.
const TRIES: usize = 5;

/// One thing the log holds, in the log's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Where it is in the log. Positions only grow: an app that stores the position of the
    /// last item it applied can skip anything handed to it twice.
    pub position: u64,
    /// The entry's id.
    pub id: H32,
    /// The store's clock when it took the entry. Information only.
    pub at_ms: u64,
    /// Key id of who signed it.
    pub author: String,
    pub kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A device's change. `mine` is the ticket [`Device::write`] returned, if this device
    /// wrote it.
    Change { bytes: Vec<u8>, mine: Option<u64> },
    /// New data from a sender. `from` is the label the sender was added with. A store that
    /// misbehaves can show one delivery twice; the two have the same `id`.
    Delivery { from: String, bytes: Vec<u8> },
    /// Replace the app's state with this one: the state after every entry up to `position`.
    /// A new device starts with it; so does a device that was away while the log was trimmed.
    /// Changes of this device's that are inside the snapshot are not handed over one by one:
    /// what is still on its way afterwards is what [`Device::unsent`] lists.
    Snapshot { bytes: Vec<u8> },
    /// The lists of devices and senders changed. See [`Device::members`].
    Members,
    /// An entry that counts but does not open. Its author sealed it wrongly.
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    pub id: String,
    pub role: Role,
    pub removed: bool,
}

/// What a new device shows the device that will approve it. Not secret.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JoinRequest {
    #[serde(with = "b64bytes")]
    pub sign_pub: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub box_pub: Vec<u8>,
}

/// A new device between asking to join and being welcomed.
pub struct Joining {
    me: Identity,
    secret: ApprovalSecret,
}

#[derive(Serialize, Deserialize)]
struct Welcome {
    log: H32,
    url: String,
    store: String,
    /// The latest control entry the approving device held, at or after the one that admits
    /// the new device. The new device takes no control line that does not hold it.
    control: H32,
}

fn welcome_context(device: &str, secret: &ApprovalSecret) -> String {
    approval_context(device, "haystash-log/welcome", secret)
}

impl Joining {
    /// New keys for a new device. Returns the request to hand to an approving device (by
    /// whatever channel the app has) and the code a person reads from this device and types
    /// into the approving one. The code is what ties the two together: nobody who relays the
    /// request can swap in a key of their own, or answer with a log of their own.
    pub fn start() -> (Joining, JoinRequest, String) {
        let me = Identity::generate();
        let secret = ApprovalSecret::random();
        let request = JoinRequest {
            sign_pub: me.signing.public().to_vec(),
            box_pub: me.boxk.public().to_vec(),
        };
        let code = full_approval_code(&request.sign_pub, &request.box_pub, &secret);
        (Joining { me, secret }, request, code)
    }

    /// Take the approving device's answer ([`Device::approve`]). The first
    /// [`sync`](Device::sync) then brings the data.
    pub fn finish(self, welcome: &[u8], vault: Box<dyn Vault>) -> Result<Device> {
        let context = welcome_context(&self.me.id(), &self.secret);
        let plain = crypto::box_open(&self.me.boxk, welcome, &context)
            .map_err(|_| Error::Bad("the welcome is not for this device and code".into()))?;
        let w: Welcome = serde_json::from_slice(&plain).map_err(bad)?;
        Device::fresh(&w.url, w.store, w.log, self.me, Some(w.control), vault)
    }
}

/// The key made with the log. It can always admit a new device, so the data survives the loss
/// of every device. Whoever holds it can read everything: keep it offline.
pub struct RootKey {
    log: H32,
    me: Identity,
}

impl RootKey {
    pub fn log(&self) -> H32 {
        self.log
    }

    /// One line of text to print or store.
    pub fn export(&self) -> String {
        let (sign, boxk) = self.me.seeds();
        let mut raw = self.log.0.to_vec();
        raw.extend_from_slice(&sign);
        raw.extend_from_slice(&boxk);
        let text = format!("haystash-root-{}", b64(&raw));
        crypto::wipe(&mut raw);
        text
    }

    pub fn parse(text: &str) -> Result<RootKey> {
        let raw = text
            .trim()
            .strip_prefix("haystash-root-")
            .and_then(|t| unb64(t).ok())
            .filter(|r| r.len() == 96)
            .ok_or_else(|| Error::Bad("not a root key".into()))?;
        let part = |i: usize| -> [u8; 32] { raw[i * 32..(i + 1) * 32].try_into().unwrap() };
        Ok(RootKey {
            log: H32(part(0)),
            me: Identity::from_seeds(&part(1), &part(2)),
        })
    }

    /// Admit a new device with the admin right, on the root key's own word. The first
    /// [`sync`](Device::sync) of the device returned brings the data.
    pub async fn recover(&self, store_url: &str, vault: Box<dyn Vault>) -> Result<Device> {
        let http = Http::new(store_url);
        let store = key_id(&http.info().await?.key);
        let device = Identity::generate();
        let path = format!("/v1/logs/{}/control", self.log);
        for _ in 0..TRIES {
            let line: ReadReply = removed(http.get(&self.me.signing, &store, &path).await)?;
            let tip = tip_of(self.log, &line.records)?;
            let mut ring = KeyRing::new();
            take_secrets(&mut ring, &self.log, &self.me, &line.records, &tip);
            let ops = vec![Op::AddDevice {
                sign_pub: device.signing.public().to_vec(),
                box_pub: device.boxk.public().to_vec(),
                admin: true,
                secrets: ring.seal_all_to(&self.log, &device.id(), device.boxk.public())?,
            }];
            let entry = keys::control(&self.me.signing, &self.log, &tip.control_tip(), None, ops);
            match http.append(&self.log, &entry).await {
                Ok(_) => {
                    let admitted = Some(entry_id(&entry)?);
                    return Device::fresh(store_url, store, self.log, device, admitted, vault);
                }
                Err(Error::Refused { code, .. }) if code == "stale-control" => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Bad("the lists kept changing; try again".into()))
    }
}

/// The state the control line gives at its end, checked from the log id.
pub(crate) fn tip_of(log: H32, line: &[Record]) -> Result<LogState> {
    let last = line
        .last()
        .ok_or_else(|| Error::Store("an empty control line".into()))?;
    let at = Resume {
        position: last.position,
        head: last.head,
        control_at: entry_id(&last.entry)?,
    };
    Ok(LogState::resume(log, line, at)?)
}

fn body<T: serde::de::DeserializeOwned>(claim: &Claim) -> Option<T> {
    serde_json::from_slice(&unb64(&claim.body).ok()?).ok()
}

/// Take every epoch secret a control line seals to `me`. `tip` has verified the line.
fn take_secrets(ring: &mut KeyRing, log: &H32, me: &Identity, line: &[Record], tip: &LogState) {
    let id = me.id();
    for rec in line {
        if rec.entry.kind == KIND_GENESIS {
            let genesis = body::<GenesisBody>(&rec.entry);
            if let Some(g) = genesis.filter(|g| g.epoch.secrets.iter().any(|s| s.to == id)) {
                let _ = keys::open_genesis(ring, me, &g);
            }
        } else if let Some(c) = body::<ControlBody>(&rec.entry) {
            take_ops(ring, log, me, &c.ops, &tip.epoch_pubs());
        }
    }
}

/// Take the secrets `ops` seal to `me`: every epoch's when `me` is added, each new epoch's.
fn take_ops(ring: &mut KeyRing, log: &H32, me: &Identity, ops: &[Op], pubs: &[&[u8]]) {
    let id = me.id();
    for op in ops {
        let taken = match op {
            Op::AddDevice {
                sign_pub, secrets, ..
            } if key_id(sign_pub) == id => ring.absorb_added(log, me, secrets, pubs),
            Op::Epoch(e) if !ring.has(e.epoch) && e.secrets.iter().any(|s| s.to == id) => {
                ring.absorb_epoch(log, me, e)
            }
            _ => Ok(()),
        };
        if let Err(e) = taken {
            // Whoever wrote the entry sealed it wrongly. What is sealed under that epoch will
            // be handed to the app as unreadable.
            tracing::warn!("a secret sealed to this device does not open: {e}");
        }
    }
}

fn bad(e: impl ToString) -> Error {
    Error::Bad(e.to_string())
}

fn vault_err(e: impl ToString) -> Error {
    Error::Vault(e.to_string())
}

/// A store that says this key may not ask is saying the key was removed.
fn removed<T>(r: Result<T>) -> Result<T> {
    match r {
        Err(Error::Refused { code, .. })
            if code == "forbidden" || code == "removed" || code == "unknown-signer" =>
        {
            Err(Error::Removed)
        }
        r => r,
    }
}

/// A snapshot blob: the log's state at a position, then the app's state there.
fn frame(state: &LogState, app: &[u8]) -> Vec<u8> {
    let state = serde_json::to_vec(state).expect("a state serializes");
    let mut out = (state.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&state);
    out.extend_from_slice(app);
    out
}

fn unframe(blob: &[u8]) -> Option<(LogState, Vec<u8>)> {
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    let state = serde_json::from_slice(blob.get(4..4 + len)?).ok()?;
    Some((state, blob[4 + len..].to_vec()))
}

/// The log's state and this device's keys at one position.
#[derive(Serialize, Deserialize, Clone)]
struct At {
    state: LogState,
    ring: Vec<(u32, String)>,
}

/// A change this device wrote that the app has not yet been handed back from the log.
#[derive(Serialize, Deserialize)]
struct Unsent {
    ticket: u64,
    #[serde(with = "b64bytes")]
    bytes: Vec<u8>,
    /// Which of this device's changes it is: its first, its second … Given when it is first
    /// sealed and kept if it has to be sealed again, so that of all the entries ever made for
    /// one change, only one can count.
    n: Option<u64>,
    /// Once sealed, it is saved before it is sent, so a retry sends the same entry.
    sealed: Option<Sealed>,
    /// Read back from the log, where it counted. It stays here until the next
    /// [`Device::ack`], so that after a restart before then it is known as this device's
    /// again. Not saved: a restart reads it back anew.
    #[serde(skip)]
    read: bool,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    id: H32,
    entry: Claim,
}

/// Everything the vault holds.
#[derive(Serialize, Deserialize)]
struct Saved {
    url: String,
    /// Key id of the store: requests are signed for it.
    store: String,
    log: H32,
    sign_seed: String,
    box_seed: String,
    /// A control entry the log's control line must hold: the one this device was admitted
    /// by, or a later one. `None` for a log's first device.
    admitted: Option<H32>,
    /// Where the app has got to ([`Device::ack`]). `None` until the first one.
    at: Option<At>,
    unsent: Vec<Unsent>,
    next_ticket: u64,
}

pub struct Device {
    vault: Box<dyn Vault>,
    http: Http,
    me: Identity,
    id: String,
    /// What the vault holds. `unsent` is kept current here and written with every save.
    saved: Saved,
    /// The log as far as this device has read it, which may be ahead of `saved.at`.
    state: Option<LogState>,
    ring: KeyRing,
    /// After starting from a snapshot: the snapshot entry that must turn up in the log.
    expect: Option<SnapshotAt>,
    /// Read, not yet handed to the app.
    out: Vec<Item>,
}

impl Device {
    // ---- starting --------------------------------------------------------------------------

    /// Create a log at the store, with this device as its first. The root key is returned
    /// once: the app keeps it somewhere that is not this device.
    pub async fn create(
        store_url: &str,
        vault: Box<dyn Vault>,
        create_token: Option<&str>,
    ) -> Result<(Device, RootKey)> {
        let http = Http::new(store_url);
        let store = key_id(&http.info().await?.key);
        let (root, me) = (Identity::generate(), Identity::generate());
        let (genesis, log, ring) = keys::new_log(&root, &me)?;
        http.create(&genesis, create_token).await?;
        let first = Record {
            position: 1,
            at_ms: 0,
            control_before: 0,
            head: chain(&log, &H32::ZERO, 1, &log),
            entry: genesis,
        };
        let mut device = Device::fresh(store_url, store, log, me, None, vault)?;
        device.state = Some(LogState::genesis(log, &first)?);
        device.ring = ring;
        device.ack()?;
        Ok((device, RootKey { log, me: root }))
    }

    /// A device that holds its keys and nothing of the log yet.
    fn fresh(
        url: &str,
        store: String,
        log: H32,
        me: Identity,
        admitted: Option<H32>,
        vault: Box<dyn Vault>,
    ) -> Result<Device> {
        let (sign, boxk) = me.seeds();
        let saved = Saved {
            url: url.trim_end_matches('/').to_string(),
            store,
            log,
            sign_seed: b64(&sign),
            box_seed: b64(&boxk),
            admitted,
            at: None,
            unsent: Vec::new(),
            next_ticket: 1,
        };
        let device = Device {
            http: Http::new(url),
            id: me.id(),
            me,
            vault,
            saved,
            state: None,
            ring: KeyRing::new(),
            expect: None,
            out: Vec::new(),
        };
        device.save()?;
        Ok(device)
    }

    /// Open the device the vault holds. `None` if the vault is empty. Needs no network: a
    /// device can be opened and written to while the store cannot be reached.
    pub fn open(vault: Box<dyn Vault>) -> Result<Option<Device>> {
        let Some(bytes) = vault.load().map_err(vault_err)? else {
            return Ok(None);
        };
        let saved: Saved = serde_json::from_slice(&bytes).map_err(vault_err)?;
        let seed = |s: &str| haystash_core::encoding::unb64_fixed::<32>(s).map_err(vault_err);
        let me = Identity::from_seeds(&seed(&saved.sign_seed)?, &seed(&saved.box_seed)?);
        let (state, ring) = match &saved.at {
            Some(at) => (Some(at.state.clone()), KeyRing::import(&at.ring)?),
            None => (None, KeyRing::new()),
        };
        Ok(Some(Device {
            http: Http::new(&saved.url),
            id: me.id(),
            me,
            vault,
            saved,
            state,
            ring,
            expect: None,
            out: Vec::new(),
        }))
    }

    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.saved).expect("the saved state serializes");
        self.vault.save(&bytes).map_err(vault_err)
    }

    // ---- what the device knows -------------------------------------------------------------

    /// This device's key id.
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn log(&self) -> H32 {
        self.saved.log
    }
    /// How far this device has read.
    pub fn position(&self) -> u64 {
        self.state.as_ref().map_or(0, |s| s.position())
    }
    /// Tickets of the changes written here that are not yet in the log.
    pub fn unsent(&self) -> Vec<u64> {
        let waiting = self.saved.unsent.iter().filter(|u| !u.read);
        waiting.map(|u| u.ticket).collect()
    }
    /// Devices, senders and the root, as of the last sync.
    pub fn members(&self) -> Vec<MemberInfo> {
        let members = self.state.iter().flat_map(|s| s.members());
        members
            .map(|(id, m)| MemberInfo {
                id: id.clone(),
                role: m.role.clone(),
                removed: m.removed,
            })
            .collect()
    }
    /// Was this device removed from the log?
    pub fn removed(&self) -> bool {
        let me = self.state.as_ref().and_then(|s| s.member(&self.id));
        me.is_some_and(|m| m.removed)
    }

    fn started(&self) -> Result<&LogState> {
        self.state
            .as_ref()
            .ok_or_else(|| Error::Bad("sync first".into()))
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        removed(
            self.http
                .get(&self.me.signing, &self.saved.store, path)
                .await,
        )
    }

    // ---- reading and writing ---------------------------------------------------------------

    /// Queue a change. It is saved in the vault at once and sent on the next
    /// [`sync`](Self::sync); it comes back as an [`Item`] at its place in the log, like
    /// everyone else's, marked with the ticket returned here. At most [`MAX_BODY`] bytes:
    /// anything larger goes in a blob ([`put_blob`](Self::put_blob)), with its reference here.
    pub fn write(&mut self, bytes: &[u8]) -> Result<u64> {
        if bytes.len() > MAX_BODY {
            return Err(Error::Bad(format!(
                "a change holds at most {MAX_BODY} bytes: put larger things in a blob"
            )));
        }
        let ticket = self.saved.next_ticket;
        self.saved.next_ticket += 1;
        self.saved.unsent.push(Unsent {
            ticket,
            bytes: bytes.to_vec(),
            n: None,
            sealed: None,
            read: false,
        });
        self.save()?;
        Ok(ticket)
    }

    /// Read what is new, send what is queued, and hand over the new items in the log's order.
    ///
    /// On an error nothing is handed over and nothing is lost: [`Error::Offline`] means try
    /// again later. The app applies the items, then calls [`ack`](Self::ack).
    pub async fn sync(&mut self) -> Result<Vec<Item>> {
        self.round(0).await
    }

    /// [`sync`](Self::sync), but if there is nothing new, wait up to `ms` for something.
    pub async fn wait(&mut self, ms: u64) -> Result<Vec<Item>> {
        self.round(ms).await
    }

    async fn round(&mut self, wait_ms: u64) -> Result<Vec<Item>> {
        if self.removed() && self.out.is_empty() {
            return Err(Error::Removed);
        }
        self.pull(0).await?;
        if !self.removed() {
            if self.saved.unsent.iter().any(|u| !u.read) {
                self.flush().await?;
                self.pull(0).await?;
            } else if wait_ms > 0 && self.out.is_empty() {
                self.pull(wait_ms).await?;
            }
        }
        Ok(std::mem::take(&mut self.out))
    }

    /// The app has applied every item handed to it. The device saves its place, so after a
    /// restart it reads on from here. Until then a restart hands the same items out again.
    pub fn ack(&mut self) -> Result<()> {
        // After a failed sync there are items read but not handed over: the place to save is
        // not known to be the app's, so keep the old one.
        if !self.out.is_empty() {
            return Ok(());
        }
        if let Some(state) = &self.state {
            self.saved.at = Some(At {
                state: state.clone(),
                ring: self.ring.export(),
            });
            self.saved.unsent.retain(|u| !u.read);
            self.save()?;
        }
        Ok(())
    }

    /// Read the log forward to its end.
    async fn pull(&mut self, wait_ms: u64) -> Result<()> {
        let mut wait = wait_ms;
        loop {
            if self.state.is_none() {
                self.restart().await?;
                wait = 0;
            }
            let at = self.position();
            let mut path = format!("/v1/logs/{}/entries?after={at}&limit={PAGE}", self.log());
            if wait > 0 {
                path.push_str(&format!("&wait_ms={wait}"));
                wait = 0;
            }
            let page: ReadReply = self.get(&path).await?;
            if page.status.position < at {
                return Err(Error::Store(format!(
                    "the store's log ends at {}, and this device has read to {at}",
                    page.status.position
                )));
            }
            if page.status.trimmed_to > at {
                // Entries this device has not read are gone: start again from the snapshot.
                self.restart().await?;
                continue;
            }
            for rec in &page.records {
                self.take(rec)?;
            }
            if self.position() >= page.status.position || self.removed() {
                break;
            }
            if page.records.is_empty() {
                return Err(Error::Store(
                    "the store withheld entries it says it has".into(),
                ));
            }
        }
        // Nothing is handed over on the word of a snapshot the log has not been seen to name.
        match self.expect {
            Some(_) if self.removed() => Err(Error::Removed),
            Some(_) => Err(Error::Store(
                "the snapshot this device started from is not in the log".into(),
            )),
            None => Ok(()),
        }
    }

    /// Start from the latest snapshot, or from the first entry if there is none. For a new
    /// device, and for one that was away while the log was trimmed past where it had read.
    ///
    /// Who is on the lists is taken from the control line, checked from the log id. The data
    /// is taken from the snapshot, which only a device could have sealed; and the entry that
    /// names it must then turn up in the log, signed by a device listed there
    /// (`self.expect`), or nothing is handed to the app.
    async fn restart(&mut self) -> Result<()> {
        let log = self.log();
        let line: ReadReply = self.get(&format!("/v1/logs/{log}/control")).await?;
        let tip = tip_of(log, &line.records)?;
        let held = |id: &H32| tip.control().iter().any(|c| c.1 == *id);
        if !self.saved.admitted.as_ref().is_none_or(held) {
            return Err(Error::Store(
                "the control line does not hold the entry this device was admitted by".into(),
            ));
        }
        let mut ring = self.ring.clone();
        take_secrets(&mut ring, &log, &self.me, &line.records, &tip);

        let Some(snap) = line.status.snapshot else {
            if self.state.is_some() {
                return Err(Error::Store(
                    "the store says the log was trimmed, and shows no snapshot".into(),
                ));
            }
            self.state = Some(LogState::genesis(log, &line.records[0])?);
            self.ring = ring;
            return Ok(());
        };
        let sealed = self
            .http
            .get_blob(&self.me.signing, &self.saved.store, &log, &snap.blob)
            .await;
        let sealed = match removed(sealed) {
            // A newer snapshot replaced it while we were asking. Nothing is wrong.
            Err(Error::Refused { .. }) => {
                return Err(Error::Offline(
                    "the snapshot changed while reading it".into(),
                ))
            }
            other => other?,
        };
        let not_named = || Error::Store("the snapshot is not what the store's status names".into());
        let plain = ring
            .open_blob(&log, snap.epoch, &snap.blob, &sealed)
            .map_err(|_| not_named())?;
        let (saved, app) = unframe(&plain).ok_or_else(not_named)?;
        let state = LogState::restore(saved, log, &line.records)?;
        if state.position() != snap.covers || state.chain_ref().head != snap.head {
            return Err(not_named());
        }
        if let Some(old) = &self.state {
            let (was, head) = (old.position(), old.chain_ref().head);
            if state.position() <= was || state.head_at(was).is_some_and(|h| h != head) {
                return Err(Error::Store(
                    "the snapshot does not continue the log this device has read".into(),
                ));
            }
        }
        // Whatever was read and not handed over is inside the snapshot.
        self.out.clear();
        self.out.push(Item {
            position: snap.covers,
            id: snap.blob,
            at_ms: 0,
            author: String::new(),
            kind: Kind::Snapshot { bytes: app },
        });
        self.state = Some(state);
        self.ring = ring;
        self.expect = Some(snap);
        Ok(())
    }

    /// Take the record at the next position.
    fn take(&mut self, rec: &Record) -> Result<()> {
        let state = self.state.as_mut().expect("pull starts the state");
        let a = state.accept(rec)?;
        if self.expect.is_some_and(|e| e.position == a.position) {
            if state.snapshot() != self.expect {
                return Err(Error::Store(
                    "the snapshot this device started from is not in the log".into(),
                ));
            }
            self.expect = None;
            // Changes of this device's that counted before the snapshot are inside it and
            // will not be read back. The log says how many of this device's changes have
            // counted, and each sealed change says which one it is.
            let counted = state.count(&self.id);
            let unsent = &mut self.saved.unsent;
            unsent.retain(|u| u.read || !u.n.is_some_and(|n| n <= counted));
        }
        let kind = match a.what {
            What::Control(ops) => {
                take_ops(
                    &mut self.ring,
                    &self.saved.log,
                    &self.me,
                    &ops,
                    &state.epoch_pubs(),
                );
                Kind::Members
            }
            What::Data(b) => {
                let bytes = self.ring.open_data(&a.author, &b).ok();
                // This device's own, if it is the entry this device sealed for a change, or
                // an earlier sealing of it: the same number and the same bytes.
                let sent = |u: &&mut Unsent| {
                    let earlier = a.author == self.id && u.n == Some(b.n);
                    u.sealed.as_ref().is_some_and(|s| s.id == a.id)
                        || (earlier && bytes.as_ref() == Some(&u.bytes))
                };
                let waiting = self.saved.unsent.iter_mut().filter(|u| !u.read);
                let mine = { waiting }.find(sent).map(|u| {
                    u.read = true;
                    u.ticket
                });
                match bytes {
                    Some(bytes) => Kind::Change { bytes, mine },
                    None => Kind::Unreadable,
                }
            }
            What::Delivery(b) => {
                let from = match state.member(&a.author).map(|m| &m.role) {
                    Some(Role::Sender { label, .. }) => label.clone(),
                    _ => String::new(),
                };
                match self.ring.open_delivery(&a.author, &b) {
                    Ok(bytes) => Kind::Delivery { from, bytes },
                    Err(_) => Kind::Unreadable,
                }
            }
            What::Snapshot(_) => return Ok(()),
            What::Ignored(reason) => {
                tracing::warn!(position = a.position, "an entry with no effect: {reason}");
                // If it is the entry this device sealed for a change, that entry can never
                // count: the change is sealed again.
                let mine = |u: &&mut Unsent| u.sealed.as_ref().is_some_and(|s| s.id == a.id);
                if let Some(u) = self.saved.unsent.iter_mut().find(mine) {
                    u.sealed = None;
                }
                return Ok(());
            }
        };
        self.out.push(Item {
            position: a.position,
            id: a.id,
            at_ms: a.at_ms,
            author: a.author,
            kind,
        });
        Ok(())
    }

    /// Send the queued changes, in the order they were written. Called right after a pull.
    ///
    /// Each is numbered as this device's next change after the ones the log has counted,
    /// sealed, saved, and sent only when the one before it is in. If the store refuses one
    /// because the log moved on since it was sealed (a new epoch, a trim), the device reads on
    /// and seals what is still waiting again, under the same numbers.
    async fn flush(&mut self) -> Result<()> {
        for _ in 0..TRIES {
            let state = self.state.as_ref().expect("pull starts the state");
            let mut n = state.count(&self.id);
            let mut sealed_any = false;
            for u in self.saved.unsent.iter_mut().filter(|u| !u.read) {
                n += 1;
                // The numbers of what is waiting follow on from what has counted. If one
                // does not (another holder of this device's key took its number), it and
                // those after it are numbered and sealed again.
                if u.n != Some(n) {
                    (u.n, u.sealed) = (Some(n), None);
                }
                if u.sealed.is_some() {
                    continue;
                }
                let entry = keys::data(
                    &self.me.signing,
                    &self.ring,
                    &self.saved.log,
                    state.epoch(),
                    state.chain_ref(),
                    n,
                    &u.bytes,
                )?;
                u.sealed = Some(Sealed {
                    id: entry_id(&entry)?,
                    entry,
                });
                sealed_any = true;
            }
            if sealed_any {
                self.save()?;
            }
            let mut stale = false;
            for u in self.saved.unsent.iter().filter(|u| !u.read) {
                let entry = &u.sealed.as_ref().expect("sealed above").entry;
                match removed(self.http.append(&self.saved.log, entry).await) {
                    Ok(_) => {}
                    Err(Error::Refused { code, .. })
                        if code == "stale-epoch" || code == "stale-seen" =>
                    {
                        stale = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !stale {
                return Ok(());
            }
            // Read on: what did get in is read back. The rest is sealed again against the log
            // as it is now.
            self.pull(0).await?;
            let waiting = self.saved.unsent.iter_mut().filter(|u| !u.read);
            waiting.for_each(|u| u.sealed = None);
        }
        Err(Error::Offline(
            "the log kept moving while sending; try again".into(),
        ))
    }

    // ---- the lists -------------------------------------------------------------------------

    /// Append a control entry made by `ops` from the lists as they are now; made again if the
    /// lists change on the way.
    async fn control(&mut self, ops: impl Fn(&Device, &LogState) -> Result<Vec<Op>>) -> Result<()> {
        for _ in 0..TRIES {
            self.pull(0).await?;
            let state = self.started()?;
            let ops = ops(self, state)?;
            if ops.is_empty() {
                return Ok(());
            }
            let entry = keys::control(
                &self.me.signing,
                &self.saved.log,
                &state.control_tip(),
                Some(state.chain_ref()),
                ops,
            );
            match removed(self.http.append(&self.saved.log, &entry).await) {
                Ok(_) => return self.pull(0).await,
                Err(Error::Refused { code, .. })
                    if code == "stale-control" || code == "stale-seen" =>
                {
                    continue
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Bad("the lists kept changing; try again".into()))
    }

    /// Admit the device that made `request`, once a person has typed in the code that device
    /// shows. Returns the welcome to hand back to it. Needs the admin right.
    pub async fn approve(
        &mut self,
        request: &JoinRequest,
        code: &str,
        admin: bool,
    ) -> Result<Vec<u8>> {
        let (keys_part, secret) = split_approval_code(code).map_err(bad)?;
        if !approval_code_matches(&request.sign_pub, &request.box_pub, &keys_part) {
            return Err(Error::Bad("the code is not this request's".into()));
        }
        let new = key_id(&request.sign_pub);
        self.control(|d, state| {
            if state.member(&new).is_some_and(|m| !m.removed) {
                return Ok(Vec::new());
            }
            Ok(vec![Op::AddDevice {
                sign_pub: request.sign_pub.clone(),
                box_pub: request.box_pub.clone(),
                admin,
                secrets: d.ring.seal_all_to(&d.saved.log, &new, &request.box_pub)?,
            }])
        })
        .await?;
        let welcome = Welcome {
            log: self.log(),
            url: self.saved.url.clone(),
            store: self.saved.store.clone(),
            control: self.started()?.control_tip(),
        };
        let plain = serde_json::to_vec(&welcome).expect("serializes");
        let context = welcome_context(&new, &secret);
        Ok(crypto::box_seal(&request.box_pub, &plain, &context)?)
    }

    /// Let a sender append deliveries, at most `per_day` a day. `label` is what the app sees
    /// on each of its deliveries. Needs the admin right.
    pub async fn add_sender(&mut self, sign_pub: &[u8], label: &str, per_day: u32) -> Result<()> {
        let id = key_id(sign_pub);
        self.control(|_, state| {
            if state.member(&id).is_some_and(|m| !m.removed) {
                return Ok(Vec::new());
            }
            Ok(vec![Op::AddSender {
                sign_pub: sign_pub.to_vec(),
                label: label.to_string(),
                per_day,
            }])
        })
        .await
    }

    /// Remove a device or a sender, by key id. Removing a device starts a new epoch in the
    /// same entry: what is written from then on, the removed device cannot read. Needs the
    /// admin right.
    pub async fn remove(&mut self, key: &str) -> Result<()> {
        self.control(|_, state| {
            let Some(member) = state.member(key).filter(|m| !m.removed) else {
                return Ok(Vec::new());
            };
            let mut ops = vec![Op::Remove { key: key.into() }];
            if matches!(member.role, Role::Device { .. }) {
                let mut to = state.recipients();
                to.retain(|r| r.0 != key);
                let (epoch, _) = keys::start_epoch(&state.log(), state.epoch() + 1, &to)?;
                ops.push(Op::Epoch(epoch));
            }
            Ok(ops)
        })
        .await
    }

    // ---- snapshots and blobs ---------------------------------------------------------------

    /// Save the app's whole state as the log's new starting point, and delete the entries it
    /// replaces. `app_state` must be the state after applying exactly the items handed out so
    /// far: call this right after applying what [`sync`](Self::sync) returned.
    pub async fn snapshot(&mut self, app_state: &[u8]) -> Result<()> {
        if !self.out.is_empty() {
            return Err(Error::Bad("sync and apply everything first".into()));
        }
        let state = self.started()?;
        let (log, store, key) = (self.log(), &self.saved.store, &self.me.signing);
        let (epoch, covers) = (state.epoch(), state.position());
        let (blob, sealed) = self.ring.seal_blob(&log, epoch, &frame(state, app_state))?;
        removed(self.http.put_blob(key, store, &log, &blob, sealed).await)?;
        let entry = keys::snapshot(
            key,
            &log,
            epoch,
            state.chain_ref(),
            state.control_tip(),
            blob,
        );
        removed(self.http.append(&log, &entry).await)?;
        removed(self.http.trim(key, store, &log, covers).await)?;
        Ok(())
    }

    /// Store sealed bytes beside the log (a file too large for a change). Put the returned
    /// reference in a change: any device of the log can fetch the blob with it.
    pub async fn put_blob(&self, bytes: &[u8]) -> Result<BlobRef> {
        let state = self.started()?;
        let (log, epoch) = (self.log(), state.epoch());
        let (id, sealed) = self.ring.seal_blob(&log, epoch, bytes)?;
        let put = self
            .http
            .put_blob(&self.me.signing, &self.saved.store, &log, &id, sealed);
        removed(put.await)?;
        Ok(BlobRef { id, epoch })
    }

    pub async fn get_blob(&self, blob: &BlobRef) -> Result<Vec<u8>> {
        let log = self.log();
        let get = self
            .http
            .get_blob(&self.me.signing, &self.saved.store, &log, &blob.id);
        let sealed = removed(get.await)?;
        Ok(self.ring.open_blob(&log, blob.epoch, &blob.id, &sealed)?)
    }

    pub async fn delete_blob(&self, blob: &BlobRef) -> Result<()> {
        let log = self.log();
        let delete = self
            .http
            .delete_blob(&self.me.signing, &self.saved.store, &log, &blob.id);
        removed(delete.await)
    }
}

/// Where a blob is and which epoch's key opens it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRef {
    pub id: H32,
    pub epoch: u32,
}
