//! The member device's side: everything that needs the space secrets or a device key.
//!
//! A [`Device`] holds its signing and box keys, the space [`Keyring`], its clock and its chain
//! tip. It creates a space, signs member entries, writes and opens changes, opens deliveries,
//! seals and opens segments and snapshots. It never decides membership on its own: every method
//! takes the current [`MemberView`] (from [`crate::chain::resolve`]), the same view a relay uses.
//!
//! Persisting a device (its key seeds, keyring, clock and tip) is the device crate's job:
//! [`Device::from_parts`] and the accessors give it what it needs; [`Keyring::seal_all`] to the
//! device's own box key is one way to store the keyring.

use crate::chain::{
    Action, DeviceRecord, DeviceSeal, EntryBody, Genesis, GenesisBody, GenesisCountersign,
    MemberView, CHAIN_V, KIND_GENESIS, KIND_GENESIS_DEVICE, KIND_MEMBER,
};
use crate::change::{
    change_aad, change_id, change_key, ChainTip, ChangeBody, Payload, VerifiedChange, CHANGE_V,
    KIND_CHANGE,
};
use crate::error::{Error, Result};
use crate::hlc::{Clock, Hlc};
use crate::ids::{ChangeId, DeviceId, EntryId, Hash32, SegmentId, SenderId, SpaceId};
use crate::inbox::{verify_delivery, AckBody, DeliveryRef, Quota, KIND_ACK};
use crate::order::{OpenedChange, Replica};
use crate::relay_view::{AuthBody, KIND_AUTH};
use crate::secrets::{approved_seal_context, seal_context, Keyring, SealedSecret};
use crate::segment::{self, SealedSegment};
use crate::snapshot::{
    snapshot_id, PlacedSegment, Snapshot, SnapshotHeadBody, SpaceHeadBody, KIND_SNAPSHOT_HEAD,
    KIND_SPACE_HEAD,
};
use haystash_core::crypto::{self, BoxKey, SigningKey};
use haystash_core::custody::{
    approval_code_matches, full_approval_code, split_approval_code, ApprovalSecret,
};
use haystash_core::encoding::b64;
use haystash_core::Claim;
use serde::Serialize;
use std::collections::BTreeMap;

/// The reason [`Device::write`] (and the other sealing methods) refuse while the member line
/// ends in a `revoke` whose `rekey` has not arrived ([`MemberView::rekey_pending`]): sync again.
pub const REKEY_PENDING: &str =
    "the newest member entry is a revoke without its rekey: sync the member list and retry";

/// A device's own keys: a hybrid signing key (its identity) and a hybrid box key.
#[derive(Clone)]
pub struct DeviceKeys {
    pub sign: SigningKey,
    pub boxk: BoxKey,
}

impl DeviceKeys {
    pub fn generate() -> Self {
        DeviceKeys {
            sign: SigningKey::generate(),
            boxk: BoxKey::generate(),
        }
    }
    pub fn from_seeds(sign: &[u8; 32], boxk: &[u8; 32]) -> Self {
        DeviceKeys {
            sign: SigningKey::from_seed(sign),
            boxk: BoxKey::from_seed(boxk),
        }
    }
    pub fn id(&self) -> DeviceId {
        DeviceId::of_key(self.sign.public())
    }
    /// The code a new device shows and the approving member compares (§3.2, `custody`).
    pub fn approval_code(&self, secret: &ApprovalSecret) -> String {
        full_approval_code(self.sign.public(), self.boxk.public(), secret)
    }
}

/// A delivery, opened by a member.
pub struct OpenedDelivery {
    pub reference: DeliveryRef,
    pub kind: String,
    pub sent_ms: u64,
    pub payload: Vec<u8>,
}

pub struct Device {
    keys: DeviceKeys,
    id: DeviceId,
    space: SpaceId,
    keyring: Keyring,
    clock: Clock,
    tip: Option<ChainTip>,
}

impl Device {
    /// Start a space: random `S_0`, the root key signs genesis, this device countersigns.
    pub fn create_space(
        keys: DeviceKeys,
        region: &str,
        code_version: &str,
        now: u64,
    ) -> Result<(Device, Genesis)> {
        let keyring = Keyring::generate();
        let root = keyring.root().expect("S_0 is held");
        let space = SpaceId::of_key(root.public());
        let body = GenesisBody {
            v: CHAIN_V,
            space: space.clone(),
            region: region.into(),
            root_key: root.public().to_vec(),
            device_sign: keys.sign.public().to_vec(),
            device_box: keys.boxk.public().to_vec(),
            space_box: keyring.candidates(0)[0].box_public().to_vec(),
            code_version: code_version.into(),
            created_ms: now,
        };
        let root_claim = Claim::sign(&root, KIND_GENESIS, &body);
        let device_claim = Claim::sign(
            &keys.sign,
            KIND_GENESIS_DEVICE,
            &GenesisCountersign {
                space: space.clone(),
                genesis: Hash32(root_claim.signed_hash()?),
            },
        );
        let device = Device {
            id: keys.id(),
            keys,
            space,
            keyring,
            clock: Clock::resume(Hlc::new(now, 0)),
            tip: None,
        };
        Ok((
            device,
            Genesis {
                root: root_claim,
                device: device_claim,
            },
        ))
    }

    /// Join after a member added this device: open the secrets from the `add` entry and every
    /// later rekey. Fails if no counted `add` names this device.
    pub fn join(keys: DeviceKeys, view: &MemberView) -> Result<Device> {
        let id = keys.id();
        if !view.device(&id).is_some_and(|d| d.is_active()) {
            return Err(Error::NotAuthorised("not an active member"));
        }
        let mut d = Device {
            id,
            space: view.space.clone(),
            keys,
            keyring: Keyring::new(),
            clock: Clock::resume(view.head_pos().2),
            tip: None,
        };
        d.absorb(view)?;
        Ok(d)
    }

    /// Join after a member added this device with [`Device::add_device_approved`]: the `add`
    /// that names this device must count in `view`, name this device's box key, and its secrets
    /// must open under the secret half of the approval code this device showed. That is what
    /// tells a brand-new device that the line it was handed holds a real `add` made by someone who
    /// saw its code, and not one a relay (or a revoked device that still holds `S_0`) made up.
    /// Then every later rekey is opened as in [`Device::join`].
    pub fn join_approved(
        keys: DeviceKeys,
        view: &MemberView,
        secret: &ApprovalSecret,
    ) -> Result<Device> {
        let id = keys.id();
        if !view.device(&id).is_some_and(|d| d.is_active()) {
            return Err(Error::NotAuthorised("not an active member"));
        }
        let mine = keys.sign.public().to_vec();
        let add = view.entries.iter().find(|e| {
            e.accepted
                && matches!(&e.body.action, Action::Add { sign_key, .. } if *sign_key == mine)
        });
        let Some(Action::Add {
            box_key, secrets, ..
        }) = add.map(|e| &e.body.action)
        else {
            return Err(Error::NotAuthorised("no counted add names this device"));
        };
        if box_key.as_slice() != keys.boxk.public() {
            return Err(Error::NotAuthorised("the add names another box key"));
        }
        let mut keyring = Keyring::new();
        keyring
            .open_all_with(&keys.boxk, secrets, |e| {
                approved_seal_context(&view.space, e, &id, secret)
            })
            .map_err(|_| {
                Error::NotAuthorised("the add was not made with this device's approval code")
            })?;
        let mut d = Device {
            id,
            space: view.space.clone(),
            keys,
            keyring,
            clock: Clock::resume(view.head_pos().2),
            tip: None,
        };
        d.absorb(view)?;
        Ok(d)
    }

    /// Rebuild a device from what the device crate persisted.
    pub fn from_parts(
        keys: DeviceKeys,
        space: SpaceId,
        keyring: Keyring,
        clock_last: Hlc,
        tip: Option<ChainTip>,
    ) -> Device {
        Device {
            id: keys.id(),
            keys,
            space,
            keyring,
            clock: Clock::resume(clock_last.max(tip.map_or(Hlc::ZERO, |t| t.hlc))),
            tip,
        }
    }

    pub fn id(&self) -> &DeviceId {
        &self.id
    }
    pub fn space(&self) -> &SpaceId {
        &self.space
    }
    pub fn keys(&self) -> &DeviceKeys {
        &self.keys
    }
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }
    pub fn clock_last(&self) -> Hlc {
        self.clock.last()
    }
    pub fn tip(&self) -> Option<ChainTip> {
        self.tip
    }
    /// Observe a received stamp (refused if more than 5 minutes ahead).
    pub fn observe(&mut self, stamp: Hlc, now: u64) -> Result<()> {
        self.clock.observe(stamp, now)
    }

    /// Open every secret sealed to this device in the member chain (adds and rekeys, counted
    /// or not: a losing concurrent rekey may still have sealed changes). Ok if at least one
    /// secret is held afterwards.
    pub fn absorb(&mut self, view: &MemberView) -> Result<()> {
        let mine = self.keys.sign.public();
        for e in &view.entries {
            match &e.body.action {
                Action::Add {
                    sign_key, secrets, ..
                } if sign_key.as_slice() == mine => {
                    let _ = self.keyring.open_all(&self.space, &self.keys.boxk, secrets);
                }
                Action::Rekey { seals, .. } => {
                    let sealed: Vec<SealedSecret> = seals
                        .iter()
                        .filter(|s| s.device == self.id)
                        .map(|s| s.secret.clone())
                        .collect();
                    let _ = self.keyring.open_all(&self.space, &self.keys.boxk, &sealed);
                }
                _ => {}
            }
        }
        if self.keyring.epochs().next().is_some() {
            Ok(())
        } else {
            Err(Error::NoKey)
        }
    }

    // ---- member chain ------------------------------------------------------------------------
    //
    // The member list is one line (D5). Creating an entry stores nothing: the methods below only
    // sign it on top of `view.head()`. The entry becomes part of this device's line only once a
    // relay has accepted it:
    //
    // 1. `let e = device.add_device(&view, ..)?` (or `revoke`, which gives `[revoke, rekey]`).
    // 2. Push it. The relay runs `relay_view::check_member_entry` (or `check_member_entries` for
    //    a revoke and its rekey) and stores it if that is Ok.
    // 3. Accepted: store it locally with `sync::apply(store, &Batch { member_entries: e, .. },
    //    Ingress::Replicated, ..)`; the returned `view` is the new member view.
    // 4. Refused with `Error::NotAuthorised(relay_view::NOT_THE_HEAD)`: another entry got there
    //    first. Pull from the relay (`sync::apply`), and create the entry again on the new view.
    //    Any other refusal: not done.
    //
    // Never store an entry before the relay accepts it: a store takes only entries on its head,
    // so an entry stored early would make this device refuse the relay's line as a fork.

    /// Only an active member of this space may sign member entries.
    fn check_member(&self, view: &MemberView) -> Result<()> {
        if view.space != self.space {
            return Err(Error::WrongSpace);
        }
        if !view.device(&self.id).is_some_and(|d| d.is_active()) {
            return Err(Error::NotAuthorised("not an active member"));
        }
        Ok(())
    }

    fn entry_after(
        &mut self,
        prev: (EntryId, u64, Hlc),
        action: Action,
        now: u64,
    ) -> Result<Claim> {
        let _ = self.clock.observe(prev.2, now);
        let at = self.clock.tick(now);
        if at <= prev.2 {
            return Err(Error::TooFarAhead);
        }
        let body = EntryBody {
            v: CHAIN_V,
            space: self.space.clone(),
            prev: prev.0,
            seq: prev.1 + 1,
            at_hlc: at,
            action,
        };
        Ok(Claim::sign(&self.keys.sign, KIND_MEMBER, &body))
    }

    fn entry(&mut self, view: &MemberView, action: Action, now: u64) -> Result<Claim> {
        self.check_member(view)?;
        self.entry_after(view.head_pos(), action, now)
    }

    /// Add a device whose approval code the user compared. Seals every held secret to it.
    pub fn add_device(
        &mut self,
        view: &MemberView,
        sign_pub: &[u8],
        box_pub: &[u8],
        now: u64,
    ) -> Result<Claim> {
        self.check_member(view)?;
        let secrets = self.keyring.seal_all(&self.space, box_pub)?;
        self.entry(
            view,
            Action::Add {
                sign_key: sign_pub.to_vec(),
                box_key: box_pub.to_vec(),
                secrets,
            },
            now,
        )
    }

    /// Add a device by the approval code it shows (all 24 characters, as typed). The code's
    /// first part must match the device's keys (compared in constant time), and its secret part
    /// is bound into the sealing of every secret, so the new device can check the `add` with
    /// [`Device::join_approved`]. Prefer this to [`Device::add_device`].
    pub fn add_device_approved(
        &mut self,
        view: &MemberView,
        sign_pub: &[u8],
        box_pub: &[u8],
        code: &str,
        now: u64,
    ) -> Result<Claim> {
        self.check_member(view)?;
        let (first, secret) = split_approval_code(code)?;
        if !approval_code_matches(sign_pub, box_pub, &first) {
            return Err(Error::NotAuthorised(
                "approval code does not match the device's keys",
            ));
        }
        let dev = DeviceId::of_key(sign_pub);
        let space = self.space.clone();
        let secrets = self
            .keyring
            .seal_all_with(box_pub, |e| approved_seal_context(&space, e, &dev, &secret))?;
        self.entry(
            view,
            Action::Add {
                sign_key: sign_pub.to_vec(),
                box_key: box_pub.to_vec(),
                secrets,
            },
            now,
        )
    }

    pub fn retire(&mut self, view: &MemberView, device: &DeviceId, now: u64) -> Result<Claim> {
        self.entry(
            view,
            Action::Retire {
                device: device.clone(),
            },
            now,
        )
    }

    /// Revoke `device` (nothing of it after `last_ok` counts) and rekey to the devices left.
    /// Returns `[revoke, rekey]`; publish both, in that order.
    pub fn revoke(
        &mut self,
        view: &MemberView,
        device: &DeviceId,
        last_ok: Option<ChainTip>,
        now: u64,
    ) -> Result<[Claim; 2]> {
        let revoke = self.entry(
            view,
            Action::Revoke {
                device: device.clone(),
                last_ok: last_ok.map(|t| t.id),
                last_ok_seq: last_ok.map_or(0, |t| t.seq),
            },
            now,
        )?;
        let rb = revoke.signed_hash()?;
        let (_, seq, _) = view.head_pos();
        let remaining: Vec<&DeviceRecord> =
            view.active_devices().filter(|d| d.id != *device).collect();
        // The revoke drops a recovery key the revoked device registered (chain rule).
        let recovery = match &view.recovery_by {
            Some(by) if by == device => None,
            _ => view.recovery.as_deref(),
        };
        let rekey = self.rekey_after(
            view,
            (Hash32(rb), seq + 1, self.clock.last()),
            &remaining,
            recovery,
            now,
        )?;
        Ok([revoke, rekey])
    }

    /// Start a new epoch: a fresh secret sealed to every active device and the recovery key.
    pub fn rekey(&mut self, view: &MemberView, now: u64) -> Result<Claim> {
        let active: Vec<&DeviceRecord> = view.active_devices().collect();
        self.rekey_after(
            view,
            view.head_pos(),
            &active,
            view.recovery.as_deref(),
            now,
        )
    }

    fn rekey_after(
        &mut self,
        view: &MemberView,
        prev: (EntryId, u64, Hlc),
        to: &[&DeviceRecord],
        recovery: Option<&[u8]>,
        now: u64,
    ) -> Result<Claim> {
        self.check_member(view)?;
        let epoch = view.epoch + 1;
        let secret = crypto::Secret::random();
        let ctx = seal_context(&self.space, epoch);
        let mut seals = vec![];
        for d in to {
            seals.push(DeviceSeal {
                device: d.id.clone(),
                secret: SealedSecret {
                    epoch,
                    sealed: crypto::seal_secret(&d.box_public, &secret, &ctx)?,
                },
            });
        }
        let recovery = match recovery {
            Some(r) => Some(SealedSecret {
                epoch,
                sealed: crypto::seal_secret(r, &secret, &ctx)?,
            }),
            None => None,
        };
        let space_box = crate::secrets::box_key(&secret).public().to_vec();
        self.keyring.insert(epoch, secret);
        self.entry_after(
            prev,
            Action::Rekey {
                epoch,
                space_box,
                seals,
                recovery,
            },
            now,
        )
    }

    /// Register the recovery kit's box key; it receives every secret held now.
    pub fn set_recovery(
        &mut self,
        view: &MemberView,
        recovery_box: &[u8],
        now: u64,
    ) -> Result<Claim> {
        self.check_member(view)?;
        let secrets = self.keyring.seal_all(&self.space, recovery_box)?;
        self.entry(
            view,
            Action::Recovery {
                box_key: recovery_box.to_vec(),
                secrets,
            },
            now,
        )
    }

    pub fn add_sender(
        &mut self,
        view: &MemberView,
        sender_pub: &[u8],
        kinds: &[&str],
        quota: Quota,
        now: u64,
    ) -> Result<Claim> {
        self.entry(
            view,
            Action::SenderAdd {
                sign_key: sender_pub.to_vec(),
                kinds: kinds.iter().map(|k| k.to_string()).collect(),
                quota,
            },
            now,
        )
    }

    pub fn remove_sender(
        &mut self,
        view: &MemberView,
        sender: &SenderId,
        now: u64,
    ) -> Result<Claim> {
        self.entry(
            view,
            Action::SenderRemove {
                sender: sender.clone(),
            },
            now,
        )
    }

    // ---- changes -----------------------------------------------------------------------------

    /// Seal, sign and chain one change under the current epoch's published key.
    pub fn write(
        &mut self,
        view: &MemberView,
        payload: &Payload,
        now: u64,
    ) -> Result<VerifiedChange> {
        if view.rekey_pending() {
            return Err(Error::NotAuthorised(REKEY_PENDING));
        }
        let epoch = view.epoch;
        let keys = self
            .keyring
            .published(epoch, view.current_box())
            .ok_or(Error::NoKey)?;
        let content = keys.content;
        let hlc = self.clock.tick(now);
        let (seq, prev) = match self.tip {
            Some(t) => (t.seq + 1, Some(t.id)),
            None => (1, None),
        };
        let aad = change_aad(&self.space, &self.id, seq, hlc, epoch);
        let plain = crypto::pad(&serde_json::to_vec(payload)?);
        let (iv, ct) = crypto::seal(&change_key(&content), &plain, &aad);
        let body = ChangeBody {
            v: CHANGE_V,
            space: self.space.clone(),
            device: self.id.clone(),
            seq,
            prev,
            hlc,
            epoch,
            member_head: view.head(),
            iv: iv.to_vec(),
            ct,
        };
        let claim = Claim::sign(&self.keys.sign, KIND_CHANGE, &body);
        let id = change_id(&claim)?;
        self.tip = Some(ChainTip { seq, id, hlc });
        Ok(VerifiedChange { id, body, claim })
    }

    /// Open a verified change's payload with any held key of its epoch.
    pub fn open(&self, c: &VerifiedChange) -> Result<OpenedChange> {
        let b = &c.body;
        let aad = change_aad(&b.space, &b.device, b.seq, b.hlc, b.epoch);
        let iv: [u8; 12] =
            b.iv.as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("iv".into()))?;
        for k in self.keyring.candidates(b.epoch) {
            if let Ok(p) = crypto::open(&change_key(&k.content), &iv, &b.ct, &aad) {
                let payload: Payload = serde_json::from_slice(crypto::unpad(&p)?)?;
                return Ok(OpenedChange {
                    id: c.id,
                    device: b.device.clone(),
                    seq: b.seq,
                    prev: b.prev,
                    hlc: b.hlc,
                    epoch: b.epoch,
                    payload,
                });
            }
        }
        Err(Error::NoKey)
    }

    /// Check and open a delivery. Members accept a sender removed after the delivery was sent.
    pub fn open_delivery(
        &self,
        view: &MemberView,
        claim: &Claim,
        now: u64,
    ) -> Result<OpenedDelivery> {
        let d = verify_delivery(view, claim, now, false)?;
        let ctx = crate::inbox::delivery_context(&view.space, &d.sender, &d.body.id);
        for k in self.keyring.candidates(d.body.epoch) {
            if let Ok(p) = crypto::box_open(&k.box_key, &d.body.sealed, &ctx) {
                return Ok(OpenedDelivery {
                    reference: d.reference(),
                    kind: d.body.kind.clone(),
                    sent_ms: d.body.sent_ms,
                    payload: crypto::unpad(&p)?.to_vec(),
                });
            }
        }
        Err(Error::NoKey)
    }

    /// Acknowledge deliveries that are now changes.
    pub fn ack(&self, deliveries: Vec<DeliveryRef>, now: u64) -> Claim {
        self.sign_claim(
            KIND_ACK,
            &AckBody {
                space: self.space.clone(),
                deliveries,
                at_ms: now,
            },
        )
    }

    /// Answer a relay's (or LAN peer's) challenge, proving this device holds a member key.
    pub fn auth(&self, challenge: &[u8], now: u64) -> Claim {
        self.sign_claim(
            KIND_AUTH,
            &AuthBody {
                space: self.space.clone(),
                challenge: b64(challenge),
                at_ms: now,
            },
        )
    }

    /// Sign any member claim (heads, gc) with this device's key (full hybrid signature).
    pub fn sign_claim<T: Serialize>(&self, kind: &str, body: &T) -> Claim {
        Claim::sign(&self.keys.sign, kind, body)
    }

    // ---- segments and snapshots --------------------------------------------------------------

    /// Bundle changes into a sealed segment under the current epoch.
    pub fn seal_segment(
        &self,
        view: &MemberView,
        changes: &[VerifiedChange],
    ) -> Result<SealedSegment> {
        if view.rekey_pending() {
            return Err(Error::NotAuthorised(REKEY_PENDING));
        }
        let keys = self
            .keyring
            .published(view.epoch, view.current_box())
            .ok_or(Error::NoKey)?;
        segment::seal_changes(keys, changes)
    }

    /// Open a changes segment, verify it against the manifest's change list, open each change.
    pub fn open_segment(
        &self,
        view: &MemberView,
        id: &SegmentId,
        bytes: &[u8],
        expected: &[ChangeId],
    ) -> Result<Vec<OpenedChange>> {
        segment::open_changes(&self.keyring, view, id, bytes, expected)?
            .iter()
            .map(|c| self.open(c))
            .collect()
    }

    /// Snapshot the replica's state: chunk segments and the signed snapshot head.
    pub fn make_snapshot(
        &self,
        view: &MemberView,
        replica: &Replica,
        schema: u32,
        chunk_size: usize,
        now: u64,
    ) -> Result<(Vec<SealedSegment>, Claim)> {
        if view.rekey_pending() {
            return Err(Error::NotAuthorised(REKEY_PENDING));
        }
        let keys = self
            .keyring
            .published(view.epoch, view.current_box())
            .ok_or(Error::NoKey)?;
        let base = replica.to_base();
        let horizon = base
            .covers
            .values()
            .map(|t| t.hlc)
            .max()
            .unwrap_or(Hlc::ZERO);
        let covers: BTreeMap<DeviceId, (u64, ChangeId)> = base
            .covers
            .iter()
            .map(|(d, t)| (d.clone(), (t.seq, t.id)))
            .collect();
        let snap = Snapshot {
            space: self.space.clone(),
            base,
            horizon,
            schema,
        };
        let tag = Hash32(crypto::random());
        let chunks = segment::seal_snapshot_chunks(keys, tag, &snap.to_bytes(), chunk_size)?;
        let ids: Vec<SegmentId> = chunks.iter().map(|c| c.id).collect();
        let head = self.sign_claim(
            KIND_SNAPSHOT_HEAD,
            &SnapshotHeadBody {
                space: self.space.clone(),
                snapshot: snapshot_id(&ids),
                chunks: ids,
                epoch: view.epoch,
                member_head: view.head(),
                horizon,
                covers,
                made_ms: now,
            },
        );
        Ok((chunks, head))
    }

    /// Restore a snapshot from its head and its chunk segments (`id -> sealed bytes`).
    pub fn open_snapshot(
        &self,
        view: &MemberView,
        head: &Claim,
        chunks: &BTreeMap<SegmentId, Vec<u8>>,
    ) -> Result<Snapshot> {
        let (signer, h): (_, SnapshotHeadBody) =
            crate::relay_view::check_member_claim(view, head, KIND_SNAPSHOT_HEAD, false)?;
        // A revoked device still holds old keys and could sign a made-up snapshot after its
        // revoke (its stamps prove nothing). Retired devices left honestly; their heads stay good.
        if view
            .device(&signer)
            .is_some_and(|d| matches!(d.status, crate::chain::DeviceStatus::Revoked { .. }))
        {
            return Err(Error::NotAuthorised(
                "snapshot head signed by a revoked device",
            ));
        }
        if h.snapshot != snapshot_id(&h.chunks) {
            return Err(Error::Invalid("snapshot id".into()));
        }
        let mut data = vec![];
        let mut tag0 = None;
        for (i, id) in h.chunks.iter().enumerate() {
            let bytes = chunks.get(id).ok_or(Error::Gap)?;
            let (tag, n, part) = segment::open_snapshot_chunk(&self.keyring, id, bytes)?;
            if n as usize != i || *tag0.get_or_insert(tag) != tag {
                return Err(Error::Invalid("snapshot chunks out of order".into()));
            }
            data.extend_from_slice(&part);
        }
        let snap = Snapshot::from_bytes(&data)?;
        if snap.space != self.space {
            return Err(Error::WrongSpace);
        }
        // The public head (what relays gc by) must say what the sealed snapshot holds.
        let inner: BTreeMap<DeviceId, (u64, ChangeId)> = snap
            .base
            .covers
            .iter()
            .map(|(d, t)| (d.clone(), (t.seq, t.id)))
            .collect();
        if inner != h.covers || snap.horizon != h.horizon {
            return Err(Error::Invalid(
                "snapshot does not match the covers its head claims".into(),
            ));
        }
        Ok(snap)
    }

    /// The signed space head (§3.10).
    pub fn space_head(
        &self,
        view: &MemberView,
        snapshot_head: Option<Hash32>,
        segments: Vec<PlacedSegment>,
        tips: &BTreeMap<DeviceId, ChainTip>,
        now: u64,
    ) -> Claim {
        self.sign_claim(
            KIND_SPACE_HEAD,
            &SpaceHeadBody {
                space: self.space.clone(),
                snapshot_head,
                segments,
                member_head: view.head(),
                device_heads: tips
                    .iter()
                    .map(|(d, t)| (d.clone(), (t.seq, t.id)))
                    .collect(),
                made_ms: now,
            },
        )
    }
}

/// The recovery kit (D5): with the recovery box key, open every space secret the member chain
/// sealed to it. Reading only: the kit cannot sign as a member.
pub fn recover_keyring(view: &MemberView, recovery: &BoxKey) -> Result<Keyring> {
    let mut k = Keyring::new();
    for e in view.entries.iter().filter(|e| e.accepted) {
        match &e.body.action {
            Action::Recovery { box_key, secrets } if box_key.as_slice() == recovery.public() => {
                let _ = k.open_all(&view.space, recovery, secrets);
            }
            Action::Rekey {
                recovery: Some(s), ..
            } => {
                let _ = k.open_all(&view.space, recovery, std::slice::from_ref(s));
            }
            _ => {}
        }
    }
    if k.epochs().next().is_some() {
        Ok(k)
    } else {
        Err(Error::NoKey)
    }
}
