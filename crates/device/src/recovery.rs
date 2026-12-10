//! The recovery kit (D5, design 03 §10.4): reads the whole space after every device is lost.
//!
//! **Making a kit.** A member makes a fresh recovery identity and registers its box key with a
//! `recovery` member entry (`Device::set_recovery`): it receives every space secret held now and
//! every later rekey. The identity is wrapped (`custody::Wrap::Recovery`) under two factors:
//!
//! - the **recovery code**, 32 characters shown once to be printed (`RecoveryCode`);
//! - a **kit factor**, deposited with the platform's gate *and* with the recovery escrow, then
//!   dropped on the device.
//!
//! The kit file (JSON: space, relays, gate and escrow addresses, the wrapped identity) opens
//! nothing without the code; the code opens nothing without the file and the kit factor.
//!
//! **The 72-hour rule.** With the platform's cooperation the gate releases the kit factor at
//! once (unless the platform froze the space). Without it, the kit holder announces the
//! recovery to the escrow; the escrow releases the factor only after 72 hours, and the
//! announcement is public, so remaining members see it coming. Gate and escrow each prove the
//! request comes from the kit holder by a key derived from the code.
//!
//! **What the kit can do.** Read: `member::recover_keyring` opens every secret sealed to the
//! recovery key; the member list comes from a relay's public route; the data from the cold tier
//! (every changes segment). It cannot sign as a member, so it cannot write in the same space.
//! It can export, and it can start a new space from the recovered records.

use crate::archive::cold_changes_checked;
use crate::clock::Clock;
use crate::cold::ColdStore;
use crate::error::{DeviceError, Result};
use crate::gate::{self, EnrollIn, GateClient, KIND_ANNOUNCE};
use crate::node::{export_store, DeviceNode, NodeConfig, SCHEMA};
use haystash_core::crypto::{hkdf32, SigningKey};
use haystash_core::custody::{RecoveryCode, UserKeys, Wrap};
use haystash_core::encoding::b64;
use haystash_core::Secret;
use haystash_relay::RelayClient;
use haystash_space::chain::MemberView;
use haystash_space::member::{recover_keyring, Device, DeviceKeys};
use haystash_space::order::Replica;
use haystash_space::records::{RecordOp, RecordStore};
use haystash_space::secrets::Keyring;
use haystash_space::{Hash32, Hlc, SpaceId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

/// The kit file. Printable (JSON); useless without the code.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecoveryKit {
    pub v: u8,
    pub space: String,
    pub relays: Vec<String>,
    pub gate: String,
    pub escrow: Option<String>,
    /// The name the kit factor is kept under at the gate and the escrow.
    pub label: String,
    /// The recovery identity, wrapped under the code and the kit factor.
    pub wrapped: String,
}

/// A new kit: print `code`, keep `kit` (a file) apart from it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NewKit {
    pub code: String,
    pub kit: RecoveryKit,
}

/// Where the kit factor comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// The platform's gate: at once, unless the platform froze the space.
    Gate,
    /// The escrow: only after an announced 72-hour wait.
    Escrow,
}

fn auth_key(code: &RecoveryCode) -> SigningKey {
    SigningKey::from_seed(&hkdf32(
        code.display().as_bytes(),
        "haystash-device/kit-auth",
    ))
}

impl DeviceNode {
    /// Make a recovery kit: register its box key in the member list, deposit the kit factor
    /// with the gate and the escrow, return the code (print it) and the kit file.
    pub async fn create_recovery_kit(&self) -> Result<NewKit> {
        let cfg = self.config();
        let rec = UserKeys::generate();
        let code = RecoveryCode::generate();
        let factor = Secret::random();
        let auth = auth_key(&code);
        let label = format!(
            "{}{}",
            gate::KIT_LABEL_PREFIX,
            haystash_core::crypto::key_id(auth.public())
        );
        let enroll = EnrollIn {
            space: self.space().to_string(),
            device: label.clone(),
            unlock_key: gate::pub_b64(&auth),
            factor: factor.export_factor(),
        };
        GateClient::new(&cfg.gate)
            .enroll(&enroll, cfg.enroll_token.as_deref())
            .await?;
        if let Some(e) = &cfg.escrow {
            GateClient::new(e)
                .enroll(&enroll, cfg.escrow_enroll_token.as_deref())
                .await?;
        }
        let box_pub = rec.boxk.public().to_vec();
        self.commit_member(|st, now| Ok(vec![st.device.set_recovery(&st.view, &box_pub, now)?]))
            .await?;
        let wrapped = Wrap::Recovery {
            code: &code,
            gate_secret: &factor,
            user: self.space().as_str(),
        }
        .seal(&rec);
        Ok(NewKit {
            code: code.display(),
            kit: RecoveryKit {
                v: 1,
                space: self.space().to_string(),
                relays: cfg.relays.clone(),
                gate: cfg.gate.clone(),
                escrow: cfg.escrow.clone(),
                label,
                wrapped,
            },
        })
    }

    /// Register an existing kit again, after the device that registered it was revoked (the
    /// member line then drops the kit, and the `recovery-kit-dropped` warning shows). Proves the
    /// kit is held: the kit factor is fetched from the platform's gate and the recovery identity
    /// opened with the code; its box key is registered again (`set_recovery`) and gets every
    /// secret held now and every later rekey.
    ///
    /// Only for a kit the revoked device cannot have kept a copy of: the device that made a kit
    /// saw its code and its identity. If the revoked device may have been compromised and it
    /// made this kit, make a new kit instead ([`DeviceNode::create_recovery_kit`]).
    pub async fn register_recovery_kit(&self, kit: &RecoveryKit, code: &str) -> Result<()> {
        if kit.space != self.space().as_str() {
            return Err(DeviceError::Invalid("the kit is for another space".into()));
        }
        let code = RecoveryCode::parse(code)?;
        let factor = GateClient::new(&kit.gate)
            .fetch_factor(&auth_key(&code), &kit.space, &kit.label, self.now())
            .await?;
        let rec = Wrap::Recovery {
            code: &code,
            gate_secret: &factor,
            user: &kit.space,
        }
        .open(&kit.wrapped)?;
        let box_pub = rec.boxk.public().to_vec();
        self.commit_member(|st, now| Ok(vec![st.device.set_recovery(&st.view, &box_pub, now)?]))
            .await?;
        Ok(())
    }
}

/// Announce a recovery to the escrow (starts the 72-hour wait). Returns when it releases.
pub async fn announce(kit: &RecoveryKit, code: &str, clock: &dyn Clock) -> Result<u64> {
    let code = RecoveryCode::parse(code)?;
    let escrow = kit
        .escrow
        .as_ref()
        .ok_or_else(|| DeviceError::Gate("this kit has no escrow".into()))?;
    let p = gate::proof(
        &auth_key(&code),
        KIND_ANNOUNCE,
        &kit.space,
        &kit.label,
        clock.now_ms(),
    );
    GateClient::new(escrow).announce(&p).await
}

/// What a kit recovered: the member list, every space secret, the record state.
pub struct Recovered {
    pub space: SpaceId,
    pub view: MemberView,
    pub keyring: Keyring,
    pub store: RecordStore,
    pub segments: usize,
    pub changes: usize,
    pub state_hash: Hash32,
    /// Cold segments refused and holes found while reading (empty when all is well).
    pub warnings: Vec<String>,
}

impl Recovered {
    /// `{space, exported_ms, collections}`, as `DeviceNode::export`.
    pub fn export(&self, now: u64) -> Value {
        export_store(&self.store, &self.space, now)
    }

    /// Start a new space from the recovered records (this device becomes its first member).
    /// The old space cannot be written to: the kit reads, it does not sign.
    pub async fn into_new_space(
        &self,
        dir: &Path,
        cfg: NodeConfig,
        clock: Arc<dyn Clock>,
        cold: Option<Arc<dyn ColdStore>>,
    ) -> Result<DeviceNode> {
        let node = DeviceNode::create(dir, cfg, clock, cold).await?;
        let mut ops = vec![];
        for col in self.store.cols.keys() {
            for (id, fields) in self.store.list(col) {
                ops.push(RecordOp::set(col, &id, fields));
                if ops.len() >= 200 {
                    node.write_ops(std::mem::take(&mut ops))?;
                }
            }
        }
        if !ops.is_empty() {
            node.write_ops(ops)?;
        }
        Ok(node)
    }
}

/// Recover with a kit and its code: fetch the kit factor (gate at once, or escrow after the
/// announced wait), open the recovery identity, read the member list from a relay, open every
/// secret sealed to the recovery key, and rebuild the state from the cold tier.
pub async fn recover(
    kit: &RecoveryKit,
    code: &str,
    via: Via,
    clock: &dyn Clock,
    cold: &dyn ColdStore,
) -> Result<Recovered> {
    let code = RecoveryCode::parse(code)?;
    let url = match via {
        Via::Gate => kit.gate.clone(),
        Via::Escrow => kit
            .escrow
            .clone()
            .ok_or_else(|| DeviceError::Gate("this kit has no escrow".into()))?,
    };
    let factor = GateClient::new(&url)
        .fetch_factor(&auth_key(&code), &kit.space, &kit.label, clock.now_ms())
        .await?;
    let rec = Wrap::Recovery {
        code: &code,
        gate_secret: &factor,
        user: &kit.space,
    }
    .open(&kit.wrapped)?;
    let space = SpaceId(kit.space.clone());
    let mut view = None;
    for r in &kit.relays {
        if let Ok(v) = RelayClient::new(r).view(&space).await {
            view = Some(v);
            break;
        }
    }
    let view = view.ok_or(DeviceError::Offline)?;
    let keyring = recover_keyring(&view, &rec.boxk)?;
    let read = cold_changes_checked(cold, &view, &keyring).await?;
    let warnings: Vec<String> = read.refused.iter().chain(&read.gaps).cloned().collect();
    let (segments, changes) = (read.segments, read.changes);
    // A reader with throwaway device keys: opening needs only the keyring.
    let reader = Device::from_parts(
        DeviceKeys::generate(),
        space.clone(),
        keyring.clone(),
        Hlc::ZERO,
        None,
    );
    let mut replica = Replica::new(view.clone(), SCHEMA);
    let n = changes.len();
    for vc in &changes {
        replica.insert(reader.open(vc)?);
    }
    Ok(Recovered {
        space,
        state_hash: replica.state_hash(),
        store: replica.store().clone(),
        view,
        keyring,
        segments,
        changes: n,
        warnings,
    })
}

/// The kit file as text (JSON) and back.
impl RecoveryKit {
    pub fn to_text(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializes")
    }
    pub fn from_text(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }
    /// A short fingerprint to print beside the code (not secret).
    pub fn fingerprint(&self) -> String {
        b64(&haystash_core::crypto::sha256(self.wrapped.as_bytes())[..6])
    }
}
