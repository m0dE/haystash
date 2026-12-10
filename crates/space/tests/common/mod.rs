#![allow(dead_code)]
//! Shared fixtures: a space with three member devices (A created it, B and C were added).

use haystash_core::crypto;
use haystash_core::Claim;
use haystash_space::change::{
    change_aad, change_id, change_key, ChangeBody, Payload, VerifiedChange, CHANGE_V, KIND_CHANGE,
};
use haystash_space::hlc::Hlc;
use haystash_space::ids::Hash32;
use haystash_space::member::{Device, DeviceKeys};
use haystash_space::records::RecordOp;
use haystash_space::{resolve, Genesis, MemberView};
use serde_json::{json, Value};

/// A fixed "now" (2027) so tests never depend on the real clock.
pub const T0: u64 = 1_800_000_000_000;
pub const MIN: u64 = 60_000;

pub struct Fx {
    pub genesis: Genesis,
    pub entries: Vec<Claim>,
    pub a: Device,
    pub b: Device,
    pub c: Device,
}

impl Fx {
    pub fn new() -> Fx {
        let (mut a, genesis) =
            Device::create_space(DeviceKeys::generate(), "eu", "0.1.0", T0).unwrap();
        let mut fx_entries = vec![];
        let view = resolve(&genesis, &fx_entries).unwrap();
        let kb = DeviceKeys::generate();
        fx_entries.push(
            a.add_device(&view, kb.sign.public(), kb.boxk.public(), T0 + 10)
                .unwrap(),
        );
        let view = resolve(&genesis, &fx_entries).unwrap();
        let kc = DeviceKeys::generate();
        fx_entries.push(
            a.add_device(&view, kc.sign.public(), kc.boxk.public(), T0 + 20)
                .unwrap(),
        );
        let view = resolve(&genesis, &fx_entries).unwrap();
        let b = Device::join(kb, &view).unwrap();
        let c = Device::join(kc, &view).unwrap();
        Fx {
            genesis,
            entries: fx_entries,
            a,
            b,
            c,
        }
    }
    pub fn view(&self) -> MemberView {
        resolve(&self.genesis, &self.entries).unwrap()
    }
    /// Add entries and let every device take any secret sealed to it.
    pub fn publish(&mut self, es: impl IntoIterator<Item = Claim>) -> MemberView {
        self.entries.extend(es);
        let v = self.view();
        for d in [&mut self.a, &mut self.b, &mut self.c] {
            let _ = d.absorb(&v);
        }
        v
    }
}

pub fn set(col: &str, id: &str, field: &str, v: Value) -> Value {
    RecordOp::set(col, id, [(field.to_string(), v)]).to_value()
}

pub fn payload(ops: Vec<Value>) -> Payload {
    Payload::new(ops)
}

pub fn note(i: i64) -> Payload {
    payload(vec![set("notes", "n", "v", json!(i))])
}

/// Sign an arbitrary change envelope with `dev`'s key (for forging tests): valid signature,
/// sealed correctly under `dev`'s current published key, any seq / prev / hlc.
pub fn forge(
    dev: &Device,
    view: &MemberView,
    seq: u64,
    prev: Option<Hash32>,
    hlc: Hlc,
    p: &Payload,
) -> VerifiedChange {
    let epoch = view.epoch;
    let keys = dev.keyring().published(epoch, view.current_box()).unwrap();
    let aad = change_aad(&view.space, dev.id(), seq, hlc, epoch);
    let (iv, ct) = crypto::seal(
        &change_key(&keys.content),
        &crypto::pad(&serde_json::to_vec(p).unwrap()),
        &aad,
    );
    let body = ChangeBody {
        v: CHANGE_V,
        space: view.space.clone(),
        device: dev.id().clone(),
        seq,
        prev,
        hlc,
        epoch,
        member_head: view.head(),
        iv: iv.to_vec(),
        ct,
    };
    let claim = Claim::sign(&dev.keys().sign, KIND_CHANGE, &body);
    VerifiedChange {
        id: change_id(&claim).unwrap(),
        body,
        claim,
    }
}

/// A small xorshift for deterministic shuffles inside property tests.
pub fn shuffle<T>(v: &mut [T], seed: u64) {
    let mut x = seed | 1;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.swap(i, (x as usize) % (i + 1));
    }
}
