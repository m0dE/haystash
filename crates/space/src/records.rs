//! The default record store: collections of records, each a map of fields, merged per field by
//! last writer wins (design 01 §3.9, §4.5; from fea2412 `doc.rs`).
//!
//! Every field keeps the [`Version`] that wrote it: the change's place in the total order
//! `(hlc, device)` plus the op's index inside the change. A delete is a tombstone version that
//! hides fields written at or before it; a later write brings the record back. Applying a set of
//! ops in any order, any number of times, gives the same store, and [`RecordStore::merge`] is
//! commutative, associative and idempotent, so a snapshot plus late changes is still correct.

use crate::hlc::Hlc;
use crate::ids::{DeviceId, Hash32};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The ops this store understands. Anything else in a change is kept but ignored here.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum RecordOp {
    Set {
        col: String,
        id: String,
        fields: BTreeMap<String, Value>,
    },
    Delete {
        col: String,
        id: String,
    },
}

impl RecordOp {
    pub fn set(col: &str, id: &str, fields: impl IntoIterator<Item = (String, Value)>) -> Self {
        RecordOp::Set {
            col: col.into(),
            id: id.into(),
            fields: fields.into_iter().collect(),
        }
    }
    pub fn delete(col: &str, id: &str) -> Self {
        RecordOp::Delete {
            col: col.into(),
            id: id.into(),
        }
    }
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("ops serialize")
    }
}

/// A write's place in the total order: `(hlc, device, op index)`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub hlc: Hlc,
    pub device: DeviceId,
    pub op: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub value: Value,
    pub ver: Version,
}

/// A total order on values, used only to break exact version ties deterministically.
fn canonical(v: &Value) -> String {
    v.to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub fields: BTreeMap<String, Field>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<Version>,
}

impl Record {
    /// The visible fields, or `None` if nothing is visible.
    pub fn visible(&self) -> Option<Map<String, Value>> {
        let out: Map<String, Value> = self
            .fields
            .iter()
            .filter(|(_, f)| self.deleted.as_ref().is_none_or(|d| f.ver > *d))
            .map(|(k, f)| (k.clone(), f.value.clone()))
            .collect();
        (!out.is_empty()).then_some(out)
    }
    fn merge_field(&mut self, k: &str, value: &Value, ver: &Version) {
        let keep = self.fields.get(k).is_some_and(|f| {
            // Equal versions are the same write replayed; compare values only for determinism.
            f.ver > *ver || (f.ver == *ver && canonical(&f.value) >= canonical(value))
        });
        if !keep {
            self.fields.insert(
                k.to_string(),
                Field {
                    value: value.clone(),
                    ver: ver.clone(),
                },
            );
        }
    }
    fn merge_delete(&mut self, ver: &Version) {
        if self.deleted.as_ref().is_none_or(|d| ver > d) {
            self.deleted = Some(ver.clone());
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordStore {
    pub cols: BTreeMap<String, BTreeMap<String, Record>>,
}

impl RecordStore {
    /// Apply one change's ops at `(hlc, device)`. Values that are not [`RecordOp`]s are skipped.
    pub fn apply_ops(&mut self, ops: &[Value], hlc: Hlc, device: &DeviceId) {
        for (i, op) in ops.iter().enumerate() {
            let Ok(op) = serde_json::from_value::<RecordOp>(op.clone()) else {
                continue;
            };
            let ver = Version {
                hlc,
                device: device.clone(),
                op: i as u32,
            };
            self.apply(&op, &ver);
        }
    }

    pub fn apply(&mut self, op: &RecordOp, ver: &Version) {
        match op {
            RecordOp::Set { col, id, fields } => {
                let r = self.record_mut(col, id);
                for (k, v) in fields {
                    r.merge_field(k, v, ver);
                }
            }
            RecordOp::Delete { col, id } => self.record_mut(col, id).merge_delete(ver),
        }
    }

    fn record_mut(&mut self, col: &str, id: &str) -> &mut Record {
        self.cols
            .entry(col.to_string())
            .or_default()
            .entry(id.to_string())
            .or_default()
    }

    /// State-based merge: per-field maximum.
    pub fn merge(&mut self, other: &RecordStore) {
        for (col, recs) in &other.cols {
            for (id, theirs) in recs {
                let r = self.record_mut(col, id);
                if let Some(d) = &theirs.deleted {
                    r.merge_delete(d);
                }
                for (k, f) in &theirs.fields {
                    r.merge_field(k, &f.value, &f.ver);
                }
            }
        }
    }

    pub fn get(&self, col: &str, id: &str) -> Option<Map<String, Value>> {
        self.cols.get(col)?.get(id)?.visible()
    }

    /// Visible records of a collection, by id.
    pub fn list(&self, col: &str) -> Vec<(String, Map<String, Value>)> {
        self.cols
            .get(col)
            .map(|recs| {
                recs.iter()
                    .filter_map(|(id, r)| r.visible().map(|m| (id.clone(), m)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A hash of the whole store (versions included): equal hashes, equal state.
    pub fn state_hash(&self) -> Hash32 {
        Hash32::of(&serde_json::to_vec(self).expect("store serializes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn dev(n: u8) -> DeviceId {
        DeviceId(format!("dev{n}"))
    }

    #[test]
    fn last_writer_wins_per_field_and_delete_hides_older() {
        let mut s = RecordStore::default();
        let set = |f: &str, v: i64| RecordOp::set("c", "a", [(f.to_string(), json!(v))]).to_value();
        s.apply_ops(&[set("x", 1)], Hlc::new(2, 0), &dev(1));
        s.apply_ops(&[set("x", 0), set("y", 5)], Hlc::new(1, 0), &dev(2));
        assert_eq!(
            s.get("c", "a").unwrap(),
            json!({"x":1,"y":5}).as_object().unwrap().clone()
        );
        s.apply_ops(
            &[RecordOp::delete("c", "a").to_value()],
            Hlc::new(3, 0),
            &dev(1),
        );
        assert!(s.get("c", "a").is_none());
        s.apply_ops(&[set("y", 2)], Hlc::new(4, 0), &dev(2));
        assert_eq!(
            s.get("c", "a").unwrap(),
            json!({"y":2}).as_object().unwrap().clone()
        );
        // Within one change, the later op wins.
        s.apply_ops(&[set("z", 1), set("z", 2)], Hlc::new(5, 0), &dev(1));
        assert_eq!(s.get("c", "a").unwrap()["z"], json!(2));
        // Unknown ops are ignored.
        s.apply_ops(&[json!({"op":"rename","to":"b"})], Hlc::new(6, 0), &dev(1));
    }

    fn arb_ops() -> impl Strategy<Value = Vec<(u8, u8, i64, bool, u16, u8)>> {
        prop::collection::vec(
            (
                0u8..3,
                0u8..3,
                -3i64..3,
                prop::bool::weighted(0.15),
                0u16..40,
                0u8..3,
            ),
            0..40,
        )
    }

    fn build(ops: &[(u8, u8, i64, bool, u16, u8)]) -> RecordStore {
        let mut s = RecordStore::default();
        for (rec, f, v, del, t, d) in ops {
            let op = if *del {
                RecordOp::delete("c", &rec.to_string())
            } else {
                RecordOp::set("c", &rec.to_string(), [(format!("f{f}"), json!(v))])
            };
            s.apply_ops(&[op.to_value()], Hlc::new(*t as u64, 0), &dev(*d));
        }
        s
    }

    proptest! {
        #[test]
        fn merge_is_a_semilattice(a in arb_ops(), b in arb_ops(), c in arb_ops()) {
            let (sa, sb, sc) = (build(&a), build(&b), build(&c));
            let mut ab = sa.clone(); ab.merge(&sb);
            let mut ba = sb.clone(); ba.merge(&sa);
            prop_assert_eq!(&ab, &ba);
            let mut ab_c = ab.clone(); ab_c.merge(&sc);
            let mut bc = sb.clone(); bc.merge(&sc);
            let mut a_bc = sa.clone(); a_bc.merge(&bc);
            prop_assert_eq!(&ab_c, &a_bc);
            let mut aa = sa.clone(); aa.merge(&sa);
            prop_assert_eq!(&aa, &sa);
        }
    }
}
