//! Built-in engine: a document store whose merge is a state-based CRDT.
//!
//! Every field carries the version (HLC) that last wrote it; a document delete is a
//! tombstone version that hides fields written at or before it. Merge = per-field
//! maximum, so applying the same changes in any order, any number of times, on any
//! device converges to the same state. Other engines (SQLite changesets, Yjs, Automerge)
//! plug in through raw payloads instead.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DocChange {
    pub col: String,
    pub doc: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub del: bool,
}

impl DocChange {
    pub fn set(col: &str, doc: &str, fields: impl IntoIterator<Item = (String, Value)>) -> Self {
        DocChange {
            col: col.into(),
            doc: doc.into(),
            set: fields.into_iter().collect(),
            del: false,
        }
    }
    pub fn delete(col: &str, doc: &str) -> Self {
        DocChange {
            col: col.into(),
            doc: doc.into(),
            set: BTreeMap::new(),
            del: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DocState {
    /// field -> (value, version, author)
    pub f: BTreeMap<String, (Value, String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d: Option<String>,
    /// Who wrote the tombstone `d`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub da: Option<String>,
}

impl DocState {
    pub fn visible(&self) -> Option<Map<String, Value>> {
        let mut out = Map::new();
        for (k, (v, ver, _)) in &self.f {
            if self.d.as_ref().is_none_or(|d| ver > d) {
                out.insert(k.clone(), v.clone());
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    /// Latest visible write: (version, author).
    pub fn last_write(&self) -> Option<(&str, &str)> {
        self.f
            .values()
            .filter(|(_, ver, _)| self.d.as_ref().is_none_or(|d| ver > d))
            .max_by(|a, b| a.1.cmp(&b.1))
            .map(|(_, v, a)| (v.as_str(), a.as_str()))
    }

    fn merge_field(&mut self, k: &str, v: &Value, ver: &str, author: &str) {
        match self.f.get(k) {
            // Ties (same version) can only be the same write replayed; compare values for determinism anyway.
            Some((ov, over, _))
                if over.as_str() > ver || (over == ver && canonical(ov) >= canonical(v)) => {}
            _ => {
                self.f.insert(
                    k.to_string(),
                    (v.clone(), ver.to_string(), author.to_string()),
                );
            }
        }
    }

    fn merge_delete(&mut self, ver: &str, author: Option<&str>) {
        if self.d.as_deref().is_none_or(|d| ver > d) {
            self.d = Some(ver.to_string());
            self.da = author.map(String::from);
        }
    }
}

/// A total order on values, used only to break exact version ties deterministically.
fn canonical(v: &Value) -> String {
    v.to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DocStore {
    pub cols: BTreeMap<String, BTreeMap<String, DocState>>,
}

impl DocStore {
    pub fn apply(&mut self, changes: &[DocChange], ver: &str, author: &str) {
        for c in changes {
            let st = self
                .cols
                .entry(c.col.clone())
                .or_default()
                .entry(c.doc.clone())
                .or_default();
            if c.del {
                st.merge_delete(ver, Some(author));
            }
            for (k, v) in &c.set {
                st.merge_field(k, v, ver, author);
            }
        }
    }

    pub fn merge(&mut self, other: &DocStore) {
        for (col, docs) in &other.cols {
            let mine = self.cols.entry(col.clone()).or_default();
            for (id, theirs) in docs {
                let st = mine.entry(id.clone()).or_default();
                if let Some(d) = &theirs.d {
                    st.merge_delete(d, theirs.da.as_deref());
                }
                for (k, (v, ver, a)) in &theirs.f {
                    st.merge_field(k, v, ver, a);
                }
            }
        }
    }

    /// `author`'s own writes in this store that `successor` doesn't have yet: deletes, then
    /// field sets. Used to carry writes that landed in a stream after it was rotated into the
    /// stream that replaced it (M5). Only the caller's own writes: a removed member's late
    /// writes to the old stream can never reach the new one through someone else.
    pub fn own_writes_missing_from(
        &self,
        successor: &DocStore,
        author: &str,
    ) -> (Vec<DocChange>, Vec<DocChange>) {
        let (mut dels, mut sets) = (vec![], vec![]);
        for (col, docs) in &self.cols {
            for (id, st) in docs {
                let theirs = successor.state(col, id);
                if let (Some(d), Some(a)) = (&st.d, &st.da) {
                    if a == author && theirs.and_then(|t| t.d.as_ref()).is_none_or(|td| td < d) {
                        dels.push(DocChange::delete(col, id));
                    }
                }
                let fields: BTreeMap<String, Value> =
                    st.f.iter()
                        .filter(|(k, (_, ver, a))| {
                            a == author
                                && st.d.as_ref().is_none_or(|d| ver > d)
                                && theirs
                                    .and_then(|t| t.f.get(*k))
                                    .is_none_or(|(_, tv, _)| tv < ver)
                        })
                        .map(|(k, (v, _, _))| (k.clone(), v.clone()))
                        .collect();
                if !fields.is_empty() {
                    sets.push(DocChange {
                        col: col.clone(),
                        doc: id.clone(),
                        set: fields,
                        del: false,
                    });
                }
            }
        }
        (dels, sets)
    }

    pub fn get(&self, col: &str, doc: &str) -> Option<Map<String, Value>> {
        self.cols.get(col)?.get(doc)?.visible()
    }

    pub fn state(&self, col: &str, doc: &str) -> Option<&DocState> {
        self.cols.get(col)?.get(doc)
    }

    /// Visible documents of a collection, each with its `id` field filled in.
    pub fn list(&self, col: &str) -> Vec<Map<String, Value>> {
        self.cols
            .get(col)
            .map(|docs| {
                docs.iter()
                    .filter_map(|(id, st)| {
                        st.visible().map(|mut m| {
                            m.insert("id".into(), Value::String(id.clone()));
                            m
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn doc_count(&self) -> usize {
        self.cols
            .values()
            .map(|d| d.values().filter(|s| s.visible().is_some()).count())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn ch(doc: &str, field: &str, v: i64) -> DocChange {
        DocChange::set("c", doc, [(field.to_string(), json!(v))])
    }

    #[test]
    fn last_writer_wins_per_field() {
        let mut s = DocStore::default();
        s.apply(&[ch("a", "x", 1)], "000000000000002-000000-dev1", "u");
        s.apply(&[ch("a", "x", 0)], "000000000000001-000000-dev2", "u");
        s.apply(&[ch("a", "y", 5)], "000000000000001-000000-dev2", "u");
        assert_eq!(
            s.get("c", "a").unwrap(),
            json!({"x":1,"y":5}).as_object().unwrap().clone()
        );
    }

    #[test]
    fn delete_hides_older_fields_and_allows_resurrection() {
        let mut s = DocStore::default();
        s.apply(&[ch("a", "x", 1)], "000000000000001-000000-dev1", "u");
        s.apply(
            &[DocChange::delete("c", "a")],
            "000000000000002-000000-dev1",
            "u",
        );
        assert!(s.get("c", "a").is_none());
        s.apply(&[ch("a", "y", 2)], "000000000000003-000000-dev1", "u");
        assert_eq!(
            s.get("c", "a").unwrap(),
            json!({"y":2}).as_object().unwrap().clone()
        );
    }

    #[derive(Debug, Clone)]
    struct Write {
        doc: u8,
        field: u8,
        val: i64,
        del: bool,
        ver: u32,
    }

    fn arb_write() -> impl Strategy<Value = Write> {
        (
            0u8..4,
            0u8..3,
            -5i64..5,
            prop::bool::weighted(0.15),
            0u32..50,
        )
            .prop_map(|(doc, field, val, del, ver)| Write {
                doc,
                field,
                val,
                del,
                ver,
            })
    }

    fn apply_all(ws: &[Write]) -> DocStore {
        let mut s = DocStore::default();
        for (i, w) in ws.iter().enumerate() {
            // unique versions: (logical time, tiebreak by original index as device)
            let ver = format!("{:015}-000000-d{:04}", w.ver, i);
            let c = if w.del {
                DocChange::delete("c", &w.doc.to_string())
            } else {
                ch(&w.doc.to_string(), &format!("f{}", w.field), w.val)
            };
            s.apply(&[c], &ver, "u");
        }
        s
    }

    proptest! {
        // The heart of conflict-free sync: order, duplication and batching never change the outcome.
        #[test]
        fn converges_regardless_of_order(ws in prop::collection::vec(arb_write(), 0..60), seed in any::<u64>()) {
            let indexed: Vec<(usize, Write)> = ws.iter().cloned().enumerate().collect();
            let mut shuffled = indexed.clone();
            let mut x = seed | 1;
            for i in (1..shuffled.len()).rev() {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                shuffled.swap(i, (x as usize) % (i + 1));
            }
            let run = |items: &[(usize, Write)], dup: bool| {
                let mut s = DocStore::default();
                for (i, w) in items {
                    let ver = format!("{:015}-000000-d{:04}", w.ver, i);
                    let c = if w.del { DocChange::delete("c", &w.doc.to_string()) } else { ch(&w.doc.to_string(), &format!("f{}", w.field), w.val) };
                    s.apply(std::slice::from_ref(&c), &ver, "u");
                    if dup { s.apply(&[c], &ver, "u"); }
                }
                s
            };
            let a = run(&indexed, false);
            let b = run(&shuffled, true);
            prop_assert_eq!(&a, &b);
            prop_assert_eq!(&a, &apply_all(&ws));
        }

        #[test]
        fn state_merge_is_commutative_associative_idempotent(a in prop::collection::vec(arb_write(), 0..30), b in prop::collection::vec(arb_write(), 0..30), c in prop::collection::vec(arb_write(), 0..30)) {
            let (sa, sb, sc) = (apply_all(&a), apply_all(&b), apply_all(&c));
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
