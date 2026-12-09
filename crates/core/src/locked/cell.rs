//! The cell format and its cryptography (`docs/db/SPEC.md` §2): Device cells under the column
//! key, Sealed and Offline cells to the owner's box key, and Waiting cells (plaintext, only
//! while a column is `locking`).

use crate::crypto;
use crate::custody::UserKeys;
use crate::encoding::{b64, unb64, Transcript};
use crate::error::{invalid, Error, Result};
use serde_json::Value;

/// Largest compact JSON encoding of a value that may be put in a cell (§2.2).
pub const MAX_VALUE_BYTES: usize = 1 << 20;
/// Postgres regex for a Device or Sealed cell (§2.4).
pub const CHECK_LOCKED: &str = r"^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$";
/// Postgres regex for a Device, Sealed or Waiting cell (§2.4).
pub const CHECK_LOCKING: &str = r"^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$|^hs0\.";
/// Postgres regex for a Device, Sealed or Offline cell: a locked column of an offline table
/// (§2.4, §6.4).
pub const CHECK_LOCKED_OFFLINE: &str = r"^hs1\.[kso]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$";
/// Postgres regex for a Device, Sealed, Offline or Waiting cell: a locking column of an offline
/// table (§2.4, §6.4).
pub const CHECK_LOCKING_OFFLINE: &str = r"^hs1\.[kso]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$|^hs0\.";

/// Version 1 always writes epoch 1 and reads any epoch (§2.1).
const EPOCH: u32 = 1;
const DEVICE: &str = "hs1.k.";
const SEALED: &str = "hs1.s.";
const OFFLINE: &str = "hs1.o.";
const WAITING: &str = "hs0.";

/// Where one cell lives: binds a cell to its project, table, column and row owner (L6).
#[derive(Clone, Copy, Debug)]
pub struct CellCtx<'a> {
    pub project: &'a str,
    pub table: &'a str,
    pub column: &'a str,
    pub owner: &'a str,
}

impl CellCtx<'_> {
    /// `ctx(kind)` of §2.3.
    pub(crate) fn bytes(&self, epoch: u32, kind: &str) -> Vec<u8> {
        let mut t = Transcript::new("haystash-cell:v1");
        t.str(self.project)
            .str(self.table)
            .str(self.column)
            .str(self.owner)
            .field(&epoch.to_be_bytes())
            .str(kind);
        t.into_bytes()
    }
    /// The `box_seal` context of a Sealed (`kind` "s") or Offline (`kind` "o") cell.
    fn sealed_context(&self, epoch: u32, kind: &str) -> String {
        format!("cell|{}", b64(&self.bytes(epoch, kind)))
    }
}

/// The form a cell was in (§2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Device,
    Sealed,
    Waiting,
    /// Sealed by the owner's own device to its own box public key, written while its root key
    /// was not open (offline tables, §6.4).
    Offline,
}

/// Compact JSON of a value that may go in a cell: never `null`, at most `MAX_VALUE_BYTES`.
fn value_json(value: &Value) -> Result<Vec<u8>> {
    if value.is_null() {
        return invalid("null is stored as SQL NULL, never in a cell");
    }
    let json = serde_json::to_vec(value)?;
    if json.len() > MAX_VALUE_BYTES {
        return invalid("a locked value is limited to 1 MiB of JSON");
    }
    Ok(json)
}

fn parse_value(json: &[u8]) -> Result<Value> {
    if json.len() > MAX_VALUE_BYTES {
        return invalid("cell holds more than 1 MiB of JSON");
    }
    match serde_json::from_slice(json) {
        Ok(Value::Null) => invalid("cell holds null"),
        Ok(v) => Ok(v),
        Err(_) => invalid("cell does not hold JSON"),
    }
}

/// Device cell under the column key.
pub fn encrypt(keys: &UserKeys, ctx: &CellCtx, value: &Value) -> Result<String> {
    let plaintext = crypto::pad(&value_json(value)?);
    let key = keys.locked_key(ctx.project, ctx.table, ctx.column, EPOCH);
    let (iv, ct) = crypto::seal(&key, &plaintext, &ctx.bytes(EPOCH, "k"));
    Ok(format!("{DEVICE}{EPOCH}.{}", b64(&[&iv[..], &ct].concat())))
}

/// Sealed cell to the owner's box public key (the server's migration path).
pub fn seal_for(owner_box_public: &[u8], ctx: &CellCtx, value: &Value) -> Result<String> {
    box_cell(SEALED, "s", owner_box_public, ctx, value)
}

/// Offline cell (`hs1.o.`, §2.4): sealed by the owner's own device to the owner's own box public
/// key, for a write made while the root key is not open. `own_box_public` must come from the
/// device's own root key, never from a server response; `ctx.owner` from the device's session.
pub fn seal_for_self(own_box_public: &[u8], ctx: &CellCtx, value: &Value) -> Result<String> {
    box_cell(OFFLINE, "o", own_box_public, ctx, value)
}

/// A Sealed or Offline cell: `prefix`, the epoch, and the box sealed under the context of `kind`.
fn box_cell(
    prefix: &str,
    kind: &str,
    box_public: &[u8],
    ctx: &CellCtx,
    value: &Value,
) -> Result<String> {
    let plaintext = crypto::pad(&value_json(value)?);
    let sealed = crypto::box_seal(box_public, &plaintext, &ctx.sealed_context(EPOCH, kind))?;
    Ok(format!("{prefix}{EPOCH}.{}", b64(&sealed)))
}

/// Waiting cell: `hs0.<json>`.
pub fn waiting(value: &Value) -> Result<String> {
    let json = String::from_utf8(value_json(value)?).expect("serde_json writes UTF-8");
    Ok(format!("{WAITING}{json}"))
}

/// What a settle names the cell it replaces by (§2.5): the lowercase hex SHA-256 of the cell's
/// text, exactly as it was read.
pub fn cell_digest(cell: &str) -> String {
    crypto::sha256(cell.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The form of a cell, by prefix only.
pub fn form(cell: &str) -> Option<Origin> {
    if cell.starts_with(DEVICE) {
        Some(Origin::Device)
    } else if cell.starts_with(SEALED) {
        Some(Origin::Sealed)
    } else if cell.starts_with(OFFLINE) {
        Some(Origin::Offline)
    } else if cell.starts_with(WAITING) {
        Some(Origin::Waiting)
    } else {
        None
    }
}

/// Open a Device, Sealed, Offline or Waiting cell.
pub fn open(keys: &UserKeys, ctx: &CellCtx, cell: &str) -> Result<(Value, Origin)> {
    if let Some(json) = cell.strip_prefix(WAITING) {
        return Ok((parse_value(json.as_bytes())?, Origin::Waiting));
    }
    let origin = form(cell).ok_or_else(|| Error::Invalid("not a cell".into()))?;
    // Every `hs1.` prefix has the length of `DEVICE`.
    let (epoch, data) = cell[DEVICE.len()..]
        .split_once('.')
        .ok_or_else(|| Error::Invalid("not a cell".into()))?;
    let epoch = parse_epoch(epoch)?;
    let raw = unb64(data)?;
    let padded = match origin {
        Origin::Device => {
            if raw.len() < 12 + 16 {
                return invalid("cell is too short");
            }
            let key = keys.locked_key(ctx.project, ctx.table, ctx.column, epoch);
            let iv: [u8; 12] = raw[..12].try_into().unwrap();
            crypto::open(&key, &iv, &raw[12..], &ctx.bytes(epoch, "k"))?
        }
        Origin::Sealed => crypto::box_open(&keys.boxk, &raw, &ctx.sealed_context(epoch, "s"))?,
        Origin::Offline => crypto::box_open(&keys.boxk, &raw, &ctx.sealed_context(epoch, "o"))?,
        Origin::Waiting => return invalid("not a cell"),
    };
    Ok((parse_value(crypto::unpad(&padded)?)?, origin))
}

/// A decimal `u32` in canonical form (no sign, no leading zero), so one cell has one spelling.
fn parse_epoch(s: &str) -> Result<u32> {
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    match s.parse() {
        Ok(e) if canonical => Ok(e),
        _ => invalid("bad cell epoch"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Secret;
    use crate::locked::fixtures::{notes_manifest, row, users, CTX};
    use crate::locked::open_row;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn device_cell_round_trips() {
        let (a, _) = users();
        let v = json!("hello");
        let c = encrypt(a, &CTX, &v).unwrap();
        assert!(c.starts_with("hs1.k.1."));
        assert_eq!(form(&c), Some(Origin::Device));
        assert_eq!(open(a, &CTX, &c).unwrap(), (v.clone(), Origin::Device));
        assert_ne!(c, encrypt(a, &CTX, &v).unwrap(), "fresh iv every time");
    }

    #[test]
    fn sealed_cell_round_trips() {
        let (a, _) = users();
        let v = json!({ "n": 1 });
        let c = seal_for(a.boxk.public(), &CTX, &v).unwrap();
        assert!(c.starts_with("hs1.s.1."));
        assert_eq!(form(&c), Some(Origin::Sealed));
        assert_eq!(open(a, &CTX, &c).unwrap(), (v, Origin::Sealed));
        assert!(seal_for(b"not a key", &CTX, &json!(1)).is_err());
    }

    #[test]
    fn waiting_cell_opens() {
        let (a, _) = users();
        let v = json!({ "a": [1, "é"] });
        let c = waiting(&v).unwrap();
        assert_eq!(c, r#"hs0.{"a":[1,"é"]}"#);
        assert_eq!(form(&c), Some(Origin::Waiting));
        assert_eq!(open(a, &CTX, &c).unwrap(), (v, Origin::Waiting));
        // As Postgres prints jsonb (with spaces), from the migration in SPEC §5.
        assert_eq!(
            open(a, &CTX, r#"hs0.{"a": [1, "é"]}"#).unwrap().0,
            json!({ "a": [1, "é"] })
        );
        assert!(open(a, &CTX, "hs0.null").is_err());
        assert!(open(a, &CTX, "hs0.not json").is_err());
    }

    #[test]
    fn value_shapes_round_trip() {
        let (a, _) = users();
        let big = "x".repeat(MAX_VALUE_BYTES - 2); // exactly 1 MiB of JSON with its quotes
        let shapes = [
            json!("a string"),
            json!(""),
            json!("emoji 🌾 and ünïcode"),
            json!(i64::MAX),
            json!(i64::MIN),
            json!(-0.125),
            json!(1.7976931348623157e308),
            json!(true),
            json!(false),
            json!([1, "two", null, [3.5]]),
            json!({ "a": { "b": [ { "c": null, "d": "e" } ] }, "z": 0 }),
            json!(big),
        ];
        for v in shapes {
            let d = encrypt(a, &CTX, &v).unwrap();
            assert_eq!(open(a, &CTX, &d).unwrap(), (v.clone(), Origin::Device));
            let s = seal_for(a.boxk.public(), &CTX, &v).unwrap();
            assert_eq!(open(a, &CTX, &s).unwrap(), (v.clone(), Origin::Sealed));
            let w = waiting(&v).unwrap();
            assert_eq!(open(a, &CTX, &w).unwrap(), (v, Origin::Waiting));
        }
    }

    #[test]
    fn oversize_value_is_refused() {
        let (a, _) = users();
        let v = json!("x".repeat(MAX_VALUE_BYTES - 1)); // one byte over
        assert!(encrypt(a, &CTX, &v).is_err());
        assert!(seal_for(a.boxk.public(), &CTX, &v).is_err());
        assert!(waiting(&v).is_err());
    }

    #[test]
    fn null_is_refused_by_encrypt() {
        let (a, _) = users();
        assert!(encrypt(a, &CTX, &Value::Null).is_err());
        assert!(seal_for(a.boxk.public(), &CTX, &Value::Null).is_err());
        assert!(waiting(&Value::Null).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// L6: a cell opens only for its user, project, table, column and owner, and only unmodified.
        #[test]
        fn l6_cell_does_not_open_elsewhere(
            sealed in any::<bool>(),
            which in 0usize..5,
            other in "[a-z_]{1,8}",
            pos in any::<prop::sample::Index>(),
            mask in 1u8..128,
        ) {
            prop_assume!(which == 0 || ![CTX.table, CTX.column, CTX.owner].contains(&other.as_str()));
            let (a, b) = users();
            let v = json!({ "secret": "value" });
            let cell = if sealed {
                seal_for(a.boxk.public(), &CTX, &v).unwrap()
            } else {
                encrypt(a, &CTX, &v).unwrap()
            };
            prop_assert!(open(a, &CTX, &cell).is_ok());

            let mut ctx = CTX;
            let mut keys = a;
            match which {
                0 => keys = b,
                1 => ctx.project = other.as_str(),
                2 => ctx.table = other.as_str(),
                3 => ctx.column = other.as_str(),
                _ => ctx.owner = other.as_str(),
            }
            prop_assert!(open(keys, &ctx, &cell).is_err());

            let mut bytes = cell.into_bytes();
            let i = pos.index(bytes.len());
            bytes[i] ^= mask; // stays ASCII, so stays a string
            let flipped = String::from_utf8(bytes).unwrap();
            prop_assert!(open(a, &CTX, &flipped).is_err());
        }
    }

    #[test]
    fn check_regexes_match_forms() {
        let (a, _) = users();
        let locked = regex::Regex::new(CHECK_LOCKED).unwrap();
        let locking = regex::Regex::new(CHECK_LOCKING).unwrap();
        let d = encrypt(a, &CTX, &json!("x")).unwrap();
        let s = seal_for(a.boxk.public(), &CTX, &json!("x")).unwrap();
        let w = waiting(&json!("x")).unwrap();
        for c in [&d, &s] {
            assert!(locked.is_match(c) && locking.is_match(c));
        }
        assert!(!locked.is_match(&w) && locking.is_match(&w));
        for bad in ["hello", "hs1.x.1.aa"] {
            assert!(!locked.is_match(bad) && !locking.is_match(bad));
        }
    }

    /// O10 (§2.4, §6.4): an Offline cell opens only with its owner's box key and only as an
    /// Offline cell, never as a Sealed one (and the other way round), and settles like one.
    #[test]
    fn offline_cell_round_trips_and_is_its_own_kind() {
        let (a, b) = users();
        let v = json!({ "n": 2 });
        let c = seal_for_self(a.boxk.public(), &CTX, &v).unwrap();
        assert!(c.starts_with("hs1.o.1."));
        assert_eq!(form(&c), Some(Origin::Offline));
        assert_eq!(open(a, &CTX, &c).unwrap(), (v.clone(), Origin::Offline));
        assert!(open(b, &CTX, &c).is_err(), "another user's keys");
        for other in [
            CellCtx { owner: "u2", ..CTX },
            CellCtx { column: "x", ..CTX },
            CellCtx { table: "x", ..CTX },
            CellCtx {
                project: "p_OTHER",
                ..CTX
            },
        ] {
            assert!(open(a, &other, &c).is_err());
        }
        // Relabelled: an `o` body under the `s` prefix and the other way round do not open.
        let as_sealed = c.replacen("hs1.o.", "hs1.s.", 1);
        assert!(open(a, &CTX, &as_sealed).is_err());
        let s = seal_for(a.boxk.public(), &CTX, &v).unwrap();
        assert!(open(a, &CTX, &s.replacen("hs1.s.", "hs1.o.", 1)).is_err());
        // The Postgres checks: only the offline forms accept it.
        let re = |p: &str| regex_lite(p, &c);
        assert!(!re(CHECK_LOCKED) && !re(CHECK_LOCKING));
        assert!(re(CHECK_LOCKED_OFFLINE) && re(CHECK_LOCKING_OFFLINE));
        assert!(regex_lite(CHECK_LOCKED_OFFLINE, &s));
        assert!(!regex_lite(CHECK_LOCKED_OFFLINE, "hs0.1"));
        assert!(regex_lite(CHECK_LOCKING_OFFLINE, "hs0.1"));
        // It settles like a Sealed cell.
        let m = notes_manifest();
        let mut r = row(json!({ "id": "r1", "body": c.clone() }));
        let settle = open_row(a, &m, "notes", "u1", &mut r).unwrap();
        assert_eq!(r["body"], v);
        assert_eq!(settle["body"]["was"], json!(cell_digest(&c)));
        assert_eq!(
            cell_digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// The four check regexes, matched the way Postgres does for these simple forms: one
    /// alternative per `|`, each anchored, `[...]` classes, `{1,10}` and `+`.
    fn regex_lite(pattern: &str, s: &str) -> bool {
        pattern.split('|').any(|alt| {
            let ks = alt.contains("[ks]");
            let kso = alt.contains("[kso]");
            if alt == r"^hs0\." {
                return s.starts_with("hs0.");
            }
            let Some(rest) = s.strip_prefix("hs1.") else {
                return false;
            };
            let mut parts = rest.splitn(3, '.');
            let (kind, epoch, body) = (parts.next(), parts.next(), parts.next());
            let kind_ok = match kind {
                Some("k") | Some("s") => ks || kso,
                Some("o") => kso,
                _ => false,
            };
            kind_ok
                && epoch.is_some_and(|e| {
                    (1..=10).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_digit())
                })
                && body.is_some_and(|b| {
                    !b.is_empty()
                        && b.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                })
        })
    }

    #[test]
    fn epoch_is_bound_and_any_epoch_reads() {
        let (a, _) = users();
        let v = json!({ "e": "poch" });
        let d = encrypt(a, &CTX, &v).unwrap();
        let s = seal_for(a.boxk.public(), &CTX, &v).unwrap();
        for cell in [&d, &s] {
            assert!(cell[3..].starts_with(".k.1.") || cell[3..].starts_with(".s.1."));
            for epoch in [".2.", ".01."] {
                let moved = format!("{}{epoch}{}", &cell[..5], &cell[8..]);
                assert!(open(a, &CTX, &moved).is_err(), "{epoch}");
            }
        }
        // A Device cell written at epoch 2 opens, under the epoch-2 key and context.
        let key = a.locked_key(CTX.project, CTX.table, CTX.column, 2);
        let pt = crypto::pad(&serde_json::to_vec(&v).unwrap());
        let (iv, ct) = crypto::seal(&key, &pt, &CTX.bytes(2, "k"));
        let cell = format!("hs1.k.2.{}", b64(&[&iv[..], &ct].concat()));
        assert_eq!(open(a, &CTX, &cell).unwrap(), (v, Origin::Device));
    }

    // ---- known-answer vectors: docs/db/vectors.json ----

    const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/db/vectors.json");

    fn vector_keys() -> UserKeys {
        UserKeys::from_root(Secret::from_bytes(crypto::sha256(
            b"haystash-db locked-columns test vectors v1",
        )))
    }

    #[test]
    #[ignore = "rewrites docs/db/vectors.json; run by hand when the format changes"]
    fn write_vectors() {
        let k = vector_keys();
        let v = |s: &str| json!({ "text": s, "emoji": "🌾", "n": [1, 2.5] });
        let cells = json!([
            { "form": "device", "value": v("device"), "cell": encrypt(&k, &CTX, &v("device")).unwrap() },
            { "form": "sealed", "value": v("sealed"), "cell": seal_for(k.boxk.public(), &CTX, &v("sealed")).unwrap() },
            { "form": "waiting", "value": v("waiting"), "cell": waiting(&v("waiting")).unwrap() },
        ]);
        let doc = json!({
            "about": "Known-answer cells for docs/db/SPEC.md section 2. The user root is sha256(\"haystash-db locked-columns test vectors v1\"). Written by crates/core locked::tests::write_vectors, checked by vectors_still_open.",
            "project": CTX.project,
            "table": CTX.table,
            "column": CTX.column,
            "owner": CTX.owner,
            "epoch": 1,
            "column_key": b64(&k.locked_key(CTX.project, CTX.table, CTX.column, 1)),
            "cells": cells,
        });
        std::fs::write(VECTORS, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }

    #[test]
    fn vectors_still_open() {
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
        let k = vector_keys();
        let s = |f: &str| doc[f].as_str().unwrap().to_string();
        let (project, table, column, owner) = (s("project"), s("table"), s("column"), s("owner"));
        let ctx = CellCtx {
            project: &project,
            table: &table,
            column: &column,
            owner: &owner,
        };
        assert_eq!(
            s("column_key"),
            b64(&k.locked_key(&project, &table, &column, 1))
        );
        let cells = doc["cells"].as_array().unwrap();
        assert_eq!(cells.len(), 3);
        for (c, origin) in cells
            .iter()
            .zip([Origin::Device, Origin::Sealed, Origin::Waiting])
        {
            let (value, got) = open(&k, &ctx, c["cell"].as_str().unwrap()).unwrap();
            assert_eq!(got, origin);
            assert_eq!(value, c["value"]);
        }
    }
}
