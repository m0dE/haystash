//! Whole rows (`docs/db/SPEC.md` §2.2, §2.5): lock every manifest column of a row before it is
//! sent, and open every one after it is read.

use super::cell::{cell_digest, encrypt, form, open, CellCtx, Origin};
use super::manifest::ManifestBody;
use crate::custody::UserKeys;
use crate::error::{invalid, Result};
use serde_json::{Map, Value};

/// An optionally signed run of decimal digits, with an optional fraction if `fraction`.
fn is_decimal(s: &str, fraction: bool) -> bool {
    let digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    match s.split_once('.') {
        Some((int, frac)) => fraction && digits(int) && digits(frac),
        None => digits(s),
    }
}

/// Does `value` (not null) have the JSON shape of `logical_type` (§2.2)?
fn fits(logical_type: &str, value: &Value) -> bool {
    match logical_type {
        "text" | "uuid" | "date" | "timestamptz" => value.is_string(),
        "integer" => value.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
        "double precision" => value.is_number(),
        "bigint" => value
            .as_str()
            .is_some_and(|s| is_decimal(s, false) && s.parse::<i64>().is_ok()),
        "numeric" => value.as_str().is_some_and(|s| is_decimal(s, true)),
        "boolean" => value.is_boolean(),
        "jsonb" => true,
        _ => false,
    }
}

/// Replace every non-null `locking`/`locked` manifest column of `table` in `row` with a Device
/// cell; refuse a value that does not fit the column's logical type (§2.2) or any value for a
/// `dropped` column. A refused row is left untouched.
/// `owner` must be the row's own `owner` value: it is part of every cell's context.
pub fn lock_row(
    keys: &UserKeys,
    m: &ManifestBody,
    table: &str,
    owner: &str,
    row: &mut Map<String, Value>,
) -> Result<()> {
    lock_row_with(m, table, owner, row, |ctx, value| encrypt(keys, ctx, value))
}

/// [`lock_row`] with the cell made by `make_cell` (an offline table seals to the owner's own
/// box key instead, §6.4). The same checks, in the same order.
pub fn lock_row_with(
    m: &ManifestBody,
    table: &str,
    owner: &str,
    row: &mut Map<String, Value>,
    mut make_cell: impl FnMut(&CellCtx, &Value) -> Result<String>,
) -> Result<()> {
    let mut cells = Vec::new();
    for c in m.columns.iter().filter(|c| c.table == table) {
        let Some(value) = row.get(&c.column) else {
            continue;
        };
        let name = format!("{table}.{}", c.column);
        match c.state.as_str() {
            "dropped" => return invalid(format!("{name} was dropped and takes no value")),
            "locking" | "locked" => {}
            _ => return invalid(format!("{name}: unknown state")),
        }
        if value.is_null() {
            continue;
        }
        if !fits(&c.logical_type, value) {
            return invalid(format!("{name} needs a {} value", c.logical_type));
        }
        let ctx = CellCtx {
            project: &m.project,
            table,
            column: &c.column,
            owner,
        };
        cells.push((c.column.clone(), make_cell(&ctx, value)?));
    }
    for (column, cell) in cells {
        row.insert(column, Value::String(cell));
    }
    Ok(())
}

/// Open every manifest column of `table` in `row`. Returns the columns that were Sealed, Offline
/// or Waiting, each as `{"cell": <Device cell>, "was": <cell_digest of the cell opened>}`: the
/// `set` of a compare-and-swap settle (§2.5). A refused row is left untouched.
/// `owner` must be the row's own `owner` value: it is part of every cell's context.
pub fn open_row(
    keys: &UserKeys,
    m: &ManifestBody,
    table: &str,
    owner: &str,
    row: &mut Map<String, Value>,
) -> Result<Map<String, Value>> {
    let mut opened = Vec::new();
    let mut settle = Map::new();
    for c in m.columns.iter().filter(|c| c.table == table) {
        let Some(value) = row.get(&c.column) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let name = format!("{table}.{}", c.column);
        let cell = match value.as_str() {
            Some(s) if form(s).is_some() => s,
            _ => return invalid(format!("{name} holds a value that is not a cell")),
        };
        // A Waiting cell is plaintext; it may exist only while its column is `locking` (§2.1).
        if form(cell) == Some(Origin::Waiting) && c.state != "locking" {
            return invalid(format!("{name} holds a Waiting cell but is not locking"));
        }
        let ctx = CellCtx {
            project: &m.project,
            table,
            column: &c.column,
            owner,
        };
        let (value, origin) = open(keys, &ctx, cell)?;
        // Settling is best-effort (§2.5): a value that cannot be re-encrypted is still read.
        if origin != Origin::Device && c.state != "dropped" {
            if let Ok(new) = encrypt(keys, &ctx, &value) {
                settle.insert(
                    c.column.clone(),
                    serde_json::json!({ "cell": new, "was": cell_digest(cell) }),
                );
            }
        }
        opened.push((c.column.clone(), value));
    }
    for (column, value) in opened {
        row.insert(column, value);
    }
    Ok(settle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::locked::fixtures::{body, col, notes_manifest, row, users, CTX};
    use crate::locked::{seal_for, waiting, MAX_VALUE_BYTES};
    use serde_json::json;

    fn manifest_with(ty: &str) -> ManifestBody {
        body(CTX.project, 1, vec![col("notes", "c", ty, "locked")])
    }

    #[test]
    fn logical_types_are_enforced() {
        let (a, _) = users();
        let try_lock = |ty: &str, v: Value| {
            let mut r = row(json!({ "c": v }));
            lock_row(a, &manifest_with(ty), "notes", "u1", &mut r)
        };
        let cases: Vec<(&str, Value, Value)> = vec![
            ("text", json!("hi"), json!(1)),
            (
                "uuid",
                json!("8d6f6c1e-4a59-4f1e-9d0e-2b0c1f0e8a11"),
                json!(true),
            ),
            ("date", json!("2026-12-03"), json!(20261203)),
            ("timestamptz", json!("2026-12-03T10:00:00+00:00"), json!([])),
            ("integer", json!(-2147483648), json!(2147483648i64)),
            ("integer", json!(7), json!(1.5)),
            ("double precision", json!(1.5), json!("1.5")),
            (
                "bigint",
                json!("-9223372036854775808"),
                json!(9223372036854775807i64),
            ),
            ("bigint", json!("+42"), json!("9223372036854775808")),
            ("bigint", json!("0"), json!("1.5")),
            ("numeric", json!("-12.50"), json!(12.5)),
            (
                "numeric",
                json!("1234567890123456789012345678901234567890"),
                json!("1e5"),
            ),
            ("numeric", json!("3"), json!("1.")),
            ("boolean", json!(true), json!("true")),
            (
                "jsonb",
                json!({ "a": [1] }),
                json!({ "a": "x".repeat(MAX_VALUE_BYTES) }),
            ),
        ];
        for (ty, ok, bad) in cases {
            assert!(try_lock(ty, ok.clone()).is_ok(), "{ty} accepts {ok}");
            assert!(try_lock(ty, bad.clone()).is_err(), "{ty} refuses {bad}");
        }
        // Only the ten names of §6.3; the server maps Postgres's own spellings to them (§4.4).
        for ty in ["money", "timestamp with time zone", "numeric(10,2)"] {
            assert!(try_lock(ty, json!("1")).is_err(), "unknown type {ty}");
        }
    }

    #[test]
    fn lock_row_then_open_row() {
        let (a, b) = users();
        let m = notes_manifest();
        let plain = row(json!({
            "id": "r1", "owner": "u1", "body": "dear diary", "score": 7, "title": "not locked here"
        }));
        let mut r = plain.clone();
        lock_row(a, &m, "notes", "u1", &mut r).unwrap();
        for c in ["body", "score"] {
            assert_eq!(form(r[c].as_str().unwrap()), Some(Origin::Device));
        }
        assert_eq!(r["id"], plain["id"]);
        assert_eq!(r["title"], plain["title"]);
        let locked = r.clone();
        assert_eq!(open_row(a, &m, "notes", "u1", &mut r).unwrap(), Map::new());
        assert_eq!(r, plain);

        // Bound to the owner and the user.
        assert!(open_row(a, &m, "notes", "u2", &mut locked.clone()).is_err());
        assert!(open_row(b, &m, "notes", "u1", &mut locked.clone()).is_err());

        // Nulls stay null; a dropped column takes no value at all; a refused row is untouched.
        let mut r = row(json!({ "body": null, "score": 1 }));
        lock_row(a, &m, "notes", "u1", &mut r).unwrap();
        assert_eq!(r["body"], Value::Null);
        let bad = row(json!({ "body": "x", "old": "y" }));
        let mut r = bad.clone();
        assert!(lock_row(a, &m, "notes", "u1", &mut r).is_err());
        assert_eq!(r, bad);
        let mut r = row(json!({ "old": null }));
        assert!(lock_row(a, &m, "notes", "u1", &mut r).is_err());
    }

    /// `lock_row_with` makes each cell with the given function, after the same checks.
    #[test]
    fn lock_row_with_uses_the_given_cell() {
        let m = notes_manifest();
        let mut seen = Vec::new();
        let mut r = row(json!({ "body": "x", "score": null, "title": "y" }));
        lock_row_with(&m, "notes", "u1", &mut r, |ctx, v| {
            seen.push((ctx.column.to_string(), ctx.owner.to_string(), v.clone()));
            Ok("cell".into())
        })
        .unwrap();
        assert_eq!(seen, [("body".into(), "u1".into(), json!("x"))]);
        assert_eq!(
            r,
            row(json!({ "body": "cell", "score": null, "title": "y" }))
        );
        let mut r = row(json!({ "score": 1.5 }));
        let e = lock_row_with(&m, "notes", "u1", &mut r, |_, _| Ok("cell".into()));
        assert!(matches!(e, Err(Error::Invalid(m)) if m == "notes.score needs a integer value"));
    }

    #[test]
    fn open_row_refuses_plaintext_in_locked_column() {
        let (a, _) = users();
        let m = notes_manifest();
        for v in [
            json!("dear diary"),
            json!(5),
            json!({ "a": 1 }),
            json!("hs1.k.1.AAAA"),
        ] {
            let mut r = row(json!({ "body": v }));
            let before = r.clone();
            assert!(open_row(a, &m, "notes", "u1", &mut r).is_err());
            assert_eq!(r, before);
        }
        // A Waiting cell is plaintext: only a `locking` column may hold one.
        let mut r = row(json!({ "body": waiting(&json!("x")).unwrap() }));
        assert!(open_row(a, &m, "notes", "u1", &mut r).is_err());
    }

    #[test]
    fn open_row_returns_settle_set() {
        let (a, _) = users();
        let m = notes_manifest();
        let ctx = |column| CellCtx { column, ..CTX };
        let mut r = row(json!({
            "id": "r1",
            "body": seal_for(a.boxk.public(), &ctx("body"), &json!("sealed")).unwrap(),
            "score": waiting(&json!(3)).unwrap(),
        }));
        let before = r.clone();
        let settle = open_row(a, &m, "notes", "u1", &mut r).unwrap();
        assert_eq!(r, row(json!({ "id": "r1", "body": "sealed", "score": 3 })));
        assert_eq!(settle.len(), 2);
        assert_eq!(
            open(a, &ctx("body"), settle["body"]["cell"].as_str().unwrap()).unwrap(),
            (json!("sealed"), Origin::Device)
        );
        assert_eq!(
            open(a, &ctx("score"), settle["score"]["cell"].as_str().unwrap()).unwrap(),
            (json!(3), Origin::Device)
        );
        // Compare-and-swap: each names the exact cell it replaces.
        for c in ["body", "score"] {
            assert_eq!(
                settle[c]["was"],
                json!(cell_digest(before[c].as_str().unwrap()))
            );
        }
    }

    /// §2.5: settling is best-effort. A value that opens but cannot be re-encrypted (here a
    /// Waiting cell whose compact re-encoding exceeds 1 MiB) is still returned, just not settled.
    #[test]
    fn settle_failure_does_not_fail_the_read() {
        let (a, _) = users();
        let m = notes_manifest();
        let n = MAX_VALUE_BYTES / 4 - 2;
        let raw = format!("[{}1e9]", "1e9,".repeat(n)); // each 1e9 re-encodes as 1000000000.0
        assert!(raw.len() <= MAX_VALUE_BYTES);
        let mut r = row(json!({
            "body": encrypt(a, &CTX, &json!("kept")).unwrap(),
            "score": format!("hs0.{raw}"),
        }));
        let settle = open_row(a, &m, "notes", "u1", &mut r).unwrap();
        assert_eq!(r["body"], json!("kept"));
        assert_eq!(r["score"].as_array().unwrap().len(), n + 1);
        assert!(settle.is_empty());
    }
}
