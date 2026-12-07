//! Offline tables on this device (`docs/db/SPEC.md` §8, "Offline tables"): the device storage
//! key and the sealing of local records, the locking of values written to the local copy (Device
//! cells while the keys are open, Offline cells to the user's own box key when they are not),
//! and the opening of local rows (locked values stay locked while the keys are closed).
//!
//! JavaScript stores and moves the sealed records and decides nothing about what a record or a
//! cell holds. It does hold the storage key as an opaque string: `local_open` returns it for the
//! client's `storage` to keep (encrypted under the non-extractable WebCrypto key in browsers),
//! and takes it back at the next start.

use crate::{local, rows_of, Client, DbError, Inner};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};
use haystash_core::local::{local_open, local_seal, storage_key, LocalCtx};
use haystash_core::locked::{self, CellCtx, ManifestBody};
use serde_json::{json, Map, Value};

/// The local copy open on this device: whose it is, its storage key, and the user's box public
/// key, known only from the user's own keys (at an unlock on this device), never from a server.
pub(crate) struct Local {
    user: String,
    key: [u8; 32],
    box_public: Option<Vec<u8>>,
}

impl Drop for Local {
    fn drop(&mut self) {
        self.key.fill(0);
        std::hint::black_box(&mut self.key);
    }
}

const META: &str = "meta";
const BOX: &str = "box";

fn closed() -> DbError {
    local("local_closed", "no local copy is open on this device")
}

fn unreadable() -> DbError {
    local(
        "storage_unreadable",
        "a record of the local copy can no longer be read",
    )
}

/// What a locked value reads as while the keys are closed.
fn placeholder() -> Value {
    json!({ "locked": true })
}

/// [`locked::lock_row`] with Offline cells (§2.4): every non-null `locking`/`locked` manifest
/// column of `table` in `row` is sealed to `own_box_public`; a value that does not fit its
/// column's logical type, or any value for a `dropped` column, is refused.
fn lock_row_for_self(
    own_box_public: &[u8],
    m: &ManifestBody,
    table: &str,
    owner: &str,
    row: &mut Map<String, Value>,
) -> Result<(), DbError> {
    let mut cells = Vec::new();
    for c in m.columns.iter().filter(|c| c.table == table) {
        let Some(value) = row.get(&c.column) else {
            continue;
        };
        let name = format!("{table}.{}", c.column);
        let bad = |m: String| local("invalid_value", m);
        match c.state.as_str() {
            "dropped" => return Err(bad(format!("{name} was dropped and takes no value"))),
            "locking" | "locked" => {}
            _ => return Err(bad(format!("{name}: unknown state"))),
        }
        if value.is_null() {
            continue;
        }
        if !fits(&c.logical_type, value) {
            return Err(bad(format!("{name} needs a {} value", c.logical_type)));
        }
        let ctx = CellCtx {
            project: &m.project,
            table,
            column: &c.column,
            owner,
        };
        let cell =
            locked::seal_for_self(own_box_public, &ctx, value).map_err(|e| bad(e.to_string()))?;
        cells.push((c.column.clone(), cell));
    }
    for (column, cell) in cells {
        row.insert(column, Value::String(cell));
    }
    Ok(())
}

/// Does `value` (not null) have the JSON shape of `logical_type` (§2.2)? The same check as
/// `core::locked` makes before a Device cell (kept private there).
fn fits(logical_type: &str, value: &Value) -> bool {
    let decimal = |s: &str, fraction: bool| {
        let digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());
        let s = s.strip_prefix(['+', '-']).unwrap_or(s);
        match s.split_once('.') {
            Some((int, frac)) => fraction && digits(int) && digits(frac),
            None => digits(s),
        }
    };
    match logical_type {
        "text" | "uuid" | "date" | "timestamptz" => value.is_string(),
        "integer" => value.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
        "double precision" => value.is_number(),
        "bigint" => value
            .as_str()
            .is_some_and(|s| decimal(s, false) && s.parse::<i64>().is_ok()),
        "numeric" => value.as_str().is_some_and(|s| decimal(s, true)),
        "boolean" => value.is_boolean(),
        "jsonb" => true,
        _ => false,
    }
}

impl Inner {
    /// The record context: the server's address stands for the project (a project with nothing
    /// locked has no signed project id to bind to).
    fn local_ctx<'a>(&'a self, l: &'a Local, store: &'a str, key: &'a str) -> LocalCtx<'a> {
        LocalCtx {
            project: &self.platform.base,
            user: &l.user,
            store,
            key,
        }
    }

    /// The signed-in account, when it is the local copy's user: the keys are open.
    fn local_account(&self) -> Option<std::rc::Rc<haystash_sdk::account::Account>> {
        let l = self.local.as_ref()?;
        self.account.clone().filter(|a| a.user_id == l.user)
    }
}

impl Client {
    /// Open the local copy of `user` with its stored storage key (base64url), or with a fresh
    /// one when `stored` is `None`. Returns the key to store (with the device factors' storage).
    pub fn local_open(&self, user: &str, stored: Option<&str>) -> Result<String, DbError> {
        let key: [u8; 32] = match stored {
            Some(s) => unb64(s)
                .ok()
                .and_then(|k| k.try_into().ok())
                .ok_or_else(unreadable)?,
            None => storage_key(),
        };
        let out = b64(&key);
        let mut i = self.inner.borrow_mut();
        let box_public = i
            .account
            .as_ref()
            .filter(|a| a.user_id == user)
            .map(|a| a.keys().boxk.public().to_vec());
        i.local = Some(Local {
            user: user.to_string(),
            key,
            box_public,
        });
        Ok(out)
    }

    /// Forget the local copy's key.
    pub fn local_close(&self) {
        self.inner.borrow_mut().local = None;
    }

    /// The user whose local copy is open.
    pub fn local_user(&self) -> Option<String> {
        self.inner.borrow().local.as_ref().map(|l| l.user.clone())
    }

    /// Are the keys of the local copy's user open (signed in as that user)?
    pub fn local_keys_open(&self) -> bool {
        self.inner.borrow().local_account().is_some()
    }

    /// Seal a record of the local copy.
    pub fn local_seal(&self, store: &str, key: &str, json: &[u8]) -> Result<Vec<u8>, DbError> {
        let i = self.inner.borrow();
        let l = i.local.as_ref().ok_or_else(closed)?;
        Ok(local_seal(&l.key, &i.local_ctx(l, store, key), json))
    }

    /// Open a record of the local copy; `storage_unreadable` if it is not one sealed for this
    /// user, store and key.
    pub fn local_unseal(&self, store: &str, key: &str, sealed: &[u8]) -> Result<Vec<u8>, DbError> {
        let i = self.inner.borrow();
        let l = i.local.as_ref().ok_or_else(closed)?;
        local_open(&l.key, &i.local_ctx(l, store, key), sealed).map_err(|_| unreadable())
    }

    /// While the keys are open: the user's box public key from their own root, sealed as the
    /// local `meta` record `box`, for writes made later with the keys closed. `None` otherwise.
    pub fn local_box_record(&self) -> Result<Option<Vec<u8>>, DbError> {
        let mut i = self.inner.borrow_mut();
        let Some(account) = i.local_account() else {
            return Ok(None);
        };
        let public = account.keys().boxk.public().to_vec();
        let l = i.local.as_mut().ok_or_else(closed)?;
        l.box_public = Some(public.clone());
        let body = json!({ "user": l.user, "box": b64(&public) }).to_string();
        let i = &*i;
        let l = i.local.as_ref().expect("open");
        Ok(Some(local_seal(
            &l.key,
            &i.local_ctx(l, META, BOX),
            body.as_bytes(),
        )))
    }

    /// Use a `box` record stored by [`local_box_record`](Client::local_box_record): it opens
    /// only under this user's storage key, so its key is the one this device took from the
    /// user's own root.
    pub fn local_use_box_record(&self, sealed: &[u8]) -> Result<(), DbError> {
        let mut i = self.inner.borrow_mut();
        let l = i.local.as_ref().ok_or_else(closed)?;
        let body =
            local_open(&l.key, &i.local_ctx(l, META, BOX), sealed).map_err(|_| unreadable())?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| unreadable())?;
        if v["user"].as_str() != Some(l.user.as_str()) {
            return Err(unreadable());
        }
        let public = v["box"]
            .as_str()
            .and_then(|s| unb64(s).ok())
            .filter(|k| k.len() == crypto::BOX_PUB_LEN)
            .ok_or_else(unreadable)?;
        i.local.as_mut().expect("open").box_public = Some(public);
        Ok(())
    }

    /// The names of `table`'s manifest columns, in any state.
    pub fn manifest_columns(&self, table: &str) -> Vec<String> {
        self.inner
            .borrow()
            .columns(table)
            .map(|c| c.column.clone())
            .collect()
    }

    /// `[[column, state], …]` for `table`'s manifest columns.
    pub fn manifest_states(&self, table: &str) -> Vec<(String, String)> {
        self.inner
            .borrow()
            .columns(table)
            .map(|c| (c.column.clone(), c.state.clone()))
            .collect()
    }

    /// The indexes of the rows (as the server sent them) that may not be stored: a non-null
    /// value of a manifest column that is not a cell, or a Waiting cell in a column that is not
    /// `locking` (§2.1). Checks the form only; nothing is opened, so it needs no keys.
    pub fn local_check(&self, table: &str, rows: &Value) -> Result<Vec<usize>, DbError> {
        let i = self.inner.borrow();
        i.check()?;
        let rows = rows_of(rows)?;
        Ok(rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                i.columns(table).any(|c| match row.get(&c.column) {
                    None | Some(Value::Null) => false,
                    Some(Value::String(s)) => match locked::form(s) {
                        None => true,
                        Some(locked::Origin::Waiting) => c.state != "locking",
                        Some(_) => false,
                    },
                    Some(_) => true,
                })
            })
            .map(|(n, _)| n)
            .collect())
    }

    /// Rows written to the local copy (JSON array of objects), with every locked value replaced
    /// by a cell: a Device cell while the keys are open (as [`lock_rows`](Client::lock_rows)),
    /// otherwise an Offline cell sealed to the user's own box key, which needs no secret
    /// (SPEC §2.1). Values are never kept readable. `keys_closed` when neither is possible.
    pub fn lock_local(&self, table: &str, rows: &Value) -> Result<Value, DbError> {
        let i = self.inner.borrow();
        i.check_current()?;
        let l = i.local.as_ref().ok_or_else(closed)?;
        if i.local_account().is_some() {
            drop(i);
            return self.lock_rows(table, rows);
        }
        let mut rows = rows_of(rows)?;
        let touched = |r: &Map<String, Value>| i.columns(table).any(|c| r.contains_key(&c.column));
        if !rows.iter().any(touched) {
            return Ok(Value::Array(rows.into_iter().map(Value::Object).collect()));
        }
        let public = l.box_public.as_deref().ok_or_else(|| {
            local(
                "keys_closed",
                format!("{table} has locked columns and this device has not been unlocked since it was set up: sign in to write them"),
            )
        })?;
        for row in &mut rows {
            for key in row.keys() {
                if let Some(c) = i.case_twin(table, key) {
                    return Err(local(
                        "invalid_rows",
                        format!(
                            "{key} differs from the locked column {table}.{} only in letter case",
                            c.column
                        ),
                    ));
                }
            }
            match row.get("owner") {
                Some(Value::String(o)) if *o != l.user => {
                    return Err(local(
                        "owner_mismatch",
                        "a row with locked values must belong to the signed-in user",
                    ))
                }
                Some(o) if !o.is_string() => {
                    return Err(local("owner_mismatch", "a row's owner must be a string"))
                }
                _ => {}
            }
            lock_row_for_self(public, &i.manifest, table, &l.user, row)?;
        }
        Ok(Value::Array(rows.into_iter().map(Value::Object).collect()))
    }

    /// Open rows of the local copy (as the server sent them, or as written locally). While the
    /// keys are open every locked value is opened, as for a read, and `settle` names the cells to
    /// settle (only for rows the server sent: `settle` true). While they are closed every
    /// non-null locked value reads as `{"locked": true}`; a value that is not a cell is still
    /// `bad_cell`.
    pub fn open_local(&self, table: &str, rows: &Value, settle: bool) -> Result<Value, DbError> {
        if self.local_keys_open() {
            let o = self.open_rows_selected(table, rows, None)?;
            let settle: Vec<Value> = if settle {
                o.settle
                    .into_iter()
                    .map(|(pk, set)| crate::settle_entry(pk, set))
                    .collect()
            } else {
                vec![]
            };
            return Ok(json!({ "rows": o.rows, "settle": settle }));
        }
        let i = self.inner.borrow();
        i.check()?;
        i.local.as_ref().ok_or_else(closed)?;
        let mut rows = rows_of(rows)?;
        for row in rows.iter_mut() {
            for c in i.columns(table) {
                let Some(v) = row.get_mut(&c.column) else {
                    continue;
                };
                if v.is_null() {
                    continue;
                }
                if !v.as_str().is_some_and(|s| locked::form(s).is_some()) {
                    return Err(local(
                        "bad_cell",
                        format!("{table}.{} holds a value that is not a cell", c.column),
                    ));
                }
                *v = placeholder();
            }
        }
        Ok(json!({ "rows": rows, "settle": [] }))
    }
}
