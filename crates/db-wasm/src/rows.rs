//! The manifest this client holds, and the rows locked and opened under it (`docs/db/SPEC.md`
//! §2.5, §3.1, §3.2): accepting a manifest, merging the stored state, which columns a request
//! may name, and what a written row becomes and a read row opens to.

use crate::error::{local, manifest_error};
use crate::{parse_state, Client, DbError, Inner, Merged, Opened};
use haystash_core::claim::Claim;
use haystash_core::locked::{self, ManifestColumn, ManifestError, ManifestState};
use haystash_sdk::account::Account;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::rc::Rc;

/// `GET /v1/manifest` (§6.2).
#[derive(Deserialize)]
struct ManifestResponse {
    gate_key: String,
    claim: Option<Claim>,
}

/// `rows` as a list of objects, or `invalid_rows`.
pub(crate) fn rows_of(rows: &Value) -> Result<Vec<Map<String, Value>>, DbError> {
    rows.as_array()
        .and_then(|a| a.iter().map(|r| r.as_object().cloned()).collect())
        .ok_or_else(|| local("invalid_rows", "rows must be an array of objects"))
}

impl Inner {
    fn refuse(&mut self, e: ManifestError) -> Result<u64, DbError> {
        let e = manifest_error(e);
        self.poisoned = Some(e.clone());
        Err(e)
    }

    /// The manifest columns of `table`, in any state.
    pub(crate) fn columns<'a>(
        &'a self,
        table: &'a str,
    ) -> impl Iterator<Item = &'a ManifestColumn> {
        self.manifest
            .columns
            .iter()
            .filter(move |c| c.table == table)
    }

    /// A manifest column of `table` whose name differs from `name` only in letter case.
    pub(crate) fn case_twin<'a>(
        &'a self,
        table: &'a str,
        name: &str,
    ) -> Option<&'a ManifestColumn> {
        let lower = name.to_lowercase();
        self.columns(table)
            .find(|c| c.column != name && c.column.to_lowercase() == lower)
    }

    /// Is `name` a manifest column of `table`, in any state, or one differing only in case?
    fn is_manifest_column(&self, table: &str, name: &str) -> bool {
        self.columns(table).any(|c| c.column == name) || self.case_twin(table, name).is_some()
    }

    /// The primary key of `table` this client may use to settle, if the schema named one. A
    /// key that is a manifest column is refused (§2.5): a server naming one would otherwise
    /// be sent an opened value back as a "key".
    fn settle_key(&self, table: &str) -> Result<Option<&str>, DbError> {
        match self.pks.get(table).and_then(|k| k.as_deref()) {
            Some(pk) if self.is_manifest_column(table, pk) => Err(local(
                "locked_primary_key",
                format!("the server names the locked column {table}.{pk} as the primary key; refusing its rows"),
            )),
            pk => Ok(pk),
        }
    }

    /// The key a read of `select` must add so its cells can settle (item 6 of the fix plan):
    /// the read names a manifest column but not the key.
    fn added_key(&self, table: &str, select: &str) -> Option<String> {
        let pk = self.settle_key(table).ok().flatten()?;
        let names: Vec<&str> = select.split(',').collect();
        let touches = names
            .iter()
            .any(|n| *n == "*" || self.is_manifest_column(table, n));
        (touches && !names.iter().any(|n| *n == "*" || *n == pk)).then(|| pk.to_string())
    }

    /// The keys, if any row touches a manifest column of `table` with a value.
    pub(crate) fn keys_for(
        &self,
        table: &str,
        rows: &[Map<String, Value>],
        what: &str,
    ) -> Result<Option<Rc<Account>>, DbError> {
        if let Some(a) = &self.account {
            return Ok(Some(a.clone()));
        }
        let touched = self.columns(table).find(|c| {
            rows.iter().any(|r| {
                r.get(&c.column)
                    .is_some_and(|v| !v.is_null() || c.state == "dropped")
            })
        });
        match touched {
            Some(c) => Err(local(
                "not_signed_in",
                format!("{table}.{} is locked: sign in to {what} it", c.column),
            )),
            None => Ok(None),
        }
    }
}

impl Client {
    /// Check a `GET /v1/manifest` response against the device rules (§3.1) and use it. Returns
    /// the accepted version. A refusal stops this client for good.
    pub fn apply_manifest(&self, response: &str) -> Result<u64, DbError> {
        let mut i = self.inner.borrow_mut();
        i.check()?;
        let Ok(r) = serde_json::from_str::<ManifestResponse>(response) else {
            return i.refuse(ManifestError::Malformed);
        };
        let Inner { state, opts, .. } = &mut *i;
        let pinned = opts.gate_key.as_deref();
        let accepted = match r.claim {
            // The server has no manifest yet (`claim: null`).
            None => state
                .accept_empty(&r.gate_key, pinned, &opts.pins)
                .map(|()| None),
            Some(claim) => state
                .accept(&claim, &r.gate_key, pinned, &opts.pins)
                .map(Some),
        };
        match accepted {
            Ok(None) => Ok(0),
            Ok(Some(body)) => {
                i.manifest = body;
                Ok(i.manifest.version)
            }
            Err(e) => i.refuse(e),
        }
    }

    /// What to store so the rules hold across reloads: only ever stored as a merge with what is
    /// stored already (see [`merge_stored`](Client::merge_stored)).
    pub fn manifest_state(&self) -> ManifestState {
        self.inner.borrow().state.clone()
    }

    /// Merge the manifest state stored for this server (by another tab, or by this one) into
    /// this client's (§3.1): call it before every check of a manifest and before every request
    /// that sends values. `stored`: the stored JSON, or `None` if nothing is stored.
    ///
    /// `write`: this client knows something the stored state does not, so store
    /// [`manifest_state`](Client::manifest_state) (under the same lock as this read). `ahead`:
    /// the merged state is newer than the manifest this client holds, so fetch the manifest
    /// before sending anything; until then rows are not locked and filters not checked. A
    /// stored state with another gate key or project stops this client, as a refused manifest
    /// does. `ahead` is true whenever the held manifest does not cover the merged state (a
    /// lower version, a column missing, or one in an earlier state).
    ///
    /// It works on a stopped client too: what a refusal taught it (the columns of a second
    /// list at one version, rule 7) must still be stored for the other tabs.
    pub fn merge_stored(&self, stored: Option<&str>) -> Result<Merged, DbError> {
        let mut i = self.inner.borrow_mut();
        let stored = parse_state(stored)?;
        if let Err(e) = i.state.merge(&stored) {
            i.refuse(e)?;
        }
        Ok(Merged {
            write: i.state != stored,
            ahead: !i.state.covered_by(&i.manifest),
        })
    }

    pub fn manifest_version(&self) -> u64 {
        self.inner.borrow().manifest.version
    }

    /// Does an `x-haystash-manifest` response header name a newer manifest than this one?
    pub fn is_stale(&self, header: &str) -> bool {
        header
            .trim()
            .parse::<u64>()
            .is_ok_and(|v| v > self.inner.borrow().manifest.version)
    }

    /// Refuse a filter or ordering on a manifest column, whatever its state, before any request
    /// is made (§3.2). A name that differs from a manifest column only in letter case is
    /// refused too, rather than sent.
    pub fn check_columns(&self, table: &str, columns: &[String]) -> Result<(), DbError> {
        let i = self.inner.borrow();
        i.check_current()?;
        for col in columns {
            if let Some(c) = i.columns(table).find(|c| c.column == *col) {
                return Err(local(
                    "locked_column",
                    format!(
                        "{table}.{} is locked: the server cannot filter or order on it",
                        c.column
                    ),
                ));
            }
            if let Some(c) = i.case_twin(table, col) {
                return Err(local(
                    "locked_column",
                    format!(
                        "{col} differs from the locked column {table}.{} only in letter case",
                        c.column
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Does a request on `table` need the schema first? Only a table with manifest columns
    /// does, and only until its primary key is known.
    pub fn schema_wanted(&self, table: &str) -> bool {
        let i = self.inner.borrow();
        i.poisoned.is_none() && i.columns(table).next().is_some() && !i.pks.contains_key(table)
    }

    /// Use a `GET /v1/schema` response (§6.2): each table's primary key, for settling. A table
    /// the response does not list stays unknown.
    pub fn use_schema(&self, response: &str) -> Result<(), DbError> {
        let v: Value = serde_json::from_str(response)
            .map_err(|_| local("bad_response", "the schema is not JSON"))?;
        let tables = v["tables"]
            .as_object()
            .ok_or_else(|| local("bad_response", "the schema lists no tables"))?;
        let mut i = self.inner.borrow_mut();
        for (name, t) in tables {
            i.pks
                .insert(name.clone(), t["pk"].as_str().map(str::to_string));
        }
        Ok(())
    }

    /// The `select` to send for a read the app made with `select` (`*` or a comma-separated
    /// list): with the primary key added when the read names a manifest column but not the
    /// key, so its Sealed and Waiting cells can settle. `open_rows_selected` removes it again.
    pub fn read_select(&self, table: &str, select: &str) -> String {
        match self.inner.borrow().added_key(table, select) {
            Some(pk) => format!("{select},{pk}"),
            None => select.to_string(),
        }
    }

    /// Replace every locked value in `rows` (a JSON array of objects) with a Device cell (§3.2).
    /// A row's `owner`, if given, must be the signed-in user: the cell is bound to it.
    pub fn lock_rows(&self, table: &str, rows: &Value) -> Result<Value, DbError> {
        let i = self.inner.borrow();
        i.check_current()?;
        let mut rows = rows_of(rows)?;
        for key in rows.iter().flat_map(|r| r.keys()) {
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
        let Some(account) = i.keys_for(table, &rows, "write")? else {
            return Ok(Value::Array(rows.into_iter().map(Value::Object).collect()));
        };
        for row in &mut rows {
            let locks = i.columns(table).any(|c| row.contains_key(&c.column));
            match row.get("owner") {
                Some(Value::String(o)) if *o != account.user_id && locks => {
                    return Err(local(
                        "owner_mismatch",
                        "a row with locked values must belong to the signed-in user",
                    ))
                }
                Some(o) if !o.is_string() && locks => {
                    return Err(local("owner_mismatch", "a row's owner must be a string"))
                }
                _ => {}
            }
            locked::lock_row(account.keys(), &i.manifest, table, &account.user_id, row)
                .map_err(|e| local("invalid_value", e.to_string()))?;
        }
        Ok(Value::Array(rows.into_iter().map(Value::Object).collect()))
    }

    /// Open every locked value in `rows` as returned by the server. A value that is not a cell,
    /// or does not open, fails the whole read: it is never returned as data (§3.2).
    pub fn open_rows(&self, table: &str, rows: &Value) -> Result<Opened, DbError> {
        self.open_rows_selected(table, rows, None)
    }

    /// [`open_rows`](Client::open_rows) for a read the app made with `select`: a primary key
    /// that [`read_select`](Client::read_select) added is removed from the rows (`hidden`).
    ///
    /// Each row's settle key is its primary key's value as received, taken before anything is
    /// opened (§2.5). When the schema names a manifest column as the primary key, the rows are
    /// refused (`locked_primary_key`) and nothing is settled.
    pub fn open_rows_selected(
        &self,
        table: &str,
        rows: &Value,
        select: Option<&str>,
    ) -> Result<Opened, DbError> {
        let i = self.inner.borrow();
        i.check()?;
        let mut rows = rows_of(rows)?;
        let pk = i.settle_key(table)?;
        let hidden = select.and_then(|s| i.added_key(table, s));
        let mut settle = Vec::new();
        if let Some(account) = i.keys_for(table, &rows, "read")? {
            for row in rows.iter_mut() {
                // As the server sent it: the key column is never a manifest column, so it is
                // never opened, and this is taken before anything else in the row is.
                let key = pk
                    .and_then(|k| row.get(k))
                    .filter(|v| !v.is_null())
                    .cloned();
                // The row's own owner; a row selected without it is the caller's own (§4.3).
                let owner = match row.get("owner") {
                    Some(Value::String(o)) => o.clone(),
                    _ => account.user_id.clone(),
                };
                let set = locked::open_row(account.keys(), &i.manifest, table, &owner, row)
                    .map_err(|e| local("bad_cell", e.to_string()))?;
                if let (Some(key), false) = (key, set.is_empty()) {
                    settle.push((key, set));
                }
            }
        }
        if let Some(h) = &hidden {
            for row in &mut rows {
                row.remove(h);
            }
        }
        Ok(Opened {
            rows: rows.into_iter().map(Value::Object).collect(),
            settle,
            hidden,
        })
    }
}
