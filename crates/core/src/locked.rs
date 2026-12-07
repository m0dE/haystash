//! Locked columns (`docs/db/SPEC.md` §2 and §3): the cell format and its cryptography, the
//! manifest of locked columns, the rules a device applies to a manifest (L5) and the rules the
//! Key Gate applies when it makes a new one (L9). No I/O.
//!
//! Errors never carry a value or a key, only table and column names.

use crate::claim::Claim;
use crate::crypto::{self, VerifyKey};
use crate::custody::UserKeys;
use crate::encoding::{b64, unb64, Transcript};
use crate::error::{invalid, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const KIND_MANIFEST: &str = "manifest";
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

/// The ten logical types a locked column may have (§6.3). The server maps Postgres's own
/// spellings to these names before they reach a manifest (§4.4).
const LOGICAL_TYPES: [&str; 10] = [
    "text",
    "integer",
    "bigint",
    "numeric",
    "boolean",
    "timestamptz",
    "date",
    "jsonb",
    "uuid",
    "double precision",
];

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
    fn bytes(&self, epoch: u32, kind: &str) -> Vec<u8> {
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
    let plaintext = crypto::pad(&value_json(value)?);
    let sealed = crypto::box_seal(
        owner_box_public,
        &plaintext,
        &ctx.sealed_context(EPOCH, "s"),
    )?;
    Ok(format!("{SEALED}{EPOCH}.{}", b64(&sealed)))
}

/// Offline cell (`hs1.o.`, §2.4): sealed by the owner's own device to the owner's own box public
/// key, for a write made while the root key is not open. `own_box_public` must come from the
/// device's own root key, never from a server response; `ctx.owner` from the device's session.
pub fn seal_for_self(own_box_public: &[u8], ctx: &CellCtx, value: &Value) -> Result<String> {
    let plaintext = crypto::pad(&value_json(value)?);
    let sealed = crypto::box_seal(own_box_public, &plaintext, &ctx.sealed_context(EPOCH, "o"))?;
    Ok(format!("{OFFLINE}{EPOCH}.{}", b64(&sealed)))
}

/// What a settle names the cell it replaces by (§2.5): the lowercase hex SHA-256 of the cell's
/// text, exactly as it was read.
pub fn cell_digest(cell: &str) -> String {
    crypto::sha256(cell.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Open a Device, Sealed or Waiting cell.
pub fn open(keys: &UserKeys, ctx: &CellCtx, cell: &str) -> Result<(Value, Origin)> {
    if let Some(json) = cell.strip_prefix(WAITING) {
        return Ok((parse_value(json.as_bytes())?, Origin::Waiting));
    }
    let origin = form(cell).ok_or_else(|| Error::Invalid("not a cell".into()))?;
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

/// Waiting cell: `hs0.<json>`.
pub fn waiting(value: &Value) -> Result<String> {
    let json = String::from_utf8(value_json(value)?).expect("serde_json writes UTF-8");
    Ok(format!("{WAITING}{json}"))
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

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ManifestColumn {
    pub table: String,
    pub column: String,
    #[serde(rename = "type")]
    pub logical_type: String,
    pub state: String,
    pub since: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ManifestBody {
    pub project: String,
    pub version: u64,
    pub at: u64,
    pub columns: Vec<ManifestColumn>,
}

impl ManifestBody {
    /// What the manifest says, as a digest: project, version and the columns in a fixed
    /// order. Not the signing time, so the same list signed again at its version is the same.
    pub fn digest(&self) -> String {
        let mut cols: Vec<_> = self
            .columns
            .iter()
            .map(|c| (&c.table, &c.column, &c.logical_type, &c.state, c.since))
            .collect();
        cols.sort();
        let bytes = serde_json::to_vec(&(&self.project, self.version, cols))
            .expect("strings and numbers serialise");
        b64(&crypto::sha256(&bytes))
    }

    fn column(&self, table: &str, column: &str) -> Option<&ManifestColumn> {
        self.columns
            .iter()
            .find(|c| c.table == table && c.column == column)
    }
}

/// What a device remembers about the manifests it has accepted (§3.1): the gate key, the
/// project, the highest version, and every `(table, column)` it has seen with the furthest
/// state it has seen it in.
///
/// Stored as JSON with `seen` a list of `[table, column, state]`. A state stored before states
/// were recorded is `[table, column]`: "seen, state unknown" (`None`), and takes the state of the
/// next manifest accepted.
///
/// `digest` is the [`ManifestBody::digest`] of the manifest accepted at `version` (absent in
/// states stored before it was kept): what rule 7 (two lists at one version) compares.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestState {
    pub gate_key: Option<String>,
    pub project: Option<String>,
    pub version: u64,
    #[serde(with = "seen_list")]
    pub seen: BTreeMap<(String, String), Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// `seen` as a list of `[table, column]` or `[table, column, state]`.
mod seen_list {
    use super::state_rank;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    type Seen = BTreeMap<(String, String), Option<String>>;

    pub fn serialize<S: Serializer>(seen: &Seen, s: S) -> Result<S::Ok, S::Error> {
        seen.iter()
            .map(|((t, c), st)| {
                let mut v = vec![t.as_str(), c.as_str()];
                v.extend(st.as_deref());
                v
            })
            .collect::<Vec<_>>()
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Seen, D::Error> {
        let mut seen = Seen::new();
        for entry in Vec::<Vec<String>>::deserialize(d)? {
            let (key, state) = match <[String; 2]>::try_from(entry) {
                Ok([t, c]) => ((t, c), None),
                Err(entry) => match <[String; 3]>::try_from(entry) {
                    Ok([t, c, st]) if state_rank(&st).is_some() => ((t, c), Some(st)),
                    _ => return Err(D::Error::custom("a seen column is [table, column, state]")),
                },
            };
            if seen.insert(key, state).is_some() {
                return Err(D::Error::custom("a column is listed twice"));
            }
        }
        Ok(seen)
    }
}

/// The further of two states (`None`: unknown, so any known one is further).
fn furthest(a: &Option<String>, b: &Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) if state_rank(y) > state_rank(x) => Some(y.clone()),
        (Some(x), _) => Some(x.clone()),
        (None, y) => y.clone(),
    }
}

/// Why a device refused a manifest (L5).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("the manifest is not signed by this device's gate key")]
    BadSignature,
    #[error("the server offers a gate key other than the one this device trusts")]
    GateKeyChanged,
    #[error("the manifest is for another project")]
    WrongProject,
    #[error("the manifest is older than one this device has seen")]
    Rollback,
    #[error("the manifest no longer lists {table}.{column}")]
    Downgrade { table: String, column: String },
    #[error("the pinned column {pin} is missing or dropped")]
    PinMissing { pin: String },
    #[error("the manifest lists a column more than once")]
    Malformed,
    #[error("the manifest moves {table}.{column} back to an earlier state, or to one this device does not know")]
    StateBackwards { table: String, column: String },
    #[error(
        "the server signed two different lists of locked columns with one version number (rule 7)"
    )]
    Equivocation,
}

impl ManifestState {
    /// `offered_gate_key`: base64url key from the server. `pinned`: the app's gateKey option. State changes only on Ok.
    pub fn accept(
        &mut self,
        claim: &Claim,
        offered_gate_key: &str,
        pinned: Option<&str>,
        pins: &[String],
    ) -> std::result::Result<ManifestBody, ManifestError> {
        // Rule 1: the pinned key, else the first key this device was shown.
        let trusted = pinned
            .or(self.gate_key.as_deref())
            .unwrap_or(offered_gate_key);
        if trusted != offered_gate_key {
            return Err(ManifestError::GateKeyChanged);
        }
        let key = unb64(offered_gate_key)
            .and_then(|k| VerifyKey::from_bytes(&k))
            .map_err(|_| ManifestError::BadSignature)?;
        let body: ManifestBody = claim
            .open(KIND_MANIFEST, &key)
            .map_err(|_| ManifestError::BadSignature)?;
        let mut listed = BTreeSet::new();
        if !body
            .columns
            .iter()
            .all(|c| listed.insert((&c.table, &c.column)))
        {
            return Err(ManifestError::Malformed);
        }
        if self.project.as_ref().is_some_and(|p| *p != body.project) {
            return Err(ManifestError::WrongProject);
        }
        if body.version < self.version {
            return Err(ManifestError::Rollback);
        }
        let digest = body.digest();
        if let Some((table, column)) = self.seen.keys().find(|(t, c)| body.column(t, c).is_none()) {
            return Err(ManifestError::Downgrade {
                table: table.clone(),
                column: column.clone(),
            });
        }
        // Rule 6: no column in a state this device does not know, and none seen before in an
        // earlier state than the furthest seen.
        let backwards = |c: &ManifestColumn| {
            let Some(new) = state_rank(&c.state) else {
                return true;
            };
            self.seen
                .get(&(c.table.clone(), c.column.clone()))
                .and_then(|old| old.as_deref())
                .is_some_and(|old| state_rank(old).is_some_and(|old| new < old))
        };
        if let Some(c) = body.columns.iter().find(|c| backwards(c)) {
            return Err(ManifestError::StateBackwards {
                table: c.table.clone(),
                column: c.column.clone(),
            });
        }
        for pin in pins {
            let live = pin
                .split_once('.')
                .and_then(|(t, c)| body.column(t, c))
                .is_some_and(|c| c.state != "dropped");
            if !live {
                return Err(ManifestError::PinMissing { pin: pin.clone() });
            }
        }
        // Rule 7: two lists at one version. Refused, and no mark is left: but the columns this
        // gate-signed list names are learnt, each at its furthest state (it passed rules 4 and
        // 6), so a tab holding the other list is behind and refuses to send them readable
        // (§3.1). A later, higher version that covers them is accepted as usual.
        if body.version == self.version && self.digest.as_ref().is_some_and(|d| *d != digest) {
            for c in &body.columns {
                let mine = self
                    .seen
                    .entry((c.table.clone(), c.column.clone()))
                    .or_default();
                *mine = furthest(mine, &Some(c.state.clone()));
            }
            return Err(ManifestError::Equivocation);
        }
        if self.gate_key.is_none() {
            self.gate_key = Some(offered_gate_key.to_string());
        }
        self.project = Some(body.project.clone());
        self.version = body.version;
        self.digest = Some(digest);
        for c in &body.columns {
            self.seen
                .insert((c.table.clone(), c.column.clone()), Some(c.state.clone()));
        }
        Ok(body)
    }

    /// Merge what another holder of this device's state knows (another tab, or the stored
    /// copy) into this one (§3.1): the same gate key and project, or refuse; the higher
    /// version; the union of the columns, each at its furthest state. State changes only on Ok.
    pub fn merge(&mut self, other: &ManifestState) -> std::result::Result<(), ManifestError> {
        fn same<'a>(
            a: &'a Option<String>,
            b: &'a Option<String>,
            e: ManifestError,
        ) -> std::result::Result<Option<String>, ManifestError> {
            match (a, b) {
                (Some(x), Some(y)) if x != y => Err(e),
                _ => Ok(a.clone().or_else(|| b.clone())),
            }
        }
        let gate_key = same(
            &self.gate_key,
            &other.gate_key,
            ManifestError::GateKeyChanged,
        )?;
        let project = same(&self.project, &other.project, ManifestError::WrongProject)?;
        self.gate_key = gate_key;
        self.project = project;
        // The digest of the higher version. At one version with two digests (two tabs each
        // accepted one of two lists), either is kept: the union of the columns below makes the
        // tab holding the shorter list behind, and it then refuses (rules 4, 6 and 7).
        if self.version < other.version || self.digest.is_none() && self.version == other.version {
            self.digest = other.digest.clone();
        }
        self.version = self.version.max(other.version);
        for (key, state) in &other.seen {
            let mine = self.seen.entry(key.clone()).or_default();
            *mine = furthest(mine, state);
        }
        Ok(())
    }

    /// Does `body` (the manifest a client holds) cover everything this state knows: at least
    /// its version, every column it has seen, each in at least the furthest state seen? A
    /// client whose manifest does not is behind another tab: it fetches again before it sends
    /// anything (§3.1). A manifest that does not cover it is refused on accepting (rules 3, 4
    /// and 6), so an accepted manifest always covers the state.
    pub fn covered_by(&self, body: &ManifestBody) -> bool {
        body.version >= self.version
            && self.seen.iter().all(|((t, c), seen)| {
                body.column(t, c).is_some_and(|col| match seen {
                    None => true,
                    Some(st) => state_rank(&col.state) >= state_rank(st),
                })
            })
    }
}

/// Position of a state in the only order states may move in (§3).
fn state_rank(state: &str) -> Option<u8> {
    match state {
        "locking" => Some(0),
        "locked" => Some(1),
        "dropped" => Some(2),
        _ => None,
    }
}

/// §3: the only way a new manifest version is made. Enforces L9.
pub fn advance(
    prev: Option<&ManifestBody>,
    project: &str,
    changes: &[ManifestColumn],
    at: u64,
) -> Result<ManifestBody> {
    if changes.is_empty() {
        return invalid("a new manifest version needs at least one change");
    }
    let (version, mut columns) = match prev {
        Some(p) if p.project != project => return invalid("the manifest's project never changes"),
        Some(p) => (
            p.version
                .checked_add(1)
                .ok_or_else(|| Error::Invalid("manifest version overflow".into()))?,
            p.columns.clone(),
        ),
        None => (1, Vec::new()),
    };
    let mut changed = BTreeSet::new();
    for ch in changes {
        let name = format!("{}.{}", ch.table, ch.column);
        if !changed.insert((&ch.table, &ch.column)) {
            return invalid(format!("{name} is changed twice"));
        }
        let new = state_rank(&ch.state)
            .ok_or_else(|| Error::Invalid(format!("{name}: unknown state")))?;
        match columns
            .iter_mut()
            .find(|c| c.table == ch.table && c.column == ch.column)
        {
            Some(c) => {
                if c.logical_type != ch.logical_type {
                    return invalid(format!("{name}: a column's type never changes"));
                }
                if state_rank(&c.state).is_none_or(|old| new <= old) {
                    return invalid(format!("{name}: {} cannot become {}", c.state, ch.state));
                }
                c.state = ch.state.clone();
            }
            None => {
                if ch.table.is_empty() || ch.column.is_empty() {
                    return invalid("a column needs a table and a name");
                }
                if !LOGICAL_TYPES.contains(&ch.logical_type.as_str()) {
                    return invalid(format!("{name}: type cannot be locked"));
                }
                if ch.state == "dropped" {
                    return invalid(format!("{name}: a new column cannot start dropped"));
                }
                columns.push(ManifestColumn {
                    since: at,
                    ..ch.clone()
                });
            }
        }
    }
    columns.sort_by(|a, b| (&a.table, &a.column).cmp(&(&b.table, &b.column)));
    Ok(ManifestBody {
        project: project.to_string(),
        version,
        at,
        columns,
    })
}

/// The largest jump `skip` makes (§3).
pub const MAX_SKIP: u64 = 1_000_000;

/// §3, after restoring a backup: the same project and the same list, unchanged, at the previous
/// version plus `by` (1 to [`MAX_SKIP`]). It can neither drop a column nor move a state, so L9
/// holds. `at` is kept; the signer stamps its own time.
pub fn skip(prev: &ManifestBody, by: u64) -> Result<ManifestBody> {
    if !(1..=MAX_SKIP).contains(&by) {
        return invalid(format!("a skip is 1 to {MAX_SKIP} versions"));
    }
    let version = prev
        .version
        .checked_add(by)
        .ok_or_else(|| Error::Invalid("manifest version overflow".into()))?;
    Ok(ManifestBody {
        version,
        ..prev.clone()
    })
}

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

/// Replace every non-null `locking`/`locked` manifest column of `table` in `row` with a Device cell; refuse a value that does not fit the column's logical type (§2.2) or any value for a `dropped` column.
/// `owner` must be the row's own `owner` value: it is part of every cell's context.
pub fn lock_row(
    keys: &UserKeys,
    m: &ManifestBody,
    table: &str,
    owner: &str,
    row: &mut Map<String, Value>,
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
        cells.push((c.column.clone(), encrypt(keys, &ctx, value)?));
    }
    for (column, cell) in cells {
        row.insert(column, Value::String(cell));
    }
    Ok(())
}

/// Open every manifest column of `table` in `row`. Returns the columns that were Sealed, Offline
/// or Waiting, each as `{"cell": <Device cell>, "was": <cell_digest of the cell opened>}`: the
/// `set` of a compare-and-swap settle (§2.5).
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
    use crate::crypto::{self, Secret, SigningKey};
    use crate::encoding::b64;
    use proptest::prelude::*;
    use serde_json::json;
    use std::sync::OnceLock;

    const CTX: CellCtx<'static> = CellCtx {
        project: "p_TESTPROJECT0000",
        table: "notes",
        column: "body",
        owner: "u1",
    };

    /// Two users. Key generation is slow, so it happens once per test binary.
    fn users() -> &'static (UserKeys, UserKeys) {
        static U: OnceLock<(UserKeys, UserKeys)> = OnceLock::new();
        U.get_or_init(|| (UserKeys::generate(), UserKeys::generate()))
    }

    fn col(table: &str, column: &str, ty: &str, state: &str) -> ManifestColumn {
        ManifestColumn {
            table: table.into(),
            column: column.into(),
            logical_type: ty.into(),
            state: state.into(),
            since: 0,
        }
    }

    fn row(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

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

    struct Gate {
        key: SigningKey,
        public: String,
    }

    fn gate() -> &'static (Gate, Gate) {
        static G: OnceLock<(Gate, Gate)> = OnceLock::new();
        G.get_or_init(|| {
            let mk = || {
                let key = SigningKey::generate();
                let public = b64(key.public());
                Gate { key, public }
            };
            (mk(), mk())
        })
    }

    fn body(project: &str, version: u64, columns: Vec<ManifestColumn>) -> ManifestBody {
        ManifestBody {
            project: project.into(),
            version,
            at: 1000 + version,
            columns,
        }
    }

    #[test]
    fn l5_manifest_rules() {
        let (g, g2) = gate();
        let sign = |b: &ManifestBody| Claim::sign(&g.key, KIND_MANIFEST, b);
        let p = "p_ONE";
        let v1 = body(
            p,
            1,
            vec![
                col("notes", "body", "text", "locked"),
                col("notes", "title", "text", "locking"),
            ],
        );
        let mut st = ManifestState::default();
        assert_eq!(st.accept(&sign(&v1), &g.public, None, &[]), Ok(v1.clone()));
        assert_eq!(st.gate_key.as_deref(), Some(g.public.as_str()));
        assert_eq!(st.project.as_deref(), Some(p));
        assert_eq!(st.version, 1);
        assert_eq!(st.seen.len(), 2);

        // Each refusal leaves the state exactly as it was.
        let refuse = |st: &mut ManifestState,
                      c: &Claim,
                      offered: &str,
                      pinned: Option<&str>,
                      pins: &[String],
                      want: ManifestError| {
            let before = st.clone();
            assert_eq!(st.accept(c, offered, pinned, pins), Err(want));
            assert_eq!(*st, before);
        };

        let v2 = body(p, 2, v1.columns.clone());
        // BadSignature: signed by another key, or tampered with.
        let forged = Claim::sign(&g2.key, KIND_MANIFEST, &v2);
        refuse(
            &mut st,
            &forged,
            &g.public,
            None,
            &[],
            ManifestError::BadSignature,
        );
        let mut tampered = sign(&v2);
        tampered.body = b64(&serde_json::to_vec(&body(p, 3, vec![])).unwrap());
        refuse(
            &mut st,
            &tampered,
            &g.public,
            None,
            &[],
            ManifestError::BadSignature,
        );
        let mut fresh = ManifestState::default();
        refuse(
            &mut fresh,
            &sign(&v2),
            "not-a-key",
            None,
            &[],
            ManifestError::BadSignature,
        );
        // GateKeyChanged: the server now offers another key than the stored one or the pinned one.
        refuse(
            &mut st,
            &forged,
            &g2.public,
            None,
            &[],
            ManifestError::GateKeyChanged,
        );
        refuse(
            &mut fresh,
            &forged,
            &g2.public,
            Some(&g.public),
            &[],
            ManifestError::GateKeyChanged,
        );
        refuse(
            &mut st,
            &sign(&v2),
            &g.public,
            Some(&g2.public),
            &[],
            ManifestError::GateKeyChanged,
        );
        // A pinned key that is offered is used, even over a different stored key.
        assert!(fresh
            .accept(&sign(&v1), &g.public, Some(&g.public), &[])
            .is_ok());
        let mut repinned = st.clone();
        assert!(repinned
            .accept(&forged, &g2.public, Some(&g2.public), &[])
            .is_ok());
        assert_eq!(repinned.gate_key.as_deref(), Some(g.public.as_str()));
        // WrongProject.
        refuse(
            &mut st,
            &sign(&body("p_TWO", 2, v1.columns.clone())),
            &g.public,
            None,
            &[],
            ManifestError::WrongProject,
        );
        // Rollback, and the same version again is fine.
        assert!(st.accept(&sign(&v2), &g.public, None, &[]).is_ok());
        assert!(st.accept(&sign(&v2), &g.public, None, &[]).is_ok());
        assert_eq!(st.version, 2);
        refuse(
            &mut st,
            &sign(&v1),
            &g.public,
            None,
            &[],
            ManifestError::Rollback,
        );
        // Downgrade: a column seen before is missing.
        refuse(
            &mut st,
            &sign(&body(p, 3, vec![col("notes", "body", "text", "locked")])),
            &g.public,
            None,
            &[],
            ManifestError::Downgrade {
                table: "notes".into(),
                column: "title".into(),
            },
        );
        // PinMissing: absent, malformed, or dropped.
        let v3 = body(
            p,
            3,
            vec![
                col("notes", "body", "text", "locked"),
                col("notes", "title", "text", "dropped"),
            ],
        );
        for pin in ["notes.secret", "notes", "notes.title"] {
            refuse(
                &mut st,
                &sign(&v3),
                &g.public,
                None,
                &["notes.body".into(), pin.into()],
                ManifestError::PinMissing { pin: pin.into() },
            );
        }
        // Malformed: a column listed twice, even if signed.
        let mut twice = v3.clone();
        twice.columns.push(col("notes", "body", "text", "dropped"));
        refuse(
            &mut st,
            &sign(&twice),
            &g.public,
            None,
            &[],
            ManifestError::Malformed,
        );
        assert!(st
            .accept(&sign(&v3), &g.public, None, &["notes.body".into()])
            .is_ok());
        assert_eq!(st.version, 3);
        assert_eq!(
            st.seen[&("notes".into(), "title".into())].as_deref(),
            Some("dropped"),
            "each column at the furthest state seen"
        );

        // Rule 6 (L1): a state moved backwards, or one this device does not know.
        let moved = |column: &str, state: &str| {
            let mut b = body(p, 4, v3.columns.clone());
            match b.columns.iter_mut().find(|c| c.column == column) {
                Some(c) => c.state = state.into(),
                None => b.columns.push(col("notes", column, "text", state)),
            }
            sign(&b)
        };
        for (column, state) in [
            ("body", "locking"),
            ("title", "locked"),
            ("title", "locking"),
            ("body", "frozen"),
            ("mood", "frozen"),
        ] {
            refuse(
                &mut st,
                &moved(column, state),
                &g.public,
                None,
                &[],
                ManifestError::StateBackwards {
                    table: "notes".into(),
                    column: column.into(),
                },
            );
        }
        // Forward, or the same, is fine.
        assert!(st
            .accept(&moved("body", "dropped"), &g.public, None, &[])
            .is_ok());
        assert_eq!(
            st.seen[&("notes".into(), "body".into())].as_deref(),
            Some("dropped")
        );
    }

    fn state(version: u64, seen: &[(&str, Option<&str>)]) -> ManifestState {
        ManifestState {
            gate_key: Some("g".into()),
            project: Some("p_ONE".into()),
            version,
            seen: seen
                .iter()
                .map(|(c, st)| (("notes".into(), c.to_string()), st.map(String::from)))
                .collect(),
            ..Default::default()
        }
    }

    /// §3.1: tabs never overwrite each other's knowledge; they merge it.
    #[test]
    fn merge_keeps_the_furthest_of_both() {
        let a = state(2, &[("body", Some("locked")), ("title", Some("locking"))]);
        let b = state(
            3,
            &[
                ("title", Some("locked")),
                ("mood", None),
                ("old", Some("dropped")),
            ],
        );
        let want = state(
            3,
            &[
                ("body", Some("locked")),
                ("title", Some("locked")),
                ("mood", None),
                ("old", Some("dropped")),
            ],
        );
        let mut ab = a.clone();
        ab.merge(&b).unwrap();
        assert_eq!(ab, want);
        let mut ba = b.clone();
        ba.merge(&a).unwrap();
        assert_eq!(ba, want, "either way round");
        let mut again = ab.clone();
        again.merge(&a).unwrap();
        assert_eq!(again, want, "merging what is known changes nothing");
        // Known beats unknown; dropped beats everything.
        let mut c = state(1, &[("mood", Some("locking")), ("old", Some("locked"))]);
        c.merge(&want).unwrap();
        assert_eq!(
            c.seen[&("notes".into(), "mood".into())].as_deref(),
            Some("locking")
        );
        assert_eq!(
            c.seen[&("notes".into(), "old".into())].as_deref(),
            Some("dropped")
        );
        // A device with no history takes everything; merging nothing changes nothing.
        let mut fresh = ManifestState::default();
        fresh.merge(&want).unwrap();
        assert_eq!(fresh, want);
        let mut same = want.clone();
        same.merge(&ManifestState::default()).unwrap();
        assert_eq!(same, want);
        // Another gate key or project: refused, unchanged.
        for (other, e) in [
            (
                ManifestState {
                    gate_key: Some("other".into()),
                    ..want.clone()
                },
                ManifestError::GateKeyChanged,
            ),
            (
                ManifestState {
                    project: Some("p_TWO".into()),
                    ..want.clone()
                },
                ManifestError::WrongProject,
            ),
        ] {
            let mut st = a.clone();
            assert_eq!(st.merge(&other), Err(e));
            assert_eq!(st, a);
        }
    }

    /// Rule 7 (§3.1): two different signed lists at one version are refused, with no lasting
    /// mark: the refused list's columns are learnt (so the tab holding the other list is
    /// behind), and a later, higher version that covers everything is accepted. The same list
    /// signed again is not a second list.
    #[test]
    fn rule_7_two_lists_at_one_version() {
        let (g, _) = gate();
        let sign = |b: &ManifestBody| Claim::sign(&g.key, KIND_MANIFEST, b);
        let v2_short = body("p_ONE", 2, vec![col("notes", "a", "text", "locking")]);
        let v2 = body(
            "p_ONE",
            2,
            vec![
                col("notes", "a", "text", "locked"),
                col("notes", "body", "text", "locked"),
            ],
        );
        // Tab B, with no history yet, is shown a v2 that lists `a` as locking only.
        let mut b = ManifestState::default();
        b.accept(&sign(&v2_short), &g.public, None, &[]).unwrap();
        let mut resigned = v2_short.clone();
        resigned.at += 60;
        assert!(b.accept(&sign(&resigned), &g.public, None, &[]).is_ok());

        // Tab A, on the same storage, is shown the other v2: refused; it learns its columns,
        // and nothing else.
        let mut a = b.clone();
        assert_eq!(
            a.accept(&sign(&v2), &g.public, None, &[]),
            Err(ManifestError::Equivocation)
        );
        assert_eq!((a.version, &a.digest), (b.version, &b.digest));
        assert_eq!(
            a.seen[&("notes".into(), "body".into())].as_deref(),
            Some("locked")
        );
        // Tab B merges that in: its own list no longer covers what the device has seen, and
        // the short list is refused from now on.
        let mut b2 = b.clone();
        b2.merge(&a).unwrap();
        assert!(!b2.covered_by(&v2_short));
        assert!(matches!(
            b2.clone().accept(&sign(&v2_short), &g.public, None, &[]),
            Err(ManifestError::Downgrade { .. } | ManifestError::StateBackwards { .. })
        ));
        // A later, higher version that covers everything is accepted as usual.
        let mut v3 = v2.clone();
        v3.version = 3;
        let mut fresh = b2.clone();
        assert!(fresh.accept(&sign(&v3), &g.public, None, &[]).is_ok());
        assert!(fresh.covered_by(&v3));

        // Two tabs that each accepted one of the two lists: the union makes the short one
        // behind.
        let mut x = ManifestState::default();
        x.accept(&sign(&v2), &g.public, None, &[]).unwrap();
        let mut y = ManifestState::default();
        y.accept(&sign(&v2_short), &g.public, None, &[]).unwrap();
        y.merge(&x).unwrap();
        assert!(!y.covered_by(&v2_short));

        // A state without a digest (stored before it was kept) takes the other's.
        let mut old = b.clone();
        old.digest = None;
        old.merge(&b).unwrap();
        assert_eq!(old, b);
    }

    /// Review fix-d I1: a client is behind when its manifest lacks a column the state has seen,
    /// or shows one in an earlier state, not only when its version is lower.
    #[test]
    fn a_manifest_covers_the_state_only_with_every_column_as_far_on() {
        let st = state(2, &[("a", Some("locked")), ("body", None)]);
        let held = |v, cols: Vec<ManifestColumn>| body("p_ONE", v, cols);
        let a = |s| col("notes", "a", "text", s);
        let b = |s| col("notes", "body", "text", s);
        assert!(st.covered_by(&held(2, vec![a("locked"), b("locking")])));
        assert!(st.covered_by(&held(3, vec![a("dropped"), b("locked")])));
        assert!(
            !st.covered_by(&held(1, vec![a("locked"), b("locked")])),
            "older"
        );
        assert!(!st.covered_by(&held(2, vec![a("locked")])), "body missing");
        assert!(
            !st.covered_by(&held(2, vec![a("locking"), b("locked")])),
            "a behind"
        );
    }

    /// Rule 6 and stored states from before it: a column stored without a state is "seen,
    /// state unknown" and takes the state of the next manifest accepted.
    #[test]
    fn a_state_stored_without_column_states_still_loads() {
        let (g, _) = gate();
        let p = "p_ONE";
        let legacy = json!({
            "gate_key": g.public, "project": p, "version": 2,
            "seen": [["notes", "body"], ["notes", "title"]],
        });
        let mut st: ManifestState = serde_json::from_value(legacy).unwrap();
        assert_eq!(st.seen.values().collect::<Vec<_>>(), [&None, &None]);
        let sign = |b: &ManifestBody| Claim::sign(&g.key, KIND_MANIFEST, b);
        let v2 = body(
            p,
            2,
            vec![
                col("notes", "body", "text", "locking"),
                col("notes", "title", "text", "locked"),
            ],
        );
        st.accept(&sign(&v2), &g.public, None, &[]).unwrap();
        let text = serde_json::to_value(&st).unwrap();
        assert_eq!(
            text["seen"],
            json!([["notes", "body", "locking"], ["notes", "title", "locked"]])
        );
        assert_eq!(serde_json::from_value::<ManifestState>(text).unwrap(), st);
        // From now on, the states are held to.
        let mut back = v2.clone();
        back.version = 3;
        back.columns[1].state = "locking".into();
        assert_eq!(
            st.accept(&sign(&back), &g.public, None, &[]),
            Err(ManifestError::StateBackwards {
                table: "notes".into(),
                column: "title".into()
            })
        );
        // What a device could not have written is refused.
        for bad in [
            json!([["notes"]]),
            json!([["notes", "body", "frozen"]]),
            json!([["notes", "body", "locked", "x"]]),
            json!([["notes", "body"], ["notes", "body", "locked"]]),
        ] {
            let v = json!({ "gate_key": null, "project": null, "version": 0, "seen": bad });
            assert!(serde_json::from_value::<ManifestState>(v).is_err());
        }
    }

    const STATES: [&str; 4] = ["locking", "locked", "dropped", "removed"];

    fn rank(s: &str) -> Option<u8> {
        ["locking", "locked", "dropped"]
            .iter()
            .position(|x| *x == s)
            .map(|i| i as u8)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// L9: whatever the previous manifest, `advance` only moves forward.
        #[test]
        fn l9_advance_only_moves_forward(
            prev_states in prop::collection::vec(0usize..3, 0..6),
            version in 1u64..1_000_000,
            target in 0usize..8,
            to in 0usize..4,
            other_project in any::<bool>(),
        ) {
            let p = "p_ONE";
            let prev = ManifestBody {
                project: p.into(),
                version,
                at: 5,
                columns: prev_states
                    .iter()
                    .enumerate()
                    .map(|(i, s)| ManifestColumn {
                        since: i as u64,
                        ..col("t", &format!("c{i}"), "text", STATES[*s])
                    })
                    .collect(),
            };
            let change = col("t", &format!("c{target}"), "text", STATES[to]);
            let project = if other_project { "p_TWO" } else { p };
            let got = advance(Some(&prev), project, std::slice::from_ref(&change), 9);

            let old = prev.columns.iter().find(|c| c.column == change.column);
            let forward = match (old, rank(&change.state)) {
                (_, None) => false,
                (Some(o), Some(new)) => new > rank(&o.state).unwrap(),
                (None, Some(new)) => new < 2,
            };
            prop_assert_eq!(got.is_ok(), forward && !other_project);
            if let Ok(next) = got {
                prop_assert_eq!(next.version, version + 1);
                prop_assert_eq!(&next.project, p);
                prop_assert_eq!(next.at, 9);
                for o in &prev.columns {
                    let n = next.columns.iter().find(|c| c.column == o.column).unwrap();
                    prop_assert!(rank(&n.state) >= rank(&o.state));
                    prop_assert_eq!(n.since, o.since);
                }
                let mut sorted = next.columns.clone();
                sorted.sort_by(|x, y| (&x.table, &x.column).cmp(&(&y.table, &y.column)));
                prop_assert_eq!(&sorted, &next.columns);
                prop_assert_eq!(next.columns.len(), prev.columns.len() + usize::from(old.is_none()));
            }
        }
    }

    /// One step of the L9 property below: an `advance` of one column, or a `skip`.
    #[derive(Clone, Debug)]
    enum Step {
        Advance { column: usize, state: usize },
        Skip { by: u64 },
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0usize..5, 0usize..4).prop_map(|(column, state)| Step::Advance { column, state }),
            prop_oneof![0u64..3, 999_999u64..1_000_002, any::<u64>()]
                .prop_map(|by| Step::Skip { by }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// L9 with `skip` (§3): any mix of `advance` and `skip` never drops a column, moves a
        /// state backwards or reuses a version; a skip changes nothing but the version.
        #[test]
        fn l9_advance_and_skip_only_move_forward(steps in prop::collection::vec(step(), 1..24)) {
            let p = "p_ONE";
            let mut cur = advance(None, p, &[col("t", "c0", "text", "locking")], 1).unwrap();
            let mut versions = BTreeSet::from([cur.version]);
            for (i, s) in steps.iter().enumerate() {
                let got = match s {
                    Step::Advance { column, state } => advance(
                        Some(&cur),
                        p,
                        &[col("t", &format!("c{column}"), "text", STATES[*state])],
                        10 + i as u64,
                    ),
                    Step::Skip { by } => skip(&cur, *by),
                };
                if let Step::Skip { by } = s {
                    prop_assert_eq!(got.is_ok(), (1..=1_000_000).contains(by), "skip by {}", by);
                }
                let Ok(next) = got else { continue };
                if let Step::Skip { by } = s {
                    prop_assert_eq!(next.version, cur.version + by);
                    prop_assert_eq!(&next.columns, &cur.columns, "a skip changes no column");
                }
                prop_assert!(next.version > cur.version);
                prop_assert!(versions.insert(next.version), "version {} reused", next.version);
                prop_assert_eq!(&next.project, p);
                for o in &cur.columns {
                    let n = next.columns.iter().find(|c| c.column == o.column);
                    prop_assert!(n.is_some(), "{} dropped", o.column);
                    prop_assert!(rank(&n.unwrap().state) >= rank(&o.state));
                }
                cur = next;
            }
        }
    }

    #[test]
    fn skip_keeps_the_list_and_jumps_the_version() {
        let prev = advance(
            None,
            "p_ONE",
            &[
                col("a", "b", "jsonb", "locked"),
                col("z", "a", "integer", "locking"),
            ],
            77,
        )
        .unwrap();
        let next = skip(&prev, 1_000).unwrap();
        assert_eq!(next.version, 1_001);
        assert_eq!(next.project, prev.project);
        assert_eq!(next.columns, prev.columns);
        assert_eq!(skip(&prev, 1_000_000).unwrap().version, 1_000_001);
        for by in [0, 1_000_001, u64::MAX] {
            assert!(skip(&prev, by).is_err(), "by {by}");
        }
        let top = ManifestBody {
            version: u64::MAX,
            ..prev
        };
        assert!(skip(&top, 1).is_err(), "version overflow");
    }

    #[test]
    fn advance_basics() {
        let first = advance(
            None,
            "p_ONE",
            &[
                col("z", "a", "integer", "locked"),
                col("a", "b", "jsonb", "locking"),
            ],
            77,
        )
        .unwrap();
        assert_eq!(first.version, 1);
        assert_eq!(first.at, 77);
        assert_eq!(
            first.columns,
            vec![
                ManifestColumn {
                    since: 77,
                    ..col("a", "b", "jsonb", "locking")
                },
                ManifestColumn {
                    since: 77,
                    ..col("z", "a", "integer", "locked")
                },
            ]
        );
        assert!(advance(Some(&first), "p_ONE", &[], 78).is_err(), "empty");
        let next = advance(
            Some(&first),
            "p_ONE",
            &[col("a", "b", "jsonb", "locked")],
            78,
        )
        .unwrap();
        assert_eq!(next.version, 2);
        assert_eq!(next.columns[0].since, 77, "since is kept");
        assert_eq!(next.columns[0].state, "locked");
        assert!(
            advance(
                Some(&next),
                "p_ONE",
                &[col("a", "b", "text", "dropped")],
                79
            )
            .is_err(),
            "type never changes"
        );
        assert!(
            advance(
                Some(&next),
                "p_ONE",
                &[col("a", "c", "money", "locked")],
                79
            )
            .is_err(),
            "unknown type"
        );
        assert!(
            advance(
                Some(&next),
                "p_ONE",
                &[
                    col("a", "c", "text", "locked"),
                    col("a", "c", "text", "locked")
                ],
                79
            )
            .is_err(),
            "one change per column"
        );
    }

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

    fn notes_manifest() -> ManifestBody {
        body(
            CTX.project,
            4,
            vec![
                col("notes", "body", "text", "locked"),
                col("notes", "old", "text", "dropped"),
                col("notes", "score", "integer", "locking"),
                col("other", "title", "text", "locked"),
            ],
        )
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
