//! The manifest of locked columns (`docs/db/SPEC.md` §3): the signed list, what a device
//! remembers of the lists it accepted and the rules it applies to a new one (§3.1, L5), and the
//! only ways the Key Gate makes a new version (`advance`, `skip`: L9).

use crate::claim::Claim;
use crate::crypto::{self, VerifyKey};
use crate::encoding::{b64, unb64};
use crate::error::{invalid, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const KIND_MANIFEST: &str = "manifest";
/// The largest jump `skip` makes (§3).
pub const MAX_SKIP: u64 = 1_000_000;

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

/// Position of a state in the only order states may move in (§3).
pub(super) fn state_rank(state: &str) -> Option<u8> {
    match state {
        "locking" => Some(0),
        "locked" => Some(1),
        "dropped" => Some(2),
        _ => None,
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

// ---- What a device keeps (§3.1) --------------------------------------------------------------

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

type Checked<T> = std::result::Result<T, ManifestError>;

impl ManifestState {
    /// Check a signed manifest against the device rules (§3.1) and, if it passes, remember it.
    /// `offered_gate_key`: the base64url key from the server. `pinned`: the app's `gateKey`
    /// option. `pins`: the app's pinned `"table.column"`s. State changes only on Ok, except
    /// for what rule 7 teaches (see below).
    pub fn accept(
        &mut self,
        claim: &Claim,
        offered_gate_key: &str,
        pinned: Option<&str>,
        pins: &[String],
    ) -> Checked<ManifestBody> {
        self.check_gate_key(offered_gate_key, pinned)?;
        let key = unb64(offered_gate_key)
            .and_then(|k| VerifyKey::from_bytes(&k))
            .map_err(|_| ManifestError::BadSignature)?;
        let body: ManifestBody = claim
            .open(KIND_MANIFEST, &key)
            .map_err(|_| ManifestError::BadSignature)?;
        self.check_body(&body, pins)?;
        // Rule 7: two lists at one version. Refused, and no mark is left: but the columns this
        // gate-signed list names are learnt, each at its furthest state (it passed rules 4 and
        // 6), so a tab holding the other list is behind and refuses to send them readable
        // (§3.1). A later, higher version that covers them is accepted as usual.
        let digest = body.digest();
        if body.version == self.version && self.digest.as_ref().is_some_and(|d| *d != digest) {
            for c in &body.columns {
                self.learn(c, &Some(c.state.clone()));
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

    /// The server has no manifest yet (`claim: null`, §6.2). The same rules apply, as far as
    /// they can without a signed body: a device that has seen a manifest calls this a rollback,
    /// and a pinned column is missing. State changes only on Ok: the offered key is remembered
    /// as the first one shown.
    pub fn accept_empty(
        &mut self,
        offered_gate_key: &str,
        pinned: Option<&str>,
        pins: &[String],
    ) -> Checked<()> {
        self.check_gate_key(offered_gate_key, pinned)?;
        if self.version > 0 || !self.seen.is_empty() {
            return Err(ManifestError::Rollback);
        }
        if let Some(pin) = pins.first() {
            return Err(ManifestError::PinMissing { pin: pin.clone() });
        }
        if self.gate_key.is_none() {
            self.gate_key = Some(offered_gate_key.to_string());
        }
        Ok(())
    }

    /// Rule 1: the pinned key, else the first key this device was shown, else the offered one.
    fn check_gate_key(&self, offered: &str, pinned: Option<&str>) -> Checked<()> {
        let trusted = pinned.or(self.gate_key.as_deref()).unwrap_or(offered);
        match trusted == offered {
            true => Ok(()),
            false => Err(ManifestError::GateKeyChanged),
        }
    }

    /// Every rule a verified body must pass, in this order: no column listed twice, the same
    /// project, no lower version, no column seen before missing (rule 4), no state backwards or
    /// unknown (rule 6), and every pin listed and not dropped.
    fn check_body(&self, body: &ManifestBody, pins: &[String]) -> Checked<()> {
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
        if let Some((table, column)) = self.seen.keys().find(|(t, c)| body.column(t, c).is_none()) {
            return Err(ManifestError::Downgrade {
                table: table.clone(),
                column: column.clone(),
            });
        }
        if let Some(c) = body.columns.iter().find(|c| self.moves_backwards(c)) {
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
        Ok(())
    }

    /// Rule 6: is `c` in a state this device does not know, or in an earlier state than the
    /// furthest seen for it?
    fn moves_backwards(&self, c: &ManifestColumn) -> bool {
        let Some(new) = state_rank(&c.state) else {
            return true;
        };
        self.seen
            .get(&(c.table.clone(), c.column.clone()))
            .and_then(|old| old.as_deref())
            .is_some_and(|old| state_rank(old).is_some_and(|old| new < old))
    }

    /// Remember `state` for `c`'s column, keeping the furthest of it and what is known.
    fn learn(&mut self, c: &ManifestColumn, state: &Option<String>) {
        let mine = self
            .seen
            .entry((c.table.clone(), c.column.clone()))
            .or_default();
        *mine = furthest(mine, state);
    }

    /// Merge what another holder of this device's state knows (another tab, or the stored
    /// copy) into this one (§3.1): the same gate key and project, or refuse; the higher
    /// version; the union of the columns, each at its furthest state. State changes only on Ok.
    pub fn merge(&mut self, other: &ManifestState) -> Checked<()> {
        fn same(
            a: &Option<String>,
            b: &Option<String>,
            e: ManifestError,
        ) -> Checked<Option<String>> {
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

// ---- New versions, made by the Key Gate (§3, L9) ---------------------------------------------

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
        Some(p) => (next_version(p, 1)?, p.columns.clone()),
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

/// §3, after restoring a backup: the same project and the same list, unchanged, at the previous
/// version plus `by` (1 to [`MAX_SKIP`]). It can neither drop a column nor move a state, so L9
/// holds. `at` is kept; the signer stamps its own time.
pub fn skip(prev: &ManifestBody, by: u64) -> Result<ManifestBody> {
    if !(1..=MAX_SKIP).contains(&by) {
        return invalid(format!("a skip is 1 to {MAX_SKIP} versions"));
    }
    Ok(ManifestBody {
        version: next_version(prev, by)?,
        ..prev.clone()
    })
}

/// `prev`'s version plus `by`, refused on overflow.
fn next_version(prev: &ManifestBody, by: u64) -> Result<u64> {
    prev.version
        .checked_add(by)
        .ok_or_else(|| Error::Invalid("manifest version overflow".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locked::fixtures::{body, col, gate};
    use proptest::prelude::*;
    use serde_json::json;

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

    /// §6.2 `claim: null`: the gate-key rule as for any response; a rollback for a device that
    /// has seen a manifest; a pin is missing; the first key shown is remembered.
    #[test]
    fn an_empty_manifest_follows_the_same_rules() {
        let (g, g2) = gate();
        let mut fresh = ManifestState::default();
        assert_eq!(
            fresh.accept_empty(&g.public, Some(&g2.public), &[]),
            Err(ManifestError::GateKeyChanged)
        );
        assert_eq!(
            fresh.accept_empty(&g.public, None, &["notes.body".into()]),
            Err(ManifestError::PinMissing {
                pin: "notes.body".into()
            })
        );
        assert_eq!(fresh, ManifestState::default(), "refusals change nothing");
        fresh.accept_empty(&g.public, None, &[]).unwrap();
        assert_eq!(fresh.gate_key.as_deref(), Some(g.public.as_str()));
        assert_eq!(fresh.project, None);
        assert_eq!(
            fresh.accept_empty(&g2.public, None, &[]),
            Err(ManifestError::GateKeyChanged)
        );
        let mut seen = state(1, &[("body", Some("locked"))]);
        seen.gate_key = Some(g.public.clone());
        assert_eq!(
            seen.accept_empty(&g.public, None, &[]),
            Err(ManifestError::Rollback)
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
}
