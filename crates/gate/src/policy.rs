//! The platform's policy: limits and switches the platform admin sets (`/admin/policy`), stored
//! as one JSON row under its MAC.

use crate::integrity::F;
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    /// How long a device may keep the gate secret cached for offline use (0 = never).
    pub offline_grace_minutes: u64,
    pub max_unlocks_per_minute: i64,
    pub max_recoveries_per_day: i64,
    pub invite_only: bool,
    pub session_hours: u64,
    pub lock_after_failed_logins: i64,
    /// A setting of the removed network product, which nothing reads any more. Kept, and still
    /// answered in `/info` and the policy, so neither answer changes.
    #[serde(default = "yes")]
    pub allow_escape_hatch: bool,
    /// Admin user deletions allowed per hour; beyond it deletion answers 429 (a bulk-delete guard).
    #[serde(default = "twenty")]
    pub max_deletes_per_hour: i64,
}

fn yes() -> bool {
    true
}

fn twenty() -> i64 {
    20
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            offline_grace_minutes: 60,
            max_unlocks_per_minute: 30,
            max_recoveries_per_day: 5,
            invite_only: false,
            session_hours: 24 * 7,
            lock_after_failed_logins: 8,
            allow_escape_hatch: yes(),
            max_deletes_per_hour: twenty(),
        }
    }
}

/// The key of the one policy row.
const POLICY_KEY: &str = "policy";

impl Gate {
    /// The policy in force; the default when none was set. A policy that cannot be read, or
    /// fails its integrity check, is logged and answered with the default.
    pub async fn policy(&self) -> Policy {
        let read = match self.db().await {
            Ok(db) => self.policy_in(&*db).await,
            Err(e) => Err(e),
        };
        read.unwrap_or_else(|e| {
            tracing::error!("the Key Gate's policy cannot be read: {e}");
            Policy::default()
        })
    }

    /// The policy in force, its row checked; the default when none was set.
    pub(crate) async fn policy_in(&self, db: &impl GenericClient) -> DbResult<Policy> {
        let Some(r) = db
            .query_opt("SELECT v, mac FROM policy WHERE k='policy'", &[])
            .await?
        else {
            return Ok(Policy::default());
        };
        let (v, mac): (String, Option<Vec<u8>>) = (r.get(0), r.get(1));
        self.check_row(
            "policy",
            POLICY_KEY,
            &[F::S(POLICY_KEY), F::S(&v)],
            mac.as_deref(),
        )?;
        Ok(serde_json::from_str(&v).unwrap_or_default())
    }

    /// Store `v` (the policy as JSON) with its MAC, in the caller's transaction.
    pub(crate) async fn put_policy_in(&self, db: &impl GenericClient, v: &str) -> DbResult<()> {
        db.execute(
            "INSERT INTO policy(k, v, mac) VALUES('policy', $1, $2) ON CONFLICT (k) DO UPDATE SET v=excluded.v, mac=excluded.mac",
            &[&v, &self.row_mac("policy", &[F::S(POLICY_KEY), F::S(v)])],
        )
        .await?;
        Ok(())
    }
}
