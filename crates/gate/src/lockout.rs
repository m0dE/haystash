//! The per-email lockout (SPEC §7.2): failed attempts are counted per email whether or not it
//! exists, under a keyed hash of the email, and an email that reaches
//! `lock_after_failed_logins` is locked for a while. Sign-in, sign-up at a taken email, and
//! claims share it.

use crate::error::{too_many, ApiError};
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use deadpool_postgres::Object;
use haystash_core::{crypto, hlc::now_ms};
use serde_json::json;

/// How long an email stays locked once it reaches `lock_after_failed_logins`.
const LOCK_MS: u64 = 10 * 60_000;

/// An attempts row whose lock has expired is forgotten this long after its last update.
const ATTEMPT_TTL_MS: u64 = 24 * 3_600_000;

/// One attempt at an email, counted before its password is checked (`Gate::attempt_begin`).
#[derive(Default)]
pub(crate) struct Attempt {
    fails: i64,
    counted: bool,
    /// This attempt reached the limit and locked the email.
    locked: bool,
}

/// The answer to an attempt at a locked email.
pub(crate) fn too_many_attempts() -> ApiError {
    too_many("too many failed sign-ins; try again in a few minutes")
}

impl Gate {
    fn email_key(&self, email: &str) -> Vec<u8> {
        crypto::hmac(
            &crypto::hkdf32(&self.master, "gate-attempts"),
            email.as_bytes(),
        )
        .to_vec()
    }

    /// The lockout check and the count of this attempt, as one transaction under the caller's
    /// hold of the database and before the password is checked, so guesses sent in parallel
    /// cannot all pass the check before any is counted. `None` when the email is locked
    /// (answer 429). With `count` false only the check is made. A check that then succeeds
    /// clears the count (`attempt_cleared`).
    pub(crate) async fn attempt_begin(
        &self,
        db: &mut Object,
        email: &str,
        count: bool,
    ) -> DbResult<Option<Attempt>> {
        let key = self.email_key(email);
        let now = now_ms() as i64;
        let tx = db.transaction().await?;
        let until: Option<i64> = tx
            .query_opt(
                "SELECT locked_until FROM attempts WHERE email_hash=$1",
                &[&key],
            )
            .await?
            .map(|r| r.get(0));
        if until.is_some_and(|u| u > now) {
            return Ok(None);
        }
        if !count {
            return Ok(Some(Attempt::default()));
        }
        // Opportunistic prune: forget expired locks and stale counts.
        tx.execute(
            "DELETE FROM attempts WHERE locked_until<$1 AND updated<$2",
            &[&now, &(now - ATTEMPT_TTL_MS as i64)],
        )
        .await?;
        let fails: i64 = tx
            .query_one(
                "INSERT INTO attempts(email_hash, fails, locked_until, updated) VALUES($1, 1, 0, $2)
                 ON CONFLICT(email_hash) DO UPDATE SET fails = attempts.fails + 1, updated = $2 RETURNING fails",
                &[&key, &now],
            )
            .await?
            .get(0);
        let locked = fails >= self.policy_in(&tx).await?.lock_after_failed_logins;
        if locked {
            tx.execute(
                "UPDATE attempts SET locked_until=$2, fails=0 WHERE email_hash=$1",
                &[&key, &(now + LOCK_MS as i64)],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(Some(Attempt {
            fails,
            counted: true,
            locked,
        }))
    }

    /// Record a counted attempt that failed in the access log of `user`, the account the email
    /// belongs to, if any: as `kind`, or as `login_locked` if it locked the email.
    pub(crate) async fn attempt_failed(
        &self,
        db: &impl GenericClient,
        attempt: &Attempt,
        user: Option<&str>,
        kind: &str,
    ) -> DbResult<()> {
        match user {
            Some(user) if attempt.locked => {
                self.log_in(
                    db,
                    user,
                    "login_locked",
                    "high",
                    json!({ "failed_attempts": attempt.fails }),
                )
                .await
            }
            Some(user) if attempt.counted => self.log_in(db, user, kind, "low", json!({})).await,
            _ => Ok(()),
        }
    }

    /// Forget the failed attempts at `email` (a check that succeeded).
    pub(crate) async fn attempt_cleared(
        &self,
        db: &impl GenericClient,
        email: &str,
    ) -> DbResult<()> {
        db.execute(
            "DELETE FROM attempts WHERE email_hash=$1",
            &[&self.email_key(email)],
        )
        .await?;
        Ok(())
    }
}
