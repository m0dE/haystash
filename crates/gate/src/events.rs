//! The access log: one hash chain per user, each entry under the gate's MAC (`integrity`), and
//! the user's own view of it with a signed head (`/events`).

use crate::error::ApiResult;
use crate::http::G;
use crate::integrity::integrity_failure;
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::custody::{event_hash, LogHead, KIND_LOG_HEAD};
use haystash_core::hlc::now_ms;
use serde_json::{json, Value};

impl Gate {
    /// Append to the user's hash-chained access log.
    pub async fn log(&self, user: &str, kind: &str, risk: &str, detail: Value) {
        if let Ok(db) = self.db().await {
            let _ = self.log_in(&*db, user, kind, risk, detail).await;
        }
    }

    /// Append to `user`'s access log in `db`: the entry's public chain hash (which clients check,
    /// `custody::verify_log`) and its MAC (which only the gate can make, `integrity`).
    pub(crate) async fn log_in(
        &self,
        db: &impl GenericClient,
        user: &str,
        kind: &str,
        risk: &str,
        detail: Value,
    ) -> DbResult<()> {
        let prev: String = db
            .query_opt(
                "SELECT hash FROM events WHERE user_id=$1 ORDER BY seq DESC LIMIT 1",
                &[&user],
            )
            .await?
            .map(|r| r.get(0))
            .unwrap_or_default();
        let at = now_ms();
        let detail = detail.to_string();
        let hash = event_hash(&prev, user, kind, &detail, at);
        db.execute(
            "INSERT INTO events(user_id, kind, risk, detail, at, hash, mac) VALUES($1, $2, $3, $4, $5, $6, $7)",
            &[&user, &kind, &risk, &detail, &(at as i64), &hash, &self.event_mac(user, &hash)],
        )
        .await?;
        Ok(())
    }

    /// Check `user`'s whole access log before the gate signs its head: every entry's chain hash
    /// links to the one before, and every entry carries the gate's MAC over its hash.
    async fn check_log_in(&self, db: &impl GenericClient, user: &str) -> DbResult<()> {
        let rows = db
            .query(
                "SELECT seq, kind, detail, at, hash, mac FROM events WHERE user_id=$1 ORDER BY seq",
                &[&user],
            )
            .await?;
        let mut prev = String::new();
        for r in rows {
            let (seq, kind, detail, at, hash): (i64, String, String, i64, String) =
                (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4));
            let mac: Option<Vec<u8>> = r.get(5);
            if event_hash(&prev, user, &kind, &detail, at as u64) != hash {
                return Err(integrity_failure("events", &format!("{user} #{seq}")));
            }
            self.check_event(user, seq, &hash, mac.as_deref())?;
            prev = hash;
        }
        Ok(())
    }
}

/// The newest `limit` entries of `user`'s log, oldest first.
pub(crate) async fn events_json(
    db: &impl GenericClient,
    user: &str,
    limit: i64,
) -> DbResult<Vec<Value>> {
    let mut v: Vec<Value> = db
        .query(
            "SELECT seq, kind, risk, detail, at, hash FROM events WHERE user_id=$1 ORDER BY seq DESC LIMIT $2",
            &[&user, &limit],
        )
        .await?
        .iter()
        .map(|r| {
            json!({ "seq": r.get::<_, i64>(0), "kind": r.get::<_, String>(1), "risk": r.get::<_, String>(2),
                    "detail": serde_json::from_str::<Value>(&r.get::<_, String>(3)).unwrap_or_default(), "detail_raw": r.get::<_, String>(3), "at": r.get::<_, i64>(4), "hash": r.get::<_, String>(5) })
        })
        .collect();
    v.reverse();
    Ok(v)
}

/// `GET /events`: the user's full chain and a gate signature over its head. Clients re-hash the
/// chain and remember the head: any rewrite or deletion of history becomes detectable.
pub(crate) async fn my_events(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    g.check_log_in(&*db, &s.user).await?;
    let events = events_json(&*db, &s.user, 1_000_000).await?;
    let head = events
        .last()
        .and_then(|e| e["hash"].as_str())
        .unwrap_or("")
        .to_string();
    let head = Claim::sign(
        &g.sign,
        KIND_LOG_HEAD,
        &LogHead {
            user: s.user.clone(),
            head,
            count: events.len() as u64,
        },
    );
    Ok(Json(
        json!({ "user": s.user, "events": events, "head": head }),
    ))
}
