//! The connection a `/v1` request holds, and what happens to it when the request's client goes
//! away mid-query (§6, H1).

use crate::error::ApiError;
use crate::middleware::{current_place, InFlightSlot};
use crate::{pg, AppState};
use std::sync::Arc;
use std::time::Duration;

/// How long cancelling an over-size query may take; the connection is closed either way.
pub(super) const CANCEL_WAIT: Duration = Duration::from_secs(2);
/// How long a connection whose client went away may take to finish what it was running after
/// the cancel (longer than the service key's 60 s statement timeout); then it is closed anyway.
const ABANDON_WAIT: Duration = Duration::from_secs(65);

/// A `/v1` request's connection, while the request uses it. If the request is dropped meanwhile
/// (its client went away), the query running is cancelled in the background, the connection is
/// waited for and closed, and only then is the request's in-flight place (§6) freed: a client
/// cannot free its places early by hanging up (H1).
pub(crate) struct RequestConn {
    conn: Option<deadpool_postgres::Object>,
    token: tokio_postgres::CancelToken,
    database_url: String,
    place: Option<Arc<InFlightSlot>>,
}

impl RequestConn {
    pub(crate) async fn get(st: &AppState) -> Result<RequestConn, ApiError> {
        let conn = pg::conn(&st.pool).await?;
        Ok(RequestConn {
            token: conn.cancel_token(),
            conn: Some(conn),
            database_url: st.cfg.database_url.clone(),
            place: current_place(),
        })
    }

    /// Run `work` on a request connection, which goes back to the pool once `work` has ended
    /// (or is cancelled and closed, if the request is dropped first).
    pub(crate) async fn with<T>(
        st: &AppState,
        work: impl AsyncFnOnce(&mut deadpool_postgres::Object) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut guard = RequestConn::get(st).await?;
        let out = work(guard.conn()).await;
        drop(guard.done());
        out
    }

    pub(crate) fn conn(&mut self) -> &mut deadpool_postgres::Object {
        self.conn.as_mut().expect("a connection until done")
    }

    /// The work has ended: the connection, as any other (back to the pool when dropped).
    pub(crate) fn done(mut self) -> deadpool_postgres::Object {
        self.conn.take().expect("a connection until done")
    }
}

impl Drop for RequestConn {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let (token, url, place) = (
            self.token.clone(),
            std::mem::take(&mut self.database_url),
            self.place.take(),
        );
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                abandon(&url, conn, &token).await;
                drop(place);
            });
        }
    }
}

/// The client went away mid-request: cancel what the connection runs, wait until Postgres has
/// finished with it, and close it (a late cancel could hit whatever it ran next, so it is not
/// returned to the pool).
async fn abandon(
    database_url: &str,
    conn: deadpool_postgres::Object,
    token: &tokio_postgres::CancelToken,
) {
    if let Ok(Err(e)) = tokio::time::timeout(CANCEL_WAIT, pg::cancel(database_url, token)).await {
        tracing::warn!("cannot cancel the query of a request whose client went away: {e:#}");
    }
    // Answered once everything sent before it (the query, the rollback) is done.
    if tokio::time::timeout(ABANDON_WAIT, conn.simple_query("SELECT 1"))
        .await
        .is_err()
    {
        tracing::warn!("a connection of a request whose client went away is still busy; closed");
    }
    drop(deadpool_postgres::Object::take(conn));
}
