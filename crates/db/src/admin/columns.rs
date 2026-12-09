//! Adding and dropping columns (§6.3).

use super::tables::{read_table, NewColumn};
use super::{body_or_empty, confirmed, parse, St};
use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::data::read_json;
use crate::error::ApiError;
use crate::manifest::{advance_manifest, listed, schema_guard};
use crate::schema::{
    check_logical_type, check_new_name, complete_pending, public_read_locked, put_lock_constraint,
    rebuild_policies, rebuild_policies_without, require_lock_constraints,
};
use crate::{lock, pg, sync};
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// `POST /admin/tables/{t}/columns` `{name, type, nullable?, locked?}`: the `Table`, `201`. A
/// locked column is added as `text` with its lock constraint and goes straight to `locked` in
/// the manifest.
pub(super) async fn add_column(
    State(st): St,
    Path(table): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    let spec: NewColumn = parse(
        read_json(req.into_body()).await?,
        "{name, type, nullable?, locked?}",
    )?;
    check_new_column(&spec)?;
    let guard = schema_guard(&st).await?;
    complete_pending(&st, &guard).await;
    if listed(st.manifest_body().as_ref(), &table, &spec.name).is_some() {
        return Err(ApiError::conflict(
            "name_retired",
            format!(
                "{table}.{} was a locked column; its name cannot be used again",
                spec.name
            ),
        ));
    }
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, _) = catalog::locked_table(&st, &tx, &table, "ACCESS EXCLUSIVE").await?;
    require_lock_constraints(&t)?;
    if t.column(&spec.name).is_some() {
        return Err(ApiError::conflict(
            "column_exists",
            format!("table {table:?} already has a column named {:?}", spec.name),
        ));
    }
    if spec.locked {
        check_lockable(&t)?;
    }
    // A locked column holds cells: `text`, and null until a device writes one.
    let ty = if spec.locked {
        "text"
    } else {
        spec.ty.as_str()
    };
    let not_null = if spec.nullable == Some(false) && !spec.locked {
        " NOT NULL"
    } else {
        ""
    };
    tx.batch_execute(&format!(
        "ALTER TABLE {} ADD COLUMN {} {ty}{not_null}",
        t.sql_name(),
        quote_ident(&spec.name)
    ))
    .await?;
    // Existing rows gain the column without a write: devices sync again (§6.4.1).
    sync::bump(&tx, &table).await?;
    if spec.locked {
        // Managed from now on (as `private`, the mode it already has), so reconcile
        // completes the lock if the manifest cannot follow at once (L4).
        tx.execute(
            "INSERT INTO haystash.tables(name, access) VALUES ($1, 'private')
             ON CONFLICT (name) DO NOTHING",
            &[&table],
        )
        .await?;
        put_lock_constraint(&tx, &table, &spec.name, &spec.ty, LockState::Locked).await?;
        rebuild_policies(&tx, &st.roles, st.manifest_body().as_ref(), &table).await?;
    }
    tx.commit().await?;
    drop(conn);
    if spec.locked {
        let e = lock::entry(&table, &spec.name, &spec.ty, "locked");
        advance_manifest(&st, &[e])
            .await
            .map_err(|e| lock::manifest_pending(&st, "locked column added", e))?;
    }
    drop(guard);
    let t = read_table(&st, &table).await?;
    Ok((StatusCode::CREATED, Json(t)).into_response())
}

/// The checks on a new column that need neither Postgres nor the manifest.
fn check_new_column(spec: &NewColumn) -> Result<(), ApiError> {
    check_new_name(&spec.name)?;
    check_logical_type(&spec.ty)?;
    if spec.primary_key {
        return Err(ApiError::bad(
            "invalid_primary_key",
            "a primary key column cannot be added to an existing table",
        ));
    }
    Ok(())
}

/// Whether table `t` can take a locked column: not `public_read`, an unlocked `text` column
/// `owner`, and a single-column primary key.
fn check_lockable(t: &Table) -> Result<(), ApiError> {
    if t.access == Access::PublicRead {
        return Err(public_read_locked());
    }
    if !t
        .column("owner")
        .is_some_and(|o| o.pg_type == "text" && o.lock.is_none())
    {
        return Err(ApiError::bad(
            "no_owner_column",
            "a locked column needs a text column \"owner\" holding user ids",
        ));
    }
    if t.single_pk().is_none() {
        return Err(ApiError::bad(
            "no_primary_key",
            "a locked column needs a single-column primary key",
        ));
    }
    Ok(())
}

/// `DELETE /admin/tables/{t}/columns/{c}`: the `Table` and `manifest_version`. A locked column
/// (or one the manifest lists) needs `{"confirm": "<table>.<column>"}`; its name is retired.
pub(super) async fn drop_column(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Result<Response, ApiError> {
    let body = body_or_empty(req.into_body()).await?;
    let guard = schema_guard(&st).await?;
    complete_pending(&st, &guard).await;
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, manifest) = catalog::locked_table(&st, &tx, &table, "ACCESS EXCLUSIVE").await?;
    let c = t.column(&column).ok_or_else(|| {
        ApiError::not_found(format!("table {table:?} has no column named {column:?}"))
    })?;
    require_lock_constraints(&t)?;
    if t.pk.contains(&column) {
        return Err(ApiError::bad(
            "column_is_primary_key",
            "the primary key cannot be dropped",
        ));
    }
    if column == "owner" && t.access != Access::Private {
        return Err(ApiError::bad(
            "owner_column_required",
            "owner and public_read tables need their owner column; make the table private first",
        ));
    }
    let retired: Vec<(String, String, String)> = lock::retired_by_drop(&st, &t)
        .into_iter()
        .filter(|(c, _, _)| *c == column)
        .collect();
    if c.lock.is_some() || !retired.is_empty() {
        confirmed(&body, &format!("{table}.{column}"))?;
    }
    if c.lock.is_some() {
        // The server's policies name every locked column; take this one out of them
        // first, or Postgres refuses the drop.
        if c.constraint.is_some() {
            tx.batch_execute(&format!(
                "ALTER TABLE {} DROP CONSTRAINT {}",
                t.sql_name(),
                quote_ident(&format!("hs_lock_{column}"))
            ))
            .await?;
        }
        if t.registered {
            rebuild_policies_without(&tx, &st.roles, manifest.as_ref(), &table, Some(&column))
                .await?;
        }
    }
    tx.batch_execute(&format!(
        "ALTER TABLE {} DROP COLUMN {}",
        t.sql_name(),
        quote_ident(&column)
    ))
    .await?;
    sync::bump(&tx, &table).await?;
    tx.commit().await?;
    drop(conn);
    let version = if retired.is_empty() {
        st.manifest_version()
    } else {
        lock::retire(&st, &table, &retired)
            .await
            .map_err(|e| lock::manifest_pending(&st, "locked column dropped", e))?
    };
    drop(guard);
    let mut t = read_table(&st, &table).await?;
    t["manifest_version"] = json!(version);
    Ok(Json(t).into_response())
}
