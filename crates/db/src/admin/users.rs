//! Importing users into the Key Gate (§7) and the service key (§6.1).

use super::{St, MAX_IMPORT_USERS};
use crate::data::read_json;
use crate::error::ApiError;
use crate::keys;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use haystash_gate::ImportUser;
use serde_json::{json, Value};

/// `POST /admin/import/users` with an array of users ([`IMPORT_ROWS`]): `{imported, skipped:
/// [{id, email, reason}]}`. Every row is checked before any is imported.
pub(super) async fn import_users(State(st): St, req: Request) -> Result<Response, ApiError> {
    let Value::Array(items) = read_json(req.into_body()).await? else {
        return Err(ApiError::bad("invalid_body", IMPORT_ROWS));
    };
    if items.len() > MAX_IMPORT_USERS {
        return Err(ApiError::bad(
            "invalid_body",
            format!("send at most {MAX_IMPORT_USERS} users per request"),
        ));
    }
    let users = items
        .iter()
        .enumerate()
        .map(|(i, v)| {
            import_row(v).map_err(|why| ApiError::bad("invalid_body", format!("user {i} {why}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let shown: Vec<(String, String)> = users
        .iter()
        .map(|u| (shown_in_report(u), u.id.clone()))
        .collect();
    let report = st.gate.import_users(users).await;
    let ids = skipped_ids(&shown, &report.skipped);
    let skipped: Vec<Value> = report
        .skipped
        .iter()
        .zip(ids)
        .map(|((email, reason), id)| json!({ "id": id, "email": email, "reason": reason }))
        .collect();
    Ok(Json(json!({ "imported": report.imported, "skipped": skipped })).into_response())
}

/// What `POST /admin/import/users` takes (§7, §7 item 17).
const IMPORT_ROWS: &str =
    "send an array of {id, email, name?, password_hash} or {id, email?, name?, external: true}";

/// One row of `POST /admin/import/users`: `{id, email, name?, password_hash}`, or `{id, email?,
/// name?, "external": true}` for a user the app signs in itself (§7 item 17). Why not, if not.
fn import_row(v: &Value) -> Result<ImportUser, &'static str> {
    let text = |k: &str| match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    };
    let (Ok(Some(id)), Ok(email), Ok(password_hash)) =
        (text("id"), text("email"), text("password_hash"))
    else {
        return Err("needs a string id; email and password_hash must be strings when given");
    };
    let external = match v.get("external") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("has an external that is not true or false"),
    };
    match (external, &password_hash, &email) {
        (true, Some(_), _) => {
            return Err("has both a password_hash and external: true; send one or the other")
        }
        (false, None, _) => {
            return Err(
                "needs a password_hash, or \"external\": true for a user your app signs in itself",
            )
        }
        (false, Some(_), None) => return Err("needs an email with its password_hash"),
        _ => {}
    }
    Ok(ImportUser {
        id,
        email,
        // A name that is not a string is left out, as before.
        name: v.get("name").and_then(Value::as_str).map(str::to_string),
        password_hash,
        external,
    })
}

/// How the Key Gate names a row in its report: the email as stored, or the id of a row without
/// one.
fn shown_in_report(u: &ImportUser) -> String {
    match &u.email {
        Some(e) => e.trim().to_lowercase(),
        None => u.id.clone(),
    }
}

/// The id of each skipped row. The Key Gate reports skips in row order, by [`shown_in_report`];
/// each is matched to the next row after the last match that it names (any earlier unmatched
/// one otherwise), so a repeated email still finds its own row.
fn skipped_ids(rows: &[(String, String)], skipped: &[(String, String)]) -> Vec<Option<String>> {
    let mut used = vec![false; rows.len()];
    let mut next = 0;
    skipped
        .iter()
        .map(|(shown, _)| {
            let fits = |i: &usize| !used[*i] && rows[*i].0 == *shown;
            let i = (next..rows.len())
                .find(fits)
                .or_else(|| (0..next).find(fits))?;
            used[i] = true;
            next = i + 1;
            Some(rows[i].1.clone())
        })
        .collect()
}

pub(super) async fn get_keys(State(st): St) -> Response {
    Json(keys::describe(&st)).into_response()
}

pub(super) async fn rotate_key(State(st): St) -> Result<Response, ApiError> {
    Ok(Json(keys::rotate(&st).await?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(shown: &str, id: &str) -> (String, String) {
        (shown.into(), id.into())
    }

    #[test]
    fn skips_are_matched_to_their_own_rows() {
        let rows = [
            pair("a@x.y", "u1"),
            pair("b@x.y", "u2"),
            pair("a@x.y", "u3"),
            pair("u4", "u4"),
        ];
        let skipped = [pair("a@x.y", "dup"), pair("a@x.y", "dup"), pair("zz", "?")];
        assert_eq!(
            skipped_ids(&rows, &skipped),
            [Some("u1".into()), Some("u3".into()), None]
        );
    }

    #[test]
    fn import_rows_need_a_hash_or_external() {
        assert!(import_row(&json!({"id": "u", "email": "e", "password_hash": "h"})).is_ok());
        assert!(import_row(&json!({"id": "u", "external": true})).is_ok());
        for bad in [
            json!({"id": "u", "email": "e"}),
            json!({"id": "u", "password_hash": "h"}),
            json!({"id": "u", "password_hash": "h", "email": "e", "external": true}),
            json!({"id": "u", "external": "yes"}),
            json!({"id": 1, "external": true}),
        ] {
            assert!(import_row(&bad).is_err(), "{bad}");
        }
    }
}
