//! API errors (`docs/db/SPEC.md` §6): `{"error": "<code>", "message": "<sentence>"}` with a
//! fitting status. A message never carries SQL text, a connection string or a stored value; the
//! detail of an unexpected failure goes to the server log only.

use crate::auth::Caller;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use tokio_postgres::error::SqlState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
    pub fn bad(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn forbidden(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }
    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }
    /// An unexpected failure: `detail` goes to the server log, the caller sees a generic sentence.
    pub fn internal(detail: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {detail}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the server could not complete this request",
        )
    }
    pub fn manifest_stale() -> Self {
        Self::conflict(
            "manifest_stale",
            "this write was made against an older list of locked columns; refresh the manifest and retry",
        )
    }
    /// What a signed-in or anonymous caller is told (§6). A unique, primary-key, foreign-key or
    /// exclusion check sees every user's rows, so naming the constraint, or answering
    /// differently for each, would tell one user about another's data: all of them become one
    /// generic `409 conflict`. The service key and the admin API keep the detailed form.
    pub fn for_caller(self, who: &Caller) -> Self {
        let leaky = CONFLICTS.iter().any(|(_, code, ..)| *code == self.code);
        if leaky && *who != Caller::Service {
            Self::conflict(
                "conflict",
                "this change conflicts with data already stored (a unique value or a reference); \
                 nothing was changed",
            )
        } else {
            self
        }
    }
    /// A Postgres data exception (bad value for a column's type), naming the column when known.
    pub fn invalid_value(column: Option<&str>) -> Self {
        match column {
            Some(c) => Self::bad(
                "invalid_value",
                format!("a value for column {c:?} does not fit its type"),
            ),
            None => Self::bad("invalid_value", "a value does not fit its column's type"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response()
    }
}

/// A handler's answer: its response, or its error as a response.
pub(crate) fn respond(r: Result<Response, ApiError>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

/// The column a `hs_lock_<column>` constraint guards, or the constraint name itself.
fn constraint_column(constraint: &str) -> &str {
    constraint.strip_prefix("hs_lock_").unwrap_or(constraint)
}

/// Violations of a check that sees every user's rows, answered `409`: the Postgres code, the
/// error code, what to call the constraint when Postgres does not name it, and the sentence its
/// name follows. [`ApiError::for_caller`] makes them one generic answer for a session caller.
const CONFLICTS: [(SqlState, &str, &str, &str); 3] = [
    (
        SqlState::UNIQUE_VIOLATION,
        "unique_violation",
        "a unique constraint",
        "a row with this value already exists",
    ),
    (
        SqlState::FOREIGN_KEY_VIOLATION,
        "foreign_key_violation",
        "a foreign key",
        "this change breaks a reference",
    ),
    (
        SqlState::EXCLUSION_VIOLATION,
        "exclusion_violation",
        "an exclusion constraint",
        "this row conflicts with a row already stored",
    ),
];

impl From<tokio_postgres::Error> for ApiError {
    fn from(e: tokio_postgres::Error) -> Self {
        let Some(db) = e.as_db_error() else {
            return ApiError::internal(format!("postgres: {e}"));
        };
        let code = db.code();
        if let Some((_, name, unnamed, sentence)) = CONFLICTS.iter().find(|(c, ..)| c == code) {
            let what = db.constraint().unwrap_or(unnamed);
            return ApiError::conflict(name, format!("{sentence} ({what})"));
        }
        if *code == SqlState::NOT_NULL_VIOLATION {
            let column = db.column().unwrap_or("a column");
            return ApiError::bad(
                "not_null_violation",
                format!("column {column:?} needs a value"),
            );
        }
        if *code == SqlState::CHECK_VIOLATION {
            let column = constraint_column(db.constraint().unwrap_or("a check"));
            return ApiError::bad(
                "check_violation",
                format!("a value for column {column:?} is not allowed"),
            );
        }
        if *code == SqlState::INSUFFICIENT_PRIVILEGE {
            return ApiError::forbidden("forbidden", "you may not make this change");
        }
        if *code == SqlState::QUERY_CANCELED {
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "timeout",
                "the query took too long",
            );
        }
        if *code == SqlState::GENERATED_ALWAYS {
            return ApiError::bad("generated_column", "a generated column cannot be written");
        }
        if code.code().starts_with("22") {
            // The message would quote the value; it is deliberately not logged or returned.
            return ApiError::invalid_value(db.column());
        }
        if *code == SqlState::DEPENDENT_OBJECTS_STILL_EXIST {
            return ApiError::conflict(
                "has_dependents",
                "other objects (views, foreign keys, policies…) depend on this; drop them first",
            );
        }
        if *code == SqlState::LOCK_NOT_AVAILABLE {
            return ApiError::conflict(
                "busy",
                "the table is in use by another change; try again shortly",
            );
        }
        // Only names go to the log: a Postgres message can quote a stored value.
        ApiError::internal(format!(
            "postgres error {} (table {:?}, column {:?}, constraint {:?})",
            code.code(),
            db.table(),
            db.column(),
            db.constraint()
        ))
    }
}

impl From<deadpool_postgres::PoolError> for ApiError {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        match e {
            deadpool_postgres::PoolError::Backend(e) => e.into(),
            e => ApiError::internal(format!("connection pool: {e}")),
        }
    }
}
