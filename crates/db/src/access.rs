//! Access modes (`docs/db/SPEC.md` §4.3) and what each caller may reach through `/v1` (§6.1).

use crate::auth::Caller;
use crate::error::ApiError;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Private,
    Owner,
    PublicRead,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Private => "private",
            Access::Owner => "owner",
            Access::PublicRead => "public_read",
        }
    }

    pub fn parse(s: &str) -> Result<Access, ApiError> {
        match s {
            "private" => Ok(Access::Private),
            "owner" => Ok(Access::Owner),
            "public_read" => Ok(Access::PublicRead),
            _ => Err(ApiError::bad(
                "invalid_access",
                "access must be private, owner or public_read",
            )),
        }
    }

    /// Whether `caller` may read a table in this mode through `/v1`.
    pub fn readable_by(self, caller: &Caller) -> bool {
        match caller {
            Caller::Service => true,
            Caller::User(_) => self != Access::Private,
            Caller::Anon => self == Access::PublicRead,
        }
    }

    /// Whether `caller` may write to a table in this mode through `/v1`. Row-level security then
    /// limits a user to their own rows.
    pub fn writable_by(self, caller: &Caller) -> bool {
        match caller {
            Caller::Service => true,
            Caller::User(_) => self != Access::Private,
            Caller::Anon => false,
        }
    }
}
