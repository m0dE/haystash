//! The rows that grant power and the MACs that cover them (`integrity`): users, sessions and
//! devices. Every read of a `users` row the gate acts on goes through [`Gate::user_from`].

use crate::error::{not_found, ApiResult};
use crate::integrity::{integrity_failure, F};
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use haystash_core::crypto;
use haystash_core::encoding::b64;

/// The columns of a `users` row (aliased `u`) that [`Gate::user_from`] reads and checks.
pub(crate) const USER_COLS: &str = "u.id, u.status, u.pw, u.sign_pub, u.box_pub, u.entry, u.mac";

/// How many columns [`USER_COLS`] spans: further columns of a query start here.
pub(crate) const USER_COLS_LEN: usize = 7;

/// A new row id: `prefix`, `_`, and 72 random bits.
pub(crate) fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", b64(&crypto::random::<9>()))
}

/// The fields of a `users` row that its MAC covers, as stored (`pw` sealed).
pub(crate) struct UserRow {
    pub(crate) id: String,
    pub(crate) status: String,
    pub(crate) pw: String,
    pub(crate) sign_pub: String,
    pub(crate) box_pub: String,
    pub(crate) entry: String,
}

impl Gate {
    pub(crate) fn user_mac(&self, u: &UserRow) -> Vec<u8> {
        self.row_mac(
            "users",
            &[
                F::S(&u.id),
                F::S(&u.status),
                F::S(&u.pw),
                F::S(&u.sign_pub),
                F::S(&u.box_pub),
                F::S(&u.entry),
            ],
        )
    }

    /// The `users` row read with [`USER_COLS`] from column `at` on, checked.
    pub(crate) fn user_from(&self, r: &tokio_postgres::Row, at: usize) -> DbResult<UserRow> {
        let u = UserRow {
            id: r.get(at),
            status: r.get(at + 1),
            pw: r.get(at + 2),
            sign_pub: r.get(at + 3),
            box_pub: r.get(at + 4),
            entry: r.get(at + 5),
        };
        let mac: Option<Vec<u8>> = r.get(at + 6);
        if mac.is_some_and(|m| crypto::ct_eq(&m, &self.user_mac(&u))) {
            return Ok(u);
        }
        Err(integrity_failure("users", &u.id))
    }

    /// The checked `users` row of `id`.
    pub(crate) async fn user_in(
        &self,
        db: &impl GenericClient,
        id: &str,
    ) -> DbResult<Option<UserRow>> {
        match db
            .query_opt(
                &format!("SELECT {USER_COLS} FROM users u WHERE u.id=$1"),
                &[&id],
            )
            .await?
        {
            Some(r) => Ok(Some(self.user_from(&r, 0)?)),
            None => Ok(None),
        }
    }

    /// Store `u`'s status and password (as stored) with its new MAC.
    pub(crate) async fn put_user(&self, db: &impl GenericClient, u: &UserRow) -> DbResult<u64> {
        Ok(db
            .execute(
                "UPDATE users SET status=$2, pw=$3, mac=$4 WHERE id=$1",
                &[&u.id, &u.status, &u.pw, &self.user_mac(u)],
            )
            .await?)
    }

    /// The checked signing key of `user`'s account.
    pub(crate) async fn sign_pub_in(
        &self,
        db: &impl GenericClient,
        user: &str,
    ) -> ApiResult<String> {
        Ok(self
            .user_in(db, user)
            .await?
            .ok_or_else(|| not_found("no such user"))?
            .sign_pub)
    }

    pub(crate) fn session_mac(
        &self,
        hash: &[u8],
        user: &str,
        device: Option<&str>,
        expires: i64,
    ) -> Vec<u8> {
        self.row_mac(
            "sessions",
            &[F::B(hash), F::S(user), F::from(device), F::I(expires)],
        )
    }

    /// Check a `sessions` row's stored MAC.
    pub(crate) fn check_session(
        &self,
        hash: &[u8],
        user: &str,
        device: Option<&str>,
        expires: i64,
        mac: Option<&[u8]>,
    ) -> DbResult<()> {
        self.check_row(
            "sessions",
            user,
            &[F::B(hash), F::S(user), F::from(device), F::I(expires)],
            mac,
        )
    }

    pub(crate) fn device_mac(&self, id: &str, user: &str, sign_pub: &str, status: &str) -> Vec<u8> {
        self.row_mac(
            "devices",
            &[F::S(id), F::S(user), F::S(sign_pub), F::S(status)],
        )
    }

    /// Check a `devices` row's stored MAC.
    pub(crate) fn check_device(
        &self,
        id: &str,
        user: &str,
        sign_pub: &str,
        status: &str,
        mac: Option<&[u8]>,
    ) -> DbResult<()> {
        self.check_row(
            "devices",
            id,
            &[F::S(id), F::S(user), F::S(sign_pub), F::S(status)],
            mac,
        )
    }
}
