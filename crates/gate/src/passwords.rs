//! Checking a password (SPEC §7 items 2 and 15, L7): the password-check slot every check runs
//! under, the failure floor every failure is held to, the hash kinds the gate verifies (its own
//! Argon2, and the bcrypt and Argon2 hashes of imported users), and the dummy a check is made
//! against when there is nothing to check, so that every email costs the same.

use crate::error::{forbidden, too_many, ApiResult, PASSWORD_SIGNIN_OFF};
use crate::store::DbResult;
use crate::{pwlimit, Gate, MAX_FAILURE_FLOOR_MS};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use haystash_core::crypto;
use haystash_core::encoding::b64;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// The costliest imported hashes accepted (§7.2): verifying one must not take noticeably longer
/// than the failure floor, or response time would show which emails are imported.
const MAX_BCRYPT_COST: u32 = 12;
const MAX_ARGON2_KIB: u32 = 64 * 1024;
const MAX_ARGON2_PASSES: u32 = 4;

/// The kinds of password hash the gate verifies.
pub(crate) enum HashKind {
    Bcrypt,
    Argon2,
}

pub(crate) fn hash_kind(hash: &str) -> Option<HashKind> {
    if ["$2a$", "$2b$", "$2y$"].iter().any(|p| hash.starts_with(p)) {
        return bcrypt::HashParts::from_str(hash)
            .ok()
            .map(|_| HashKind::Bcrypt);
    }
    let h = PasswordHash::new(hash).ok()?;
    let complete = h.salt.is_some() && h.hash.is_some() && argon2::Params::try_from(&h).is_ok();
    (complete && ["argon2id", "argon2i", "argon2d"].contains(&h.algorithm.as_str()))
        .then_some(HashKind::Argon2)
}

/// Is a recognised hash cheap enough to verify on every sign-in attempt?
pub(crate) fn within_cost(hash: &str) -> bool {
    match hash_kind(hash) {
        Some(HashKind::Bcrypt) => {
            bcrypt::HashParts::from_str(hash).is_ok_and(|h| h.get_cost() <= MAX_BCRYPT_COST)
        }
        Some(HashKind::Argon2) => PasswordHash::new(hash)
            .ok()
            .and_then(|h| argon2::Params::try_from(&h).ok())
            .is_some_and(|p| p.m_cost() <= MAX_ARGON2_KIB && p.t_cost() <= MAX_ARGON2_PASSES),
        None => false,
    }
}

/// Rough time to verify `hash` here, in microseconds, so that costs compare across algorithms.
/// Measured on the development machine: bcrypt about 65 µs × 2^cost (cost 12: 267 ms), Argon2
/// about 0.9 µs per KiB per pass (19 MiB × 2: 35 ms; 64 MiB × 4: 222 ms).
fn cost_of(hash: &str) -> Option<u64> {
    match hash_kind(hash)? {
        HashKind::Bcrypt => bcrypt::HashParts::from_str(hash)
            .ok()
            .map(|h| 65u64 << h.get_cost()),
        HashKind::Argon2 => PasswordHash::new(hash)
            .ok()
            .and_then(|h| argon2::Params::try_from(&h).ok())
            .map(|p| u64::from(p.m_cost()) * u64::from(p.t_cost()) * 9 / 10),
    }
}

/// The part of a hash that fixes its algorithm and cost: `$2b$12$`, or an Argon2 PHC string
/// without its salt and hash.
fn params_prefix(hash: &str) -> Option<String> {
    match hash_kind(hash)? {
        HashKind::Bcrypt => hash.get(..7).map(str::to_string),
        HashKind::Argon2 => hash.rsplitn(3, '$').nth(2).map(|head| format!("{head}$")),
    }
}

/// The cost of the gate's own password hashes (Argon2 with its default parameters).
fn own_cost() -> u64 {
    let p = argon2::Params::default();
    u64::from(p.m_cost()) * u64::from(p.t_cost()) * 9 / 10
}

/// What a password is checked against when there is nothing to check (§7 items 2 and 15): a
/// hash of a random password with the algorithm and cost of the costliest imported hash on
/// record, or of the gate's own Argon2 when there is none.
pub(crate) struct Dummy {
    hash: String,
    cost: u64,
    /// `params_prefix` of the imported hash it copies; empty for the default.
    prefix: String,
}

impl Dummy {
    /// A dummy like `like` (same algorithm and cost), or the default one.
    pub(crate) fn like(like: Option<&str>) -> Dummy {
        let password = b64(&crypto::random::<24>());
        let salt =
            SaltString::encode_b64(&crypto::random::<16>()).expect("16 bytes is a valid salt");
        let made = like.and_then(|h| {
            let hash = match hash_kind(h)? {
                HashKind::Bcrypt => {
                    let cost = bcrypt::HashParts::from_str(h).ok()?.get_cost();
                    bcrypt::hash_with_result(&password, cost)
                        .ok()?
                        .format_for_version(bcrypt::Version::TwoB)
                }
                HashKind::Argon2 => {
                    let parsed = PasswordHash::new(h).ok()?;
                    let algorithm = argon2::Algorithm::try_from(parsed.algorithm).ok()?;
                    let version = argon2::Version::try_from(parsed.version.unwrap_or(0x13)).ok()?;
                    let params = argon2::Params::try_from(&parsed).ok()?;
                    Argon2::new(algorithm, version, params)
                        .hash_password(password.as_bytes(), &salt)
                        .ok()?
                        .to_string()
                }
            };
            Some(Dummy {
                cost: cost_of(h)?,
                prefix: params_prefix(h)?,
                hash,
            })
        });
        made.unwrap_or_else(|| Dummy {
            hash: Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .expect("the default parameters hash")
                .to_string(),
            cost: own_cost(),
            prefix: String::new(),
        })
    }
}

/// One verification, measured as hashing (`pwlimit::hashing`).
fn verify_with(hash: &str, kind: HashKind, password: &str) -> bool {
    pwlimit::hashing(|| match kind {
        HashKind::Bcrypt => bcrypt::verify(password, hash).unwrap_or(false),
        HashKind::Argon2 => PasswordHash::new(hash)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false),
    })
}

impl Gate {
    fn dummy(&self) -> Arc<Dummy> {
        self.dummy.lock().unwrap().clone()
    }

    fn check_dummy(&self, password: &str) {
        let d = self.dummy();
        if let Some(kind) = hash_kind(&d.hash) {
            let _ = verify_with(&d.hash, kind, password);
        }
    }

    /// Exactly one password check, to be run under a password-check slot (`pwlimit`), on the
    /// blocking pool, never under the database hold. `None`, or a stored value that is not a
    /// password hash (a deleted account's), is checked against the dummy and is false. `own`
    /// says `hash` is the gate's own Argon2 hash of an ordinary account: a refused check of it
    /// is followed by the dummy check when the dummy costs more (see
    /// [`Gate::match_dummy_cost`]).
    pub(crate) fn check_password(&self, hash: Option<&str>, own: bool, password: &str) -> bool {
        pwlimit::hashing(|| self.test_delay());
        let Some((hash, kind)) = hash.and_then(|h| Some((h, hash_kind(h)?))) else {
            self.check_dummy(password);
            return false;
        };
        let ok = verify_with(hash, kind, password);
        if !ok && own {
            self.match_dummy_cost(password);
        }
        ok
    }

    /// After a check of an ordinary account's own hash that is answered as a failure: when an
    /// imported hash costs more than the gate's own, also check the dummy, so the failure costs
    /// at least what an unknown or imported email's does (§7 item 15). It then costs one
    /// default Argon2 check more, about 35 ms, which the failure floor hides.
    pub(crate) fn match_dummy_cost(&self, password: &str) {
        if self.dummy().cost > own_cost() {
            self.check_dummy(password);
        }
    }

    /// Rebuild the dummy from the imports on record (at start, and when the last import of the
    /// dummy's kind goes): the costlier of the gate's own Argon2 dummy and the costliest import.
    /// Rebuilds are serialised, from reading the imports to storing the result, so a slower
    /// rebuild that read an older set cannot overwrite a newer one. Building hashes, on the
    /// blocking pool.
    pub(crate) async fn refresh_dummy(&self) {
        let one_at_a_time = self.dummy_refresh.lock().await;
        self.refresh_dummy_locked(&one_at_a_time).await;
    }

    /// The password hashes of the imports not yet claimed or deleted, opened. The hashes are
    /// sealed, so each is opened to see its kind; one that does not open is left out.
    async fn live_import_hashes(&self) -> DbResult<Vec<String>> {
        let db = self.db().await?;
        let rows = db
            .query("SELECT id, pw FROM imports WHERE deleted IS NULL", &[])
            .await?;
        Ok(rows
            .iter()
            .filter_map(|r| self.open_pw("imports", r.get(0), r.get(1)).ok())
            .collect())
    }

    /// [`Gate::refresh_dummy`] for a caller that already holds `dummy_refresh`.
    async fn refresh_dummy_locked(&self, _one_at_a_time: &tokio::sync::MutexGuard<'_, ()>) {
        let hashes = match self.live_import_hashes().await {
            Ok(hashes) => hashes,
            Err(e) => {
                tracing::warn!("password dummy not refreshed: {e}");
                return;
            }
        };
        let costliest = costliest(hashes.iter().map(String::as_str)).map(str::to_string);
        let prefix = costliest
            .as_deref()
            .and_then(params_prefix)
            .unwrap_or_default();
        if prefix != self.dummy().prefix {
            self.set_dummy(build_dummy(costliest).await);
        }
    }

    fn set_dummy(&self, dummy: Arc<Dummy>) {
        *self.dummy.lock().unwrap() = dummy;
    }

    /// Imports with these hashes were added: make the dummy like the costliest of them if that
    /// costs more than the current dummy. Only the new rows are looked at. Serialised with
    /// `refresh_dummy`.
    pub(crate) async fn dummy_after_import(&self, added: &[String]) {
        let _one_at_a_time = self.dummy_refresh.lock().await;
        let Some(costliest) = costliest(added.iter().map(String::as_str)) else {
            return;
        };
        if cost_of(costliest).is_some_and(|c| c > self.dummy().cost) {
            self.set_dummy(build_dummy(Some(costliest.to_string())).await);
        }
    }

    /// An import with `hash` was claimed or deleted: rebuild the dummy if it copied that kind of
    /// hash and no other import of that kind is left. The whole decision is serialised with the
    /// other rebuilds (review N4), so a removal that comes while an import's own step is still
    /// building its dummy sees that dummy.
    pub(crate) async fn dummy_after_removal(&self, hash: &str) {
        let Some(prefix) = params_prefix(hash) else {
            return;
        };
        let one_at_a_time = self.dummy_refresh.lock().await;
        if prefix != self.dummy().prefix {
            return;
        }
        let others = self
            .live_import_hashes()
            .await
            .map(|hashes| hashes.iter().any(|pw| pw.starts_with(&prefix)));
        if !matches!(others, Ok(true)) {
            self.refresh_dummy_locked(&one_at_a_time).await;
        }
    }
}

/// [`Dummy::like`] on the blocking pool (it hashes).
async fn build_dummy(like: Option<String>) -> Arc<Dummy> {
    let built = tokio::task::spawn_blocking(move || Arc::new(Dummy::like(like.as_deref()))).await;
    built.unwrap_or_else(|_| Arc::new(Dummy::like(None)))
}

/// The costliest of `hashes`, if it costs more than the gate's own Argon2 hash (review M1: the
/// dummy is never cheaper than that).
fn costliest<'a>(hashes: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    hashes
        .filter_map(|h| Some((cost_of(h)?, h)))
        .filter(|(cost, _)| *cost > own_cost())
        .max_by_key(|(cost, _)| *cost)
        .map(|(_, h)| h)
}

impl Gate {
    /// `/signup` and `/login` answer `403 password_signin_off` before anything else when
    /// password sign-in is off (SPEC §7 item 17): no budget, no check slot, no attempt counted.
    pub(crate) fn password_signin_on(&self) -> ApiResult<()> {
        match self.password_signin {
            true => Ok(()),
            false => Err(forbidden(PASSWORD_SIGNIN_OFF)),
        }
    }

    /// A place in the password-check queue, then a running slot (SPEC §7 item 15). Taken before
    /// anything about the email is looked at, so a full queue answers the same for every email.
    /// One client address holds at most `pwlimit::PLACES_PER_ADDRESS` places; beyond that the
    /// answer is the same 429 as a full queue.
    pub(crate) async fn password_check(&self, client: IpAddr) -> ApiResult<pwlimit::Check> {
        let ticket = self.passwords.admit(client).ok_or_else(|| {
            too_many("too many sign-in attempts right now; try again in a moment")
        })?;
        // Only right after a start: wait for the dummy (the sender lives as long as `self`).
        let _ = self.dummy_ready.subscribe().wait_for(|ready| *ready).await;
        Ok(ticket.start().await)
    }

    /// The failure floor in force (SPEC §7 item 15): the configured floor, or, once the longest
    /// time one check spent hashing has passed 80% of it, twice that time, never more than
    /// [`MAX_FAILURE_FLOOR_MS`] (logged once each time it grows). Waiting for a place or for the
    /// database is not hashing and never raises it. A floor set to 0, which only tests do,
    /// stays 0.
    #[doc(hidden)]
    pub fn failure_floor_in_force_ms(&self) -> u64 {
        let floor = self.failure_floor_ms.load(Ordering::Relaxed);
        let longest = self.passwords.longest_hashing().as_millis() as u64;
        if floor == 0 || longest * 5 <= floor * 4 {
            return floor;
        }
        let raised = floor.max((2 * longest).min(MAX_FAILURE_FLOOR_MS));
        if self
            .floor_raised_for_ms
            .fetch_max(longest, Ordering::Relaxed)
            < longest
        {
            warn_floor_raised(longest, floor, raised);
        }
        raised
    }

    /// Hold a failed sign-in or signup until the floor in force has passed since `started`.
    pub(crate) async fn hold_failure(&self, started: tokio::time::Instant) {
        let ms = self.failure_floor_in_force_ms();
        tokio::time::sleep_until(started + Duration::from_millis(ms)).await;
    }

    /// Tests that don't measure the failure floor lower it to stay fast.
    #[doc(hidden)]
    pub fn set_failure_floor_ms(&self, ms: u64) {
        self.failure_floor_ms.store(ms, Ordering::Relaxed);
    }

    /// The password-check limiter, for tests and monitoring: its slots, how many checks run now
    /// and the most that ever ran at once.
    #[doc(hidden)]
    pub fn password_limiter(&self) -> &pwlimit::PasswordLimiter {
        &self.passwords
    }

    /// Tests only: make every password check spend `ms` longer hashing.
    #[doc(hidden)]
    pub fn set_check_delay_ms(&self, ms: u64) {
        self.check_delay_ms.store(ms, Ordering::Relaxed);
    }

    /// The test-only delay, counted as hashing by `Gate::check_password`.
    fn test_delay(&self) {
        let ms = self.check_delay_ms.load(Ordering::Relaxed);
        if ms > 0 {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }
}

/// The log line for a floor raised because a check spent `longest` ms hashing.
fn warn_floor_raised(longest: u64, floor: u64, raised: u64) {
    if 2 * longest > MAX_FAILURE_FLOOR_MS {
        tracing::error!(
            "a password check spent {longest} ms hashing; failures are held at most \
             {raised} ms, which may no longer hide the cost of the hash checked (the \
             host is overloaded or an import's hashes are too costly)"
        );
    } else {
        tracing::warn!(
            "a password check spent {longest} ms hashing, past 80% of the {floor} ms \
             failure floor; failures are now held {raised} ms until restart (the host \
             may be overloaded or its imports costly)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argon2_like(algorithm: argon2::Algorithm, m: u32, t: u32) -> String {
        Argon2::new(
            algorithm,
            argon2::Version::V0x13,
            argon2::Params::new(m, t, 1, None).unwrap(),
        )
        .hash_password(b"pw", &SaltString::encode_b64(&[1; 16]).unwrap())
        .unwrap()
        .to_string()
    }

    #[test]
    fn the_dummy_copies_algorithm_and_cost() {
        let bcrypt5 = bcrypt::hash_with_result("pw", 5)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoY);
        let d = Dummy::like(Some(&bcrypt5));
        assert_eq!(cost_of(&d.hash), cost_of(&bcrypt5));
        assert!(d.hash.starts_with("$2b$05$"));
        assert_eq!(d.prefix, "$2y$05$");

        let argon = argon2_like(argon2::Algorithm::Argon2i, 4096, 3);
        let d = Dummy::like(Some(&argon));
        assert_eq!(params_prefix(&d.hash), params_prefix(&argon));
        assert_eq!(d.prefix, "$argon2i$v=19$m=4096,t=3,p=1$");
        assert_ne!(d.hash, argon, "a new salt and password");

        let d = Dummy::like(None);
        assert_eq!((d.cost, d.prefix.as_str()), (own_cost(), ""));
        assert_eq!(cost_of(&d.hash), Some(own_cost()));
    }

    /// Insert import rows directly and step the dummy as `import_users` does, without its
    /// background step (which would race the assertions).
    async fn import(g: &Gate, rows: &[(&str, &str)]) {
        let db = g.db().await.unwrap();
        for (id, hash) in rows {
            db.execute(
                "INSERT INTO imports(id, email, name, pw, created) VALUES($1, $2, NULL, $3, 0)",
                &[id, &format!("{id}@x.com"), &g.seal_pw("imports", id, hash)],
            )
            .await
            .unwrap();
        }
        drop(db);
        let hashes: Vec<String> = rows.iter().map(|(_, h)| h.to_string()).collect();
        g.dummy_after_import(&hashes).await;
    }

    /// The dummy follows the costliest import on record: it changes when a costlier one is
    /// imported and when the last import of its kind is claimed or deleted.
    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn the_dummy_follows_the_costliest_import() {
        let (g, _db) = crate::test_util::test_gate(crate::GateOptions::default()).await;
        // The start-up rebuild has run.
        let _ = g.dummy_ready.subscribe().wait_for(|r| *r).await;
        assert_eq!(g.dummy().prefix, "", "no imports: the default");
        // Cheaper than the gate's own Argon2 (review M1): the dummy stays the default.
        let cheap = bcrypt::hash_with_result("pw", 4)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        import(&g, &[("cheap", &cheap)]).await;
        assert_eq!(
            g.dummy().prefix,
            "",
            "cheap imports never make the dummy cheaper"
        );
        // Costlier than the gate's own (35 ms): bcrypt 10 (66 ms), then Argon2 32 MiB × 3 (88 ms).
        let mid = bcrypt::hash_with_result("pw", 10)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        let costly = argon2_like(argon2::Algorithm::Argon2id, 32 * 1024, 3);
        import(&g, &[("a", &mid), ("b", &mid)]).await;
        assert_eq!(g.dummy().prefix, "$2b$10$");
        import(&g, &[("c", &costly)]).await;
        assert_eq!(g.dummy().prefix, params_prefix(&costly).unwrap());

        let remove = |id: &'static str, hash: String| {
            let g = g.clone();
            async move {
                g.db()
                    .await
                    .unwrap()
                    .execute("DELETE FROM imports WHERE id=$1", &[&id])
                    .await
                    .unwrap();
                g.dummy_after_removal(&hash).await;
            }
        };
        remove("c", costly.clone()).await;
        assert_eq!(g.dummy().prefix, "$2b$10$", "the costliest left");
        remove("a", mid.clone()).await;
        assert_eq!(g.dummy().prefix, "$2b$10$", "one of its kind is left");
        remove("b", mid.clone()).await;
        assert_eq!(g.dummy().prefix, "", "only a cheaper one left: the default");
    }

    /// Review N4: an import deleted while its own dummy step is still building waits for that
    /// step and then steps the dummy back, instead of leaving the costlier dummy behind.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_during_an_imports_dummy_build_is_not_lost() {
        let (g, _db) = crate::test_util::test_gate(crate::GateOptions::default()).await;
        let _ = g.dummy_ready.subscribe().wait_for(|r| *r).await;
        // bcrypt 12 takes about 270 ms to build; the import row is already gone.
        let costly = bcrypt::hash_with_result("pw", 12)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        let building = {
            let (g, costly) = (g.clone(), costly.clone());
            tokio::spawn(async move { g.dummy_after_import(std::slice::from_ref(&costly)).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        g.dummy_after_removal(&costly).await;
        building.await.unwrap();
        assert_eq!(g.dummy().prefix, "", "no import left: the default");
    }
}
