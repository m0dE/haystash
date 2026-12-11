//! # haystash-store: keeps each sealed log in order
//!
//! One small stateless service (`docs/SEALED-LOG.md`). It checks every entry with the same
//! rules as every device (`haystash_log::LogState`), gives it the next position, chains it and
//! signs a receipt. It holds no key that opens anything: everything it stores is sealed or
//! public.
//!
//! - [`backend`]: where the objects live (a folder, a bucket, memory).
//! - [`store::Store`]: the logic. [`http`]: the routes.
//! - [`test_util`]: a store on a random local port, for tests.
//!
//! There is no database. The store's only state is the objects in its backend, and what it
//! holds in memory can always be rebuilt from them.

pub mod backend;
pub mod http;
pub mod s3;
pub mod store;
pub mod test_util;

pub use backend::Backend;
pub use store::{system_clock, Clock, Config, Need, Refusal, Store};
