//! The only thing that differs between native apps and browsers: how bytes move.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
pub type Fut<T> = futures::future::BoxFuture<'static, T>;
#[cfg(target_arch = "wasm32")]
pub type Fut<T> = futures::future::LocalBoxFuture<'static, T>;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub trait Transport: Send + Sync + 'static {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>>;
    fn sleep(&self, ms: u64) -> Fut<()>;
    fn now(&self) -> u64;
}

#[cfg(target_arch = "wasm32")]
pub trait Transport: 'static {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>>;
    fn sleep(&self, ms: u64) -> Fut<()>;
    fn now(&self) -> u64;
}

/// The shared transport handle: `Arc` where transports are `Send + Sync` (native), `Rc` in
/// the single-threaded browser.
#[cfg(not(target_arch = "wasm32"))]
pub type Http = Arc<dyn Transport>;
#[cfg(target_arch = "wasm32")]
pub type Http = std::rc::Rc<dyn Transport>;

#[cfg(feature = "native")]
pub mod native {
    use super::*;
    use futures::FutureExt;

    /// reqwest-based transport for native apps, servers and tests.
    pub struct Native(pub reqwest::Client);

    impl Native {
        /// Returns the shared transport handle (`Http`) that every SDK entry point takes.
        #[allow(clippy::new_ret_no_self)]
        pub fn new(timeout: std::time::Duration) -> Http {
            Arc::new(Native(
                crate::tls::http_client_builder()
                    .timeout(timeout)
                    .pool_max_idle_per_host(64)
                    .build()
                    .unwrap(),
            ))
        }
        pub fn with_client(c: reqwest::Client) -> Http {
            Arc::new(Native(c))
        }
    }

    impl Transport for Native {
        fn request(
            &self,
            method: &str,
            url: &str,
            headers: Vec<(String, String)>,
            body: Option<Vec<u8>>,
        ) -> Fut<Result<Response, String>> {
            let mut req = self.0.request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET),
                url,
            );
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if let Some(b) = body {
                req = req.header("content-type", "application/json").body(b);
            }
            async move {
                let r = req.send().await.map_err(|e| e.to_string())?;
                let status = r.status().as_u16();
                Ok(Response {
                    status,
                    body: r.bytes().await.map_err(|e| e.to_string())?.to_vec(),
                })
            }
            .boxed()
        }
        fn sleep(&self, ms: u64) -> Fut<()> {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).boxed()
        }
        fn now(&self) -> u64 {
            haystash_core::hlc::now_ms()
        }
    }
}
