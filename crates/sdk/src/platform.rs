//! The HTTP client for the platform: the Key Gate under `/gate/v1`, or any other server on
//! the same transport (the Keeper, SPEC §13).

use crate::transport::Http;
use crate::Error;
use serde_json::Value;

#[derive(Clone)]
pub struct Platform {
    pub base: String,
    http: Http,
}

impl Platform {
    pub fn new(base: &str, http: Http) -> Self {
        Platform {
            base: base.trim_end_matches('/').into(),
            http,
        }
    }
    /// The same transport for another server (the Keeper, SPEC §13).
    pub fn with_base(&self, base: &str) -> Self {
        Platform::new(base, self.http.clone())
    }
    /// Send a JSON request to `base + path`, with `session` as the bearer token. A non-2xx
    /// answer is [`Error::Api`] with the server's `error` sentence and `code`.
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value, Error> {
        let headers = session
            .map(|s| vec![("authorization".to_string(), format!("Bearer {s}"))])
            .unwrap_or_default();
        let r = self
            .http
            .request(
                method,
                &format!("{}{path}", self.base),
                headers,
                body.map(|b| serde_json::to_vec(&b).unwrap()),
            )
            .await
            .map_err(Error::Network)?;
        let v = r.json();
        if !r.ok() {
            return Err(Error::Api(
                r.status,
                v["error"].as_str().unwrap_or("request failed").into(),
                v["code"].as_str().map(String::from),
            ));
        }
        Ok(v)
    }
    /// [`Platform::call`] on the Key Gate's API.
    pub async fn gate(
        &self,
        method: &str,
        path: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value, Error> {
        self.call(method, &format!("/gate/v1{path}"), session, body)
            .await
    }
    /// The transport's clock (ms since epoch).
    pub(crate) fn now(&self) -> u64 {
        self.http.now()
    }
    /// Wait on the transport's timer.
    pub(crate) async fn sleep(&self, ms: u64) {
        self.http.sleep(ms).await
    }
}

/// The string field `k` of an answer, or a protocol error naming it.
pub(crate) fn s(v: &Value, k: &str) -> Result<String, Error> {
    v[k].as_str()
        .map(String::from)
        .ok_or_else(|| Error::Protocol(format!("missing {k}")))
}

/// Percent-encode everything but the unreserved characters, for a path segment.
pub(crate) fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
