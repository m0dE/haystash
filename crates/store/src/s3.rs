//! A bucket behind the S3 interface (Amazon S3, Cloudflare R2 and others).
//!
//! Three requests, each signed with AWS Signature Version 4: `PUT` (with `If-None-Match: *`
//! when the object must not exist yet, which the bucket enforces atomically), `GET` and
//! `DELETE`. Path-style addresses: `{endpoint}/{bucket}/{key}`.
//!
//! The bucket only ever receives sealed bytes and public records. The signing here is how the
//! store proves itself to the bucket; it protects nothing of a customer's.

use crate::backend::Result;
use haystash_core::crypto::{hmac_any, sha256};

pub struct S3 {
    client: reqwest::Client,
    /// `https://host[:port]`, no trailing slash.
    endpoint: String,
    host: String,
    bucket: String,
    cred: Credentials,
    clock: crate::store::Clock,
}

pub(crate) struct Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `(YYYYMMDD, YYYYMMDD'T'HHMMSS'Z')` in UTC for a time in milliseconds since 1970.
pub(crate) fn amz_date(ms: u64) -> (String, String) {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let date = format!("{year:04}{month:02}{day:02}");
    let time = format!("{:02}{:02}{:02}", rem / 3600, rem % 3600 / 60, rem % 60);
    (date.clone(), format!("{date}T{time}Z"))
}

/// The `Authorization` header for a request. `headers` are the headers to sign, lower-case
/// names, and must include `host`, `x-amz-content-sha256` and `x-amz-date`.
pub(crate) fn authorization(
    cred: &Credentials,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload_hash: &str,
    (date, datetime): (&str, &str),
) -> String {
    let Credentials {
        access_key,
        secret_key,
        region,
    } = cred;
    let mut headers = headers.to_vec();
    headers.sort();
    let canonical_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed: Vec<&str> = headers.iter().map(|h| h.0).collect();
    let signed = signed.join(";");
    let request = format!("{method}\n{path}\n\n{canonical_headers}\n{signed}\n{payload_hash}");
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}",
        hex(&sha256(request.as_bytes()))
    );
    let mut key = hmac_any(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    for part in [region.as_str(), "s3", "aws4_request"] {
        key = hmac_any(&key, part.as_bytes());
    }
    let signature = hex(&hmac_any(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
}

impl S3 {
    pub fn new(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        clock: crate::store::Clock,
    ) -> Result<S3> {
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let host = endpoint
            .split_once("://")
            .map(|x| x.1.to_string())
            .ok_or("the endpoint must start with http:// or https://")?;
        Ok(S3 {
            client: haystash_core::tls::http_client(),
            endpoint,
            host,
            bucket: bucket.into(),
            cred: Credentials {
                access_key: access_key.into(),
                secret_key: secret_key.into(),
                region: region.into(),
            },
            clock,
        })
    }

    async fn send(
        &self,
        method: reqwest::Method,
        key: &str,
        body: Vec<u8>,
        if_absent: bool,
    ) -> Result<reqwest::Response> {
        // Keys are made of letters, digits, `-`, `_` and `/` only, so the path needs no
        // escaping.
        let path = format!("/{}/{key}", self.bucket);
        let payload_hash = hex(&sha256(&body));
        let (date, datetime) = amz_date((self.clock)());
        let mut headers = vec![
            ("host", self.host.as_str()),
            ("x-amz-content-sha256", payload_hash.as_str()),
            ("x-amz-date", datetime.as_str()),
        ];
        if if_absent {
            // Signed, so nobody between the store and the bucket can drop the condition.
            headers.push(("if-none-match", "*"));
        }
        let authorization = authorization(
            &self.cred,
            method.as_str(),
            &path,
            &headers,
            &payload_hash,
            (&date, &datetime),
        );
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.endpoint))
            .header("authorization", authorization);
        for (k, v) in headers.iter().filter(|h| h.0 != "host") {
            req = req.header(*k, *v);
        }
        req.body(body).send().await.map_err(|e| e.to_string())
    }

    async fn fail(what: &str, r: reqwest::Response) -> String {
        let status = r.status();
        let text = r.text().await.unwrap_or_default();
        let text: String = text.chars().take(200).collect();
        format!("bucket {what}: {status} {text}")
    }

    /// `Ok(false)` only when `if_absent` and the object exists.
    pub async fn put(&self, key: &str, bytes: Vec<u8>, if_absent: bool) -> Result<bool> {
        // 409 means another conditional write on the same key was in flight: ask again.
        for _ in 0..5 {
            let r = self
                .send(reqwest::Method::PUT, key, bytes.clone(), if_absent)
                .await?;
            match r.status().as_u16() {
                200 | 201 | 204 => return Ok(true),
                412 if if_absent => return Ok(false),
                409 if if_absent => continue,
                _ => return Err(Self::fail("PUT", r).await),
            }
        }
        Err("bucket PUT: the conditional write kept conflicting".into())
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let r = self
            .send(reqwest::Method::GET, key, Vec::new(), false)
            .await?;
        match r.status().as_u16() {
            200 => Ok(Some(r.bytes().await.map_err(|e| e.to_string())?.to_vec())),
            404 => Ok(None),
            _ => Err(Self::fail("GET", r).await),
        }
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        let r = self
            .send(reqwest::Method::DELETE, key, Vec::new(), false)
            .await?;
        match r.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            _ => Err(Self::fail("DELETE", r).await),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example in Amazon's documentation of Signature Version 4 for S3
    /// ("GET Object", 24 May 2013, bucket `examplebucket`).
    #[test]
    fn signature_matches_amazons_published_example() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (date, datetime) = amz_date(1_369_353_600_000);
        assert_eq!(
            (date.as_str(), datetime.as_str()),
            ("20130524", "20130524T000000Z")
        );
        let cred = Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            region: "us-east-1".into(),
        };
        let auth = authorization(
            &cred,
            "GET",
            "/test.txt",
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", empty),
                ("x-amz-date", "20130524T000000Z"),
            ],
            empty,
            (&date, &datetime),
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(0).1, "19700101T000000Z");
        assert_eq!(amz_date(951_782_400_000).1, "20000229T000000Z");
        assert_eq!(amz_date(1_700_000_000_000).1, "20231114T221320Z");
    }
}
