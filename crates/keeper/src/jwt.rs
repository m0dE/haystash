//! Id tokens (JWS compact form), parsed here: no JWT crate. Only RS256 and ES256; the algorithm
//! is the one the issuer's published key (`kty`, and `alg` if present) is for, and the token's
//! header must name that same one. `none`, HS*, and every other algorithm are refused. Keys or
//! key locations carried in the token (`jwk`, `jku`, `x5u`, `x5c`) are never used.
//!
//! Every refusal carries a fixed reason for debug logs; none carries any part of the token.

use haystash_core::encoding::unb64;
use ring::signature::{RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;

/// The longest id token accepted, in bytes.
pub const MAX_TOKEN: usize = 8 * 1024;

pub type Refused = &'static str;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Rs256,
    Es256,
}

/// An issuer's published key, checked when it was fetched.
#[derive(Clone)]
pub enum PublicKey {
    /// Modulus and exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// Uncompressed P-256 point: `04 || x || y`.
    Ec { point: Vec<u8> },
}

impl PublicKey {
    pub fn alg(&self) -> Alg {
        match self {
            PublicKey::Rsa { .. } => Alg::Rs256,
            PublicKey::Ec { .. } => Alg::Es256,
        }
    }
}

/// One JWK from an issuer's JWKS.
#[derive(Deserialize)]
pub struct Jwk {
    pub kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Jwk {
    /// The key, if it is a signing key this service can use: RSA (2048 to 8192 bits) for RS256,
    /// or EC P-256 for ES256. An `alg` that names anything else makes the key unusable.
    pub fn public_key(&self) -> Option<PublicKey> {
        if self.use_.as_deref().is_some_and(|u| u != "sig") {
            return None;
        }
        let b = |v: &Option<String>| v.as_deref().and_then(|s| unb64(s).ok());
        match (self.kty.as_str(), self.alg.as_deref()) {
            ("RSA", None | Some("RS256")) => {
                let n = strip_zeros(b(&self.n)?);
                let e = strip_zeros(b(&self.e)?);
                if !(256..=1024).contains(&n.len()) || e.is_empty() || e.len() > 4 {
                    return None;
                }
                Some(PublicKey::Rsa { n, e })
            }
            ("EC", None | Some("ES256")) if self.crv.as_deref() == Some("P-256") => {
                let (x, y) = (b(&self.x)?, b(&self.y)?);
                if x.len() != 32 || y.len() != 32 {
                    return None;
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Some(PublicKey::Ec { point })
            }
            _ => None,
        }
    }
}

fn strip_zeros(mut v: Vec<u8>) -> Vec<u8> {
    let lead = v.iter().take_while(|&&b| b == 0).count();
    v.drain(..lead);
    v
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    /// Extensions the issuer says must be understood: none are, so any is refused.
    crit: Option<serde_json::Value>,
}

/// `aud`: one value or a list.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Aud {
    One(String),
    Many(Vec<String>),
}

impl Aud {
    pub fn contains(&self, a: &str) -> bool {
        match self {
            Aud::One(s) => s == a,
            Aud::Many(v) => v.iter().any(|s| s == a),
        }
    }
}

/// The claims this service reads. A claim of the wrong JSON type, or a claim given twice,
/// refuses the token.
#[derive(Deserialize)]
pub struct Claims {
    pub iss: Option<String>,
    pub aud: Option<Aud>,
    pub sub: Option<String>,
    pub nonce: Option<String>,
    pub exp: Option<f64>,
    pub iat: Option<f64>,
    pub nbf: Option<f64>,
}

/// A token split and decoded, its signature not yet checked.
pub struct Token<'a> {
    pub alg: Alg,
    pub kid: String,
    pub claims: Claims,
    signing_input: &'a [u8],
    signature: Vec<u8>,
}

pub fn parse(token: &str) -> Result<Token<'_>, Refused> {
    if token.len() > MAX_TOKEN {
        return Err("token too long");
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not three parts");
    };
    let header: Header = unb64(h)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("bad header")?;
    let alg = match header.alg.as_str() {
        "RS256" => Alg::Rs256,
        "ES256" => Alg::Es256,
        _ => return Err("algorithm not allowed"),
    };
    if header.crit.is_some() {
        return Err("critical header extension");
    }
    let kid = header.kid.ok_or("no kid")?;
    let claims: Claims = unb64(p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("bad claims")?;
    let signature = unb64(s).map_err(|_| "bad signature encoding")?;
    if signature.is_empty() {
        return Err("no signature");
    }
    Ok(Token {
        alg,
        kid,
        claims,
        signing_input: &token.as_bytes()[..h.len() + 1 + p.len()],
        signature,
    })
}

impl Token<'_> {
    /// The signature, checked with `key` under the algorithm `key` is for; the header's `alg`
    /// must name that same algorithm.
    pub fn verify(&self, key: &PublicKey) -> Result<(), Refused> {
        if self.alg != key.alg() {
            return Err("header alg does not match the key");
        }
        let ok = match key {
            PublicKey::Rsa { n, e } => RsaPublicKeyComponents { n, e }
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    self.signing_input,
                    &self.signature,
                )
                .is_ok(),
            PublicKey::Ec { point } => {
                UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(self.signing_input, &self.signature)
                    .is_ok()
            }
        };
        ok.then_some(()).ok_or("bad signature")
    }
}
