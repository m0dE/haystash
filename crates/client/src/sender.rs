//! A sender: seals new data to a customer's log and appends it. It reads nothing back.

use crate::http::Http;
use crate::{Error, Result};
use haystash_core::crypto::{key_id, SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_log::api::ReadReply;
use haystash_log::auth::{verify_receipt, ReceiptBody};
use haystash_log::entry::{entry_id, MAX_BODY};
use haystash_log::state::{LogState, Role};
use haystash_log::{keys, H32};

/// The store's signed word that it holds an entry at a position.
#[derive(Clone, Debug)]
pub struct Receipt {
    pub body: ReceiptBody,
    /// The signed claim, to keep as proof.
    pub claim: Claim,
}

pub struct Sender {
    http: Http,
    key: SigningKey,
    log: H32,
    /// The store's key, learned on first contact.
    store: Option<VerifyKey>,
    /// The control line as last seen: used to seal when the store cannot be reached.
    seen: Option<LogState>,
}

impl Sender {
    /// `log` is the customer's log id. It must come from the customer (or from the platform
    /// the sender already trusts): everything the sender checks is checked against it.
    pub fn new(store_url: &str, log: H32, key: SigningKey) -> Sender {
        Sender {
            http: Http::new(store_url),
            key,
            log,
            store: None,
            seen: None,
        }
    }

    pub fn id(&self) -> String {
        key_id(self.key.public())
    }

    async fn store(&mut self) -> Result<VerifyKey> {
        if self.store.is_none() {
            let info = self.http.info().await?;
            self.store = Some(VerifyKey::from_bytes(&info.key)?);
        }
        Ok(self.store.clone().expect("just set"))
    }

    /// The log's lists as the control line gives them, checked from the log id.
    async fn lists(&mut self) -> Result<LogState> {
        let store = self.store().await?.id();
        let path = format!("/v1/logs/{}/control", self.log);
        let reply: ReadReply = self.http.get(&self.key, &store, &path).await?;
        crate::device::tip_of(self.log, &reply.records)
    }

    /// Seal `plaintext` to the log's current public key. Asks the store for the current key
    /// first; if the store cannot be reached, uses the last key seen. The result can be kept
    /// and posted any time later: a sealed delivery never expires.
    pub async fn seal(&mut self, plaintext: &[u8]) -> Result<Claim> {
        if plaintext.len() > MAX_BODY {
            return Err(Error::Bad(format!(
                "a delivery holds at most {MAX_BODY} bytes"
            )));
        }
        match self.lists().await {
            // The control line only grows. One that does not continue the line this sender
            // has already checked is an older one, or another one: not the customer's.
            Ok(lists)
                if self
                    .seen
                    .as_ref()
                    .is_some_and(|old| !lists.control().starts_with(old.control())) =>
            {
                return Err(Error::Store(
                    "the control line is not a continuation of the one seen before".into(),
                ))
            }
            Ok(lists) => self.seen = Some(lists),
            Err(Error::Offline(e)) if self.seen.is_none() => return Err(Error::Offline(e)),
            Err(Error::Offline(_)) => {}
            Err(Error::Refused { code, .. }) if code == "forbidden" => return Err(Error::Removed),
            Err(e) => return Err(e),
        }
        let lists = self.seen.as_ref().expect("set above");
        let listed = lists
            .member(&self.id())
            .is_some_and(|m| !m.removed && matches!(m.role, Role::Sender { .. }));
        if !listed {
            return Err(Error::Removed);
        }
        let epoch = lists.epoch();
        let box_pub = lists.box_pub(epoch).expect("the current epoch has a key");
        Ok(keys::delivery(
            &self.key, &self.log, epoch, box_pub, plaintext,
        )?)
    }

    /// Append a sealed delivery. Safe to repeat: the same delivery gets the same position.
    pub async fn post(&mut self, sealed: &Claim) -> Result<Receipt> {
        let store = self.store().await?;
        let claim = match self.http.append(&self.log, sealed).await {
            Err(Error::Refused { code, .. }) if code == "removed" || code == "unknown-signer" => {
                return Err(Error::Removed)
            }
            other => other?,
        };
        let body = verify_receipt(&claim, &store)
            .map_err(|_| Error::Store("the receipt is not signed by the store".into()))?;
        if body.log != self.log || body.entry != entry_id(sealed)? {
            return Err(Error::Store("the receipt is for another entry".into()));
        }
        Ok(Receipt { body, claim })
    }

    /// [`seal`](Self::seal), then [`post`](Self::post).
    pub async fn deliver(&mut self, plaintext: &[u8]) -> Result<Receipt> {
        let sealed = self.seal(plaintext).await?;
        self.post(&sealed).await
    }
}
