#![cfg(target_arch = "wasm32")]
//! Browser bindings for `haystash-sdk`. JavaScript supplies `fetch` and a timer; everything else —
//! keys, encryption, custody, sharing, rotation, key transparency — is the same Rust code the
//! native SDK runs. Secrets never cross into JavaScript (only a device's own factors, which the
//! app stores encrypted under a non-extractable WebCrypto key).

use futures::lock::Mutex;
use futures::FutureExt;
use haystash_core::{DocChange, Replica};
use haystash_sdk::transport::{Fut, Response, Transport};
use haystash_sdk::{DeviceCreds, Escaped, Network, Pending, Platform, Session, SignIn};
use js_sys::{Function, Promise, Reflect, Uint8Array};
use serde_json::{json, Value};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, JsFuture};

#[wasm_bindgen(start)]
pub fn start() {
    haystash_core::hlc::TIME_SOURCE.with(|t| {
        let _ = t.set(|| js_sys::Date::now() as u64);
    });
}

struct JsTransport {
    fetch: Function,
    sleep: Function,
}

impl Transport for JsTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>> {
        let body = body
            .map(|b| JsValue::from(Uint8Array::from(&b[..])))
            .unwrap_or(JsValue::NULL);
        let h = JsValue::from_str(
            &serde_json::to_string(
                &headers
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .unwrap(),
        );
        let args = js_sys::Array::of4(&method.into(), &url.into(), &h, &body);
        let call = self.fetch.apply(&JsValue::NULL, &args);
        async move {
            let v = JsFuture::from(Promise::from(call.map_err(|e| format!("{e:?}"))?))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let status = Reflect::get(&v, &"status".into())
                .ok()
                .and_then(|s| s.as_f64())
                .unwrap_or(0.0) as u16;
            let body = Reflect::get(&v, &"body".into())
                .map(|b| Uint8Array::new(&b).to_vec())
                .unwrap_or_default();
            Ok(Response { status, body })
        }
        .boxed_local()
    }
    fn sleep(&self, ms: u64) -> Fut<()> {
        let p = self
            .sleep
            .call1(&JsValue::NULL, &JsValue::from_f64(ms as f64));
        async move {
            if let Ok(p) = p {
                let _ = JsFuture::from(Promise::from(p)).await;
            }
        }
        .boxed_local()
    }
    fn now(&self) -> u64 {
        js_sys::Date::now() as u64
    }
}

struct Inner {
    platform: Platform,
    net: Network,
    session: Option<Session>,
    pending: Option<(Pending, String, String, String)>,
}

fn err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from(js_sys::Error::new(&e.to_string()))
}

fn ok(v: Value) -> Result<JsValue, JsValue> {
    Ok(JsValue::from_str(&v.to_string()))
}

fn session(i: &mut Inner) -> Result<&mut Session, JsValue> {
    i.session.as_mut().ok_or_else(|| err("not signed in"))
}

fn creds_json(s: &Session) -> Value {
    serde_json::to_value(&s.creds).unwrap()
}

/// The whole client protocol for the browser. Every method returns a Promise of a JSON string.
#[wasm_bindgen]
pub struct Client {
    inner: Rc<Mutex<Inner>>,
}

macro_rules! run {
    ($self:ident, |$i:ident| $body:expr) => {{
        let inner = $self.inner.clone();
        future_to_promise(async move {
            let mut guard = inner.lock().await;
            let $i: &mut Inner = &mut guard;
            $body
        })
    }};
}

#[wasm_bindgen]
impl Client {
    /// `registry`: `{ nodes: [{url, key}], replicas, epoch_seed }` from the platform config.
    #[wasm_bindgen(constructor)]
    pub fn new(
        base: &str,
        registry: &str,
        fetch: Function,
        sleep: Function,
    ) -> Result<Client, JsValue> {
        let http: haystash_sdk::Http = Rc::new(JsTransport { fetch, sleep });
        let reg: Value = serde_json::from_str(registry).map_err(err)?;
        let net = Network::from_registry(&reg, http.clone()).map_err(err)?;
        Ok(Client {
            inner: Rc::new(Mutex::new(Inner {
                platform: Platform::new(base, http),
                net,
                session: None,
                pending: None,
            })),
        })
    }

    pub fn signup(&self, email: String, name: String, password: String, device: String) -> Promise {
        run!(self, |i| {
            let (s, code) = Session::signup(&i.platform, &i.net, &email, &name, &password, &device)
                .await
                .map_err(err)?;
            let out = json!({ "creds": creds_json(&s), "recovery_code": code.display(), "user": s.user_id });
            i.session = Some(s);
            ok(out)
        })
    }

    /// `creds`: the stored device credentials for this account, or "" if none.
    #[wasm_bindgen(js_name = signIn)]
    pub fn sign_in(&self, email: String, password: String, creds: String) -> Promise {
        run!(self, |i| {
            let creds: Option<DeviceCreds> = serde_json::from_str(&creds).ok();
            match Session::sign_in(&i.platform, &i.net, &email, &password, creds)
                .await
                .map_err(|e| err(&e))?
            {
                SignIn::Unlocked(s) => {
                    let out =
                        json!({ "status": "unlocked", "creds": creds_json(&s), "user": s.user_id });
                    i.session = Some(*s);
                    ok(out)
                }
                SignIn::NeedsDevice { user_id, session } => {
                    i.pending = Some((
                        Pending::placeholder(),
                        user_id.clone(),
                        session,
                        email.trim().to_lowercase(),
                    ));
                    ok(json!({ "status": "needs_device", "user": user_id }))
                }
            }
        })
    }

    pub fn recover(&self, code: String, device: String) -> Promise {
        run!(self, |i| {
            let (_, user, token, email) = i.pending.as_ref().ok_or_else(|| err("sign in first"))?;
            let s = Session::recover(&i.platform, &i.net, email, user, token, &code, &device)
                .await
                .map_err(err)?;
            let out = json!({ "creds": creds_json(&s), "user": s.user_id });
            i.session = Some(s);
            ok(out)
        })
    }

    #[wasm_bindgen(js_name = requestApproval)]
    pub fn request_approval(&self, device: String) -> Promise {
        run!(self, |i| {
            let (user, token, email) = i
                .pending
                .as_ref()
                .map(|p| (p.1.clone(), p.2.clone(), p.3.clone()))
                .ok_or_else(|| err("sign in first"))?;
            let p = Session::request_approval(&i.platform, &token, &device)
                .await
                .map_err(err)?;
            let out = json!({ "id": p.id, "code": p.code });
            i.pending = Some((p, user, token, email));
            ok(out)
        })
    }

    #[wasm_bindgen(js_name = pollApproval)]
    pub fn poll_approval(&self, device: String) -> Promise {
        run!(self, |i| {
            let (p, user, token, email) = i
                .pending
                .as_ref()
                .ok_or_else(|| err("no approval in progress"))?;
            match Session::complete_approval(&i.platform, &i.net, email, user, token, p, &device)
                .await
                .map_err(err)?
            {
                Some(s) => {
                    let out = json!({ "creds": creds_json(&s), "user": s.user_id });
                    i.session = Some(s);
                    ok(out)
                }
                None => ok(Value::Null),
            }
        })
    }

    #[wasm_bindgen(js_name = approveDevice)]
    pub fn approve_device(&self, pending: String, code: String) -> Promise {
        run!(self, |i| {
            session(i)?
                .approve_device(&pending, &code)
                .await
                .map_err(err)?;
            ok(json!(true))
        })
    }

    /// Platform session token (for the app's own API calls about membership metadata).
    pub fn token(&self) -> Promise {
        run!(self, |i| ok(json!(i
            .session
            .as_ref()
            .map(|s| s.session.clone())
            .or_else(|| i.pending.as_ref().map(|p| p.2.clone())))))
    }

    pub fn me(&self) -> Promise {
        run!(self, |i| {
            let s = session(i)?;
            ok(
                json!({ "id": s.user_id, "email": s.email, "sign_key": s.sign_key_id(), "device": s.creds.device_id }),
            )
        })
    }

    pub fn receive(&self) -> Promise {
        run!(self, |i| ok(json!(session(i)?
            .receive()
            .await
            .map_err(err)?)))
    }

    pub fn spaces(&self) -> Promise {
        run!(self, |i| {
            ok(json!(session(i)?.spaces().into_iter().map(|(space, index, epoch, label)| json!({ "space": space, "index": index, "epoch": epoch, "label": label })).collect::<Vec<_>>()))
        })
    }

    #[wasm_bindgen(js_name = createSpace)]
    pub fn create_space(&self, name: String) -> Promise {
        run!(self, |i| ok(json!(session(i)?
            .create_space(&name)
            .await
            .map_err(err)?)))
    }

    #[wasm_bindgen(js_name = addMember)]
    pub fn add_member(&self, space: String, email: String, role: String) -> Promise {
        run!(self, |i| ok(session(i)?
            .add_member(&space, &email, &role)
            .await
            .map_err(err)?))
    }

    #[wasm_bindgen(js_name = removeMembers)]
    pub fn remove_members(&self, space: String, ids: String) -> Promise {
        run!(self, |i| {
            let ids: Vec<String> = serde_json::from_str(&ids).map_err(err)?;
            ok(json!(session(i)?
                .remove_members(&space, &ids)
                .await
                .map_err(err)?))
        })
    }

    #[wasm_bindgen(js_name = createChild)]
    pub fn create_child(&self, index: String, col: String, doc: String, fields: String) -> Promise {
        run!(self, |i| {
            let f = serde_json::from_str::<Value>(&fields)
                .map_err(err)?
                .as_object()
                .cloned()
                .unwrap_or_default();
            ok(json!(session(i)?
                .create_child(&index, &col, &doc, f)
                .await
                .map_err(err)?))
        })
    }

    /// Push my changes and pull everyone else's for a stream.
    pub fn sync(&self, stream: String) -> Promise {
        run!(self, |i| {
            let (p, q) = session(i)?.sync(&stream).await.map_err(err)?;
            ok(
                json!({ "durable": p.durable, "pending": p.still_pending, "nodes_ok": p.nodes_ok.max(q.nodes_ok), "applied": q.applied, "rejected": q.rejected }),
            )
        })
    }

    pub fn write(&self, stream: String, changes: String) -> Promise {
        run!(self, |i| {
            let c: Vec<DocChange> = serde_json::from_str(&changes).map_err(err)?;
            session(i)?.write(&stream, c).map_err(err)?;
            ok(json!(true))
        })
    }

    /// Documents of a collection; `_by` is the verified author key id, `_ver` the version.
    pub fn list(&self, stream: String, col: String) -> Promise {
        run!(self, |i| {
            let r = session(i)?.replica(&stream).map_err(err)?;
            ok(json!(list(r, &col)))
        })
    }

    #[wasm_bindgen(js_name = rotatedTo)]
    pub fn rotated_to(&self, stream: String) -> Promise {
        run!(self, |i| ok(json!(session(i)?
            .replica(&stream)
            .map_err(err)?
            .rotated_to
            .clone())))
    }

    #[wasm_bindgen(js_name = syncAll)]
    pub fn sync_all(&self) -> Promise {
        run!(self, |i| ok(json!(session(i)?.sync_all().await)))
    }

    /// Changes not yet acknowledged by a quorum, across every open stream.
    pub fn pending(&self) -> Promise {
        run!(self, |i| ok(json!(i
            .session
            .as_mut()
            .map(|s| s.pending_total())
            .unwrap_or(0))))
    }

    /// `"<stream>:<read claim>"` entries for the realtime subscription.
    #[wasm_bindgen(js_name = subscribeAuth)]
    pub fn subscribe_auth(&self, streams: String) -> Promise {
        run!(self, |i| {
            let ids: Vec<String> = serde_json::from_str(&streams).map_err(err)?;
            let s = session(i)?;
            ok(json!(ids
                .iter()
                .filter_map(|id| s.keys_for(id).map(|k| format!(
                    "{id}:{}",
                    k.read_auth("subscribe", js_sys::Date::now() as u64)
                )))
                .collect::<Vec<_>>()))
        })
    }

    /// What one node actually stores for a stream (the "what the servers see" view).
    #[wasm_bindgen(js_name = serverView)]
    pub fn server_view(&self, stream: String) -> Promise {
        run!(self, |i| {
            let net = i.net.clone();
            let keys = session(i)?
                .keys_for(&stream)
                .ok_or_else(|| err("no key for that stream"))?;
            let node = net.targets(&stream)[0];
            let url = format!("{}/v1/streams/{stream}/ops?tail=12", net.nodes[node].url);
            let r = net
                .http()
                .request(
                    "GET",
                    &url,
                    vec![(
                        "x-haystash-auth".into(),
                        keys.read_auth("read", js_sys::Date::now() as u64),
                    )],
                    None,
                )
                .await
                .map_err(err)?;
            ok(json!({ "node": node, "ops": r.json()["ops"] }))
        })
    }

    pub fn lookup(&self, email: String) -> Promise {
        run!(self, |i| ok(session(i)?
            .lookup(&email)
            .await
            .map_err(err)?))
    }

    pub fn grant(&self, service: String, stream: String, label: String, minutes: u32) -> Promise {
        run!(self, |i| ok(json!(session(i)?
            .grant(&service, &stream, &label, minutes as u64)
            .await
            .map_err(err)?)))
    }

    #[wasm_bindgen(js_name = accessLog)]
    pub fn access_log(&self) -> Promise {
        run!(self, |i| ok(json!(session(i)?
            .access_log()
            .await
            .map_err(err)?)))
    }

    /// Replace a lost or exposed recovery code (needs the account password). The new code is
    /// returned once, for the user to store; the old one stops working.
    #[wasm_bindgen(js_name = replaceRecoveryCode)]
    pub fn replace_recovery_code(&self, password: String) -> Promise {
        run!(self, |i| {
            let r = session(i)?
                .replace_recovery_code(&password)
                .await
                .map_err(err)?;
            ok(
                json!({ "recovery_code": r.code.display(), "old_escape_removed": r.old_escape_removed }),
            )
        })
    }

    /// No platform at all: recovery code + password, straight from the storage nodes.
    /// Returns every space with its cases and notes (read-only).
    pub fn escape(&self, email: String, password: String, code: String) -> Promise {
        run!(self, |i| {
            let mut e = Escaped::unlock(&i.net, &email, &password, &code)
                .await
                .map_err(err)?;
            let mut out = vec![];
            let spaces: Vec<_> = e
                .keyring()
                .into_iter()
                .filter(|k| k.kind == "space")
                .collect();
            for k in spaces {
                let Some(index) = e.open(&k.id).await else {
                    continue;
                };
                if index.rotated_to.is_some() {
                    continue;
                }
                let cases = list(index, "cases");
                let mut items = vec![];
                for c in cases {
                    let sid = c["stream"].as_str().unwrap_or("").to_string();
                    let notes = e
                        .open(&sid)
                        .await
                        .map(|r| list(r, "notes"))
                        .unwrap_or_default();
                    items.push(json!({ "case": c, "notes": notes }));
                }
                out.push(json!({ "label": k.label, "cases": items }));
            }
            ok(json!(out))
        })
    }
}

fn list(r: &Replica, col: &str) -> Vec<Value> {
    r.store
        .list(col)
        .into_iter()
        .map(|mut d| {
            let id = d
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            d.remove("secret");
            if let Some((ver, by)) = r.store.state(col, &id).and_then(|s| s.last_write()) {
                d.insert("_ver".into(), ver.into());
                d.insert("_by".into(), by.into());
            }
            Value::Object(d)
        })
        .collect()
}

// ---- Vault: local-first with no platform at all -----------------------------------------------

/// The simplest way to use Haystash from a browser: one code, any number of devices, no accounts.
#[wasm_bindgen]
pub struct Vault {
    inner: Rc<Mutex<haystash_sdk::Vault>>,
}

macro_rules! vault {
    ($self:ident, |$v:ident| $body:expr) => {{
        let inner = $self.inner.clone();
        future_to_promise(async move {
            let mut guard = inner.lock().await;
            let $v: &mut haystash_sdk::Vault = &mut guard;
            $body
        })
    }};
}

#[wasm_bindgen]
impl Vault {
    /// `code`: an existing vault code, or "" to create a new vault.
    #[wasm_bindgen(constructor)]
    pub fn new(
        registry: &str,
        code: &str,
        fetch: Function,
        sleep: Function,
    ) -> Result<Vault, JsValue> {
        let http: haystash_sdk::Http = Rc::new(JsTransport { fetch, sleep });
        let net = Network::from_registry(&serde_json::from_str(registry).map_err(err)?, http)
            .map_err(err)?;
        let v = if code.trim().is_empty() {
            haystash_sdk::Vault::create(net)
        } else {
            haystash_sdk::Vault::open(net, code).map_err(err)?
        };
        Ok(Vault {
            inner: Rc::new(Mutex::new(v)),
        })
    }
    pub fn code(&self) -> Promise {
        vault!(self, |v| ok(json!(v.code())))
    }
    pub fn write(&self, name: String, changes: String) -> Promise {
        vault!(self, |v| {
            v.write(&name, serde_json::from_str(&changes).map_err(err)?)
                .map_err(err)?;
            ok(json!(true))
        })
    }
    pub fn sync(&self, name: String) -> Promise {
        vault!(self, |v| {
            let (p, q) = v.sync(&name).await;
            ok(
                json!({ "durable": p.durable, "pending": p.still_pending, "applied": q.applied, "nodes_ok": p.nodes_ok.max(q.nodes_ok) }),
            )
        })
    }
    pub fn list(&self, name: String, col: String) -> Promise {
        vault!(self, |v| ok(json!(list(v.stream(&name), &col))))
    }
    pub fn pending(&self, name: String) -> Promise {
        vault!(self, |v| ok(json!(v.stream(&name).pending_count())))
    }
    /// Encrypted local state to persist on this device (ciphertext + outbox only).
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self, name: String) -> Promise {
        vault!(self, |v| ok(json!(v.export(&name))))
    }
    #[wasm_bindgen(js_name = importState)]
    pub fn import_state(&self, name: String, state: String) -> Promise {
        vault!(self, |v| {
            v.import(&name, &state).map_err(err)?;
            ok(json!(true))
        })
    }
    #[wasm_bindgen(js_name = streamId)]
    pub fn stream_id(&self, name: String) -> Promise {
        vault!(self, |v| ok(json!(v.stream(&name).id())))
    }
    /// Indices (into the registry) of the nodes that hold this stream.
    pub fn targets(&self, name: String) -> Promise {
        vault!(self, |v| {
            let net = v.net.clone();
            ok(json!(net.targets(v.stream(&name).id())))
        })
    }
    #[wasm_bindgen(js_name = subscribeAuth)]
    pub fn subscribe_auth(&self, name: String) -> Promise {
        vault!(self, |v| {
            let r = v.stream(&name);
            ok(json!([format!(
                "{}:{}",
                r.id(),
                r.keys.read_auth("subscribe", js_sys::Date::now() as u64)
            )]))
        })
    }
    /// What a storage node holds for this stream (ciphertext claims).
    #[wasm_bindgen(js_name = serverView)]
    pub fn server_view(&self, name: String) -> Promise {
        vault!(self, |v| {
            let net = v.net.clone();
            let r = v.stream(&name);
            let node = net.targets(r.id())[0];
            let url = format!("{}/v1/streams/{}/ops?tail=6", net.nodes[node].url, r.id());
            let res = net
                .http()
                .request(
                    "GET",
                    &url,
                    vec![(
                        "x-haystash-auth".into(),
                        r.keys.read_auth("read", js_sys::Date::now() as u64),
                    )],
                    None,
                )
                .await
                .map_err(err)?;
            ok(json!({ "node": node, "ops": res.json()["ops"] }))
        })
    }
}
