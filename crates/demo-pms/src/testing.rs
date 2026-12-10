//! Helpers for end-to-end tests (this crate's and `haystash-devnet`'s): the platform in-process,
//! a property's first device without the web page, one booking with a marker in the guest
//! details. Plain library code (no test framework dependency).

use crate::frontdesk;
use crate::platform::{Platform, PlatformConfig};
use haystash_core::crypto::SigningKey;
use haystash_device::DeviceNode;
use haystash_relay::clock::Clock;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

/// A platform serving on a random 127.0.0.1 port; stops when dropped.
pub struct RunningPlatform {
    pub url: String,
    pub platform: Platform,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningPlatform {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start the platform backend in-process on a random 127.0.0.1 port, data in `dir`, with the
/// sample property `harbour-view`. Keeps serving until the handle is dropped.
pub async fn start_platform(
    dir: &Path,
    relays: Vec<String>,
    coordinator: &str,
    escrow: Option<String>,
    platform_id: &str,
    platform_key: SigningKey,
    clock: Arc<dyn Clock>,
) -> RunningPlatform {
    let cfg = PlatformConfig {
        data: dir.to_path_buf(),
        relays,
        coordinator: coordinator.to_string(),
        escrow,
        platform_id: platform_id.to_string(),
        platform_key,
        admin_token: None,
        enroll_token: None,
        // The devnet's escrow takes enrolments with the device crate's test token.
        escrow_enroll_token: Some(haystash_device::test_util::TEST_ENROLL_TOKEN.into()),
        clock,
    };
    let (platform, url, task) = Platform::serve(cfg, SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("start the demo platform");
    RunningPlatform {
        url,
        platform,
        task,
    }
}

/// What a front desk does at first start, without the web server: enrol with the platform as
/// the property's first device (create the space, list the platform's sender, register), with
/// the coordinator cold tier attached. Returns the device (not syncing in the background).
pub async fn enrol_first_device(
    platform_url: &str,
    property: &str,
    dir: &Path,
    clock: Arc<dyn Clock>,
) -> DeviceNode {
    let http = frontdesk::client();
    let (node, _cold) =
        frontdesk::create_first_device(&http, platform_url, property, dir, clock, 1_000)
            .await
            .expect("create the property's first device");
    frontdesk::register_space(&http, platform_url, property, node.space())
        .await
        .expect("register the space with the platform");
    node
}

/// The guest details of a test booking, with `marker` inside the name, email and notes.
pub fn guest(marker: &str) -> Value {
    json!({
        "name": format!("Ada Lovelace {marker}"),
        "email": format!("ada.{marker}@example.test"),
        "phone": "+44 20 7946 0000",
        "notes": format!("Late arrival, quiet room please ({marker})"),
    })
}

/// Book one night-range at the mock channel manager with `marker` inside the guest's name,
/// email and notes. Panics unless accepted. Returns the platform's JSON answer.
pub async fn book(platform_url: &str, property: &str, marker: &str) -> Value {
    let r = frontdesk::client()
        .post(format!(
            "{}/mock/channel/book",
            platform_url.trim_end_matches('/')
        ))
        .json(&json!({
            "property": property,
            "room_type": "double",
            "from": "2030-03-14",
            "to": "2030-03-16",
            "guest": guest(marker),
        }))
        .send()
        .await
        .expect("reach the platform");
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "booking refused: {status} {v}");
    v
}
