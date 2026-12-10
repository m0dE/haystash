//! The command line, run as a real process against an in-process relay, gate and escrow. The
//! binary uses the machine's clock, so the test relay's manual clock is set to the real time.

use haystash_device::test_util::TestNet;
use haystash_device::{Clock, SystemClock};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_haystash-device");

fn run(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("run binary");
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_init_put_join_approve_get_kit_export() {
    let net = TestNet::start().await;
    net.clock.set(SystemClock.now_ms());
    let relay = net.relays[0].url.clone();
    let (a, b) = (net.dir("a"), net.dir("b"));
    let cold = net.dir("cold");
    let common = [
        "--relay",
        &relay,
        "--gate",
        &net.gate.url,
        "--escrow",
        &net.escrow.url,
        "--cold-dir",
        cold.to_str().unwrap(),
        "--enroll-token",
        haystash_device::test_util::TEST_ENROLL_TOKEN,
        "--escrow-enroll-token",
        haystash_device::test_util::TEST_ENROLL_TOKEN,
    ];
    let mut init = vec!["init"];
    init.extend(common);
    let out = tokio::task::block_in_place(|| run(&a, &init));
    let space = out
        .lines()
        .find_map(|l| l.strip_prefix("space "))
        .unwrap()
        .to_string();
    tokio::task::block_in_place(|| run(&a, &["put", "rooms", "101", r#"{"name":"Sea"}"#]));

    // b joins: it prints its code and request, then waits for approval.
    let mut child = Command::new(BIN)
        .arg("--dir")
        .arg(&b)
        .args(["join", "--space", &space])
        .args(common)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || lines.next().unwrap().unwrap();
    let (_, code, _, req) = (next(), next(), next(), next());
    tokio::task::block_in_place(|| run(&a, &["approve", req.trim(), code.trim()]));
    let joined = next();
    assert!(joined.starts_with("joined"), "{joined}");
    assert!(child.wait().unwrap().success());

    let got: Value = serde_json::from_str(&tokio::task::block_in_place(|| {
        run(&b, &["get", "rooms", "101"])
    }))
    .unwrap();
    assert_eq!(got["name"], "Sea");
    let status: Value =
        serde_json::from_str(&tokio::task::block_in_place(|| run(&b, &["status"]))).unwrap();
    assert_eq!(status["members"]["devices"].as_array().unwrap().len(), 2);
    let list: Value =
        serde_json::from_str(&tokio::task::block_in_place(|| run(&a, &["list", "rooms"]))).unwrap();
    assert_eq!(list["101"]["name"], "Sea");

    // Recovery kit, a segment for the cold tier, and recover from it.
    let kit = net.dir("kit.json");
    let out =
        tokio::task::block_in_place(|| run(&a, &["recovery-kit", "--out", kit.to_str().unwrap()]));
    let code = out.lines().nth(1).unwrap().trim().to_string();
    tokio::task::block_in_place(|| run(&a, &["put", "rooms", "102", r#"{"name":"Garden"}"#]));
    // Close a segment through the library on the same directory (the CLI has no command for it).
    let cold_store = std::sync::Arc::new(haystash_device::MemCold::in_dir(&cold).unwrap());
    let n = haystash_device::DeviceNode::open(&a, net.clock(), Some(cold_store))
        .await
        .unwrap();
    n.close_segment().await.unwrap().unwrap();
    drop(n);
    let out = tokio::task::block_in_place(|| {
        run(
            &a,
            &[
                "recover",
                "--kit",
                kit.to_str().unwrap(),
                "--code",
                &code,
                "--cold-dir",
                cold.to_str().unwrap(),
            ],
        )
    });
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["collections"]["rooms"]["102"]["name"], "Garden");
    let exp: Value =
        serde_json::from_str(&tokio::task::block_in_place(|| run(&b, &["export"]))).unwrap();
    assert_eq!(exp["collections"]["rooms"]["101"]["name"], "Sea");
}
