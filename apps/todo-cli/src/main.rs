//! `haystash-todo`: the todo example as a native app. Same Rust SDK and the same vault format as the
//! browser app (`apps/todo`), so one code opens the same list in a terminal and in a browser.
//!
//! ```text
//! haystash-todo --network https://app.example new          # start a list, prints its code
//! haystash-todo --network https://app.example --code CODE   # (or HAYSTASH_TODO_CODE) then one of:
//!     list | add <title> | done <n> | undo <n> | rm <n> | watch
//! ```
//!
//! `--network` is an app server (its `/api/config` serves the registry) or a registry JSON
//! file. State is kept locally (ciphertext and the unsent outbox only), so adding works offline.

use haystash_core::{custody::RecoveryCode, DocChange};
use haystash_sdk::{transport::native::Native, Network, Vault};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

const LIST: &str = "todos";

fn usage() -> ! {
    eprintln!(
        "usage: haystash-todo --network <app URL | registry.json> [--code <vault code>] <command>\n\
         commands: new | list | add <title> | done <n> | undo <n> | rm <n> | watch\n\
         The code can also come from HAYSTASH_TODO_CODE."
    );
    std::process::exit(2)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("haystash-todo: {msg}");
    std::process::exit(1)
}

async fn registry(network: &str) -> Value {
    if network.starts_with("http://") || network.starts_with("https://") {
        let url = format!("{}/api/config", network.trim_end_matches('/'));
        let cfg: Value = haystash_sdk::tls::http_client()
            .get(&url)
            .send()
            .await
            .unwrap_or_else(|e| fail(format!("can't reach {url}: {e}")))
            .json()
            .await
            .unwrap_or_else(|e| fail(format!("{url} didn't return a config: {e}")));
        let reg = cfg["registry"].clone();
        if reg["nodes"].as_array().is_some_and(|n| {
            n.iter()
                .any(|n| n["url"].as_str().is_some_and(|u| u.starts_with('/')))
        }) {
            fail("that app server proxies a local devnet; point --network at a hosted network or a registry file");
        }
        reg
    } else {
        let text =
            std::fs::read_to_string(network).unwrap_or_else(|e| fail(format!("{network}: {e}")));
        serde_json::from_str(&text).unwrap_or_else(|e| fail(format!("{network}: {e}")))
    }
}

/// Where this device keeps the list's encrypted state between runs.
fn state_path(code: &str) -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("haystash-todo");
    let _ = std::fs::create_dir_all(&dir);
    // Named by a hash of the code, never the code itself.
    let tag = haystash_core::encoding::b64(
        &haystash_core::crypto::sha256(format!("haystash-todo|{code}").as_bytes())[..12],
    );
    dir.join(format!("{tag}.json"))
}

fn items(v: &mut Vault) -> Vec<serde_json::Map<String, Value>> {
    let mut list = v.stream(LIST).store.list("items");
    list.sort_by_key(|t| t.get("at").and_then(Value::as_i64).unwrap_or(0));
    list
}

fn print(v: &mut Vault) {
    let list = items(v);
    if list.is_empty() {
        println!("  (empty) Add one with: haystash-todo add <title>");
    }
    for (i, t) in list.iter().enumerate() {
        let done = t.get("done").and_then(Value::as_bool).unwrap_or(false);
        println!(
            "  {:>2}. [{}] {}",
            i + 1,
            if done { "x" } else { " " },
            t.get("title").and_then(Value::as_str).unwrap_or("")
        );
    }
}

async fn sync(v: &mut Vault, path: &PathBuf) -> String {
    let (push, pull) = v.sync(LIST).await;
    if let Err(e) = std::fs::write(path, v.export(LIST)) {
        eprintln!("haystash-todo: couldn't save local state: {e}");
    }
    match (push.still_pending, pull.nodes_ok.max(push.nodes_ok)) {
        (_, 0) => "offline: changes are saved on this device and sync next time".into(),
        (0, n) => format!("synced with {n} node{}", if n == 1 { "" } else { "s" }),
        (p, _) => format!("{p} change(s) still waiting for the network"),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let network = flag("--network").unwrap_or_else(|| usage());
    let mut rest: Vec<&str> = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--network" || a == "--code" {
            it.next();
        } else {
            rest.push(a);
        }
    }
    let Some((&cmd, params)) = rest.split_first() else {
        usage()
    };
    let net = Network::from_registry(
        &registry(&network).await,
        Native::new(Duration::from_secs(10)),
    )
    .unwrap_or_else(|e| fail(format!("bad registry: {e}")));

    if cmd == "new" {
        let v = Vault::create(net);
        println!(
            "New list. Its code (anyone with it can read and edit the list):\n\n  {}\n",
            v.code()
        );
        println!("Open it in the browser todo app, or here with: haystash-todo --network {network} --code {} list", v.code());
        return;
    }
    let code = flag("--code")
        .or_else(|| std::env::var("HAYSTASH_TODO_CODE").ok())
        .unwrap_or_else(|| usage());
    RecoveryCode::parse(&code).unwrap_or_else(|_| fail("that isn't a valid list code"));
    let mut v = Vault::open(net, &code).unwrap_or_else(|e| fail(e));
    let path = state_path(&v.code());
    if let Ok(saved) = std::fs::read_to_string(&path) {
        let _ = v.import(LIST, &saved);
    }
    let pick = |v: &mut Vault, n: Option<&&str>| -> String {
        let list = items(v);
        let i: usize = n
            .and_then(|n| n.parse().ok())
            .filter(|i| (1..=list.len()).contains(i))
            .unwrap_or_else(|| fail(format!("pick an item number from 1 to {}", list.len())));
        list[i - 1]["id"].as_str().unwrap().to_string()
    };
    let change = match cmd {
        "list" | "watch" => None,
        "add" if !params.is_empty() => {
            let id = haystash_core::encoding::b64(&haystash_core::crypto::random::<12>());
            Some(DocChange::set(
                "items",
                &id,
                [
                    ("title".into(), json!(params.join(" "))),
                    ("done".into(), json!(false)),
                    ("at".into(), json!(haystash_core::hlc::now_ms())),
                ],
            ))
        }
        "done" | "undo" => {
            sync(&mut v, &path).await;
            let id = pick(&mut v, params.first());
            Some(DocChange::set(
                "items",
                &id,
                [("done".into(), json!(cmd == "done"))],
            ))
        }
        "rm" => {
            sync(&mut v, &path).await;
            let id = pick(&mut v, params.first());
            Some(DocChange::delete("items", &id))
        }
        _ => usage(),
    };
    if let Some(c) = change {
        v.write(LIST, vec![c]).unwrap_or_else(|e| fail(e));
    }
    let status = sync(&mut v, &path).await;
    print(&mut v);
    println!("  ({status})");
    if cmd == "watch" {
        println!("  Watching for changes from other devices. Ctrl-C to stop.");
        let mut last = serde_json::to_string(&items(&mut v)).unwrap();
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let status = sync(&mut v, &path).await;
            let now = serde_json::to_string(&items(&mut v)).unwrap();
            if now != last {
                println!("\n  changed at {}:", chrono_now());
                print(&mut v);
                println!("  ({status})");
                last = now;
            }
        }
    }
}

fn chrono_now() -> String {
    let s = haystash_core::hlc::now_ms() / 1000 % 86400;
    format!("{:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}
