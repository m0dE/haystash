//! `haystash-device`: the member device on the command line. Thin over the library.
//!
//! ```text
//! haystash-device [--dir DIR] <command>
//!   init --relay URL [--relay URL]... --gate URL [--escrow URL] [--region R] [--cold-dir DIR]
//!        [--coordinator URL --platform URL]
//!   join --space ID --relay URL [--relay URL]... --gate URL [--escrow URL] [--cold-dir DIR]
//!        [--coordinator URL --platform URL]
//!   approve <request> <code>
//!   status
//!   put <collection> <id> <json>      get <collection> <id>      list <collection>
//!   sync
//!   serve [--port P]                  (local API on 127.0.0.1 + sync loop)
//!   recovery-kit [--out FILE]
//!   recover --kit FILE --code CODE [--escrow] [--announce] [--cold-dir DIR] [--out FILE]
//!   export [--out FILE]
//!   gate [--listen ADDR] [--db FILE] [--escrow-delay-ms MS]   (development gate / escrow)
//! ```

use haystash_device::cold::{ColdStore, MemCold};
use haystash_device::recovery::{self, RecoveryKit, Via};
use haystash_device::{
    api, Clock, CoordinatorCold, DeviceError, DeviceNode, JoinRequest, Joining, NodeConfig, Result,
    SystemClock,
};
use haystash_space::SpaceId;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const USAGE: &str = "usage: haystash-device [--dir DIR] <command>
  init --relay URL [--relay URL]... --gate URL [--escrow URL] [--region R] [--cold-dir DIR]
       [--coordinator URL --platform URL]
  join --space ID --relay URL [--relay URL]... --gate URL [--escrow URL] [--cold-dir DIR]
       [--coordinator URL --platform URL]
  approve <request> <code>
  status
  put <collection> <id> <json>
  get <collection> <id>
  list <collection>
  sync
  serve [--port P]
  recovery-kit [--out FILE]
  recover --kit FILE --code CODE [--escrow] [--announce] [--cold-dir DIR] [--out FILE]
  export [--out FILE]
  gate [--listen ADDR] [--db FILE] [--escrow-delay-ms MS] [--enroll-token T] [--admin-token T]
       (a development gate or escrow; platforms mount GateService::router instead)
The data directory defaults to $HAYSTASH_DEVICE_DIR or ./haystash-device.
init and join also take --enroll-token T and --escrow-enroll-token T (gates take no enrolment
without one).
With --coordinator the cold tier is the coordinator's (pieces on storage nodes); the billing
grant comes from the platform backend named by --platform (its GrantDesk routes).";

/// Flags (`--name value`, repeatable) and positional arguments.
struct Args {
    flags: Vec<(String, String)>,
    switches: Vec<String>,
    pos: Vec<String>,
}

impl Args {
    fn parse(raw: Vec<String>) -> Args {
        const SWITCHES: [&str; 1] = ["--announce"];
        let mut a = Args {
            flags: vec![],
            switches: vec![],
            pos: vec![],
        };
        let mut it = raw.into_iter().peekable();
        while let Some(x) = it.next() {
            if SWITCHES.contains(&x.as_str()) {
                a.switches.push(x);
            } else if let Some(name) = x.strip_prefix("--") {
                // `--escrow` is a switch for `recover` and a flag for `init`/`join`.
                if name == "escrow" && it.peek().is_none_or(|n| n.starts_with("--")) {
                    a.switches.push(x);
                    continue;
                }
                let v = it.next().unwrap_or_default();
                a.flags.push((name.to_string(), v));
            } else {
                a.pos.push(x);
            }
        }
        a
    }
    fn get(&self, name: &str) -> Option<String> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
    fn all(&self, name: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
    fn has(&self, s: &str) -> bool {
        self.switches.iter().any(|x| x == s)
    }
    fn need(&self, name: &str) -> Result<String> {
        self.get(name)
            .ok_or_else(|| DeviceError::Invalid(format!("--{name} is required")))
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

fn cold_for(dir: Option<&Path>) -> Result<Option<Arc<dyn ColdStore>>> {
    Ok(match dir {
        Some(d) => Some(Arc::new(MemCold::in_dir(d)?)),
        None => None,
    })
}

/// The cold tier a configuration names: the coordinator's if set, else pieces in a directory.
/// The coordinator's needs the device key: call `attach` once the device is open.
type ColdPair = (Option<Arc<dyn ColdStore>>, Option<Arc<CoordinatorCold>>);

fn cold_of(cfg: &NodeConfig) -> Result<ColdPair> {
    if let Some(c) = CoordinatorCold::from_config(cfg, clock()) {
        let dynamic: Arc<dyn ColdStore> = c.clone();
        return Ok((Some(dynamic), Some(c)));
    }
    Ok((cold_for(cfg.cold_dir.as_deref())?, None))
}

fn attach(c: &Option<Arc<CoordinatorCold>>, n: &DeviceNode) -> Result<()> {
    if let Some(c) = c {
        c.attach(n)?;
    }
    Ok(())
}

fn config_from(a: &Args) -> Result<NodeConfig> {
    let relays = a.all("relay");
    if relays.is_empty() {
        return Err(DeviceError::Invalid("--relay is required".into()));
    }
    Ok(NodeConfig {
        relays,
        gate: a.need("gate")?,
        escrow: a.get("escrow"),
        region: a.get("region").unwrap_or_else(|| "eu".into()),
        cold_dir: a.get("cold-dir").map(PathBuf::from),
        coordinator: a.get("coordinator"),
        platform: a.get("platform"),
        enroll_token: a.get("enroll-token"),
        escrow_enroll_token: a.get("escrow-enroll-token"),
        ..NodeConfig::default()
    })
}

async fn open(dir: &Path) -> Result<DeviceNode> {
    let cfg = NodeConfig::load(dir)?;
    let (cold, coord) = cold_of(&cfg)?;
    let n = DeviceNode::open(dir, clock(), cold).await?;
    attach(&coord, &n)?;
    Ok(n)
}

fn print(v: &impl serde::Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| "?".into())
    );
}

fn write_out(out: Option<String>, v: &Value) -> Result<()> {
    let text = serde_json::to_string_pretty(v)?;
    match out {
        Some(p) => {
            // Plaintext export: readable by this user only.
            haystash_device::vault::write_private(Path::new(&p), text.as_bytes())?;
            eprintln!("written to {p}");
        }
        None => println!("{text}"),
    }
    Ok(())
}

async fn run(raw: Vec<String>) -> Result<()> {
    let a = Args::parse(raw);
    let dir = a
        .get("dir")
        .or_else(|| std::env::var("HAYSTASH_DEVICE_DIR").ok())
        .unwrap_or_else(|| "haystash-device".into());
    let dir = PathBuf::from(dir);
    let Some(cmd) = a.pos.first().cloned() else {
        println!("{USAGE}");
        return Ok(());
    };
    let p = |i: usize| -> Result<String> {
        a.pos
            .get(i)
            .cloned()
            .ok_or_else(|| DeviceError::Invalid(format!("missing argument\n{USAGE}")))
    };
    match cmd.as_str() {
        "init" => {
            let cfg = config_from(&a)?;
            let (cold, coord) = cold_of(&cfg)?;
            let n = DeviceNode::create(&dir, cfg, clock(), cold).await?;
            attach(&coord, &n)?;
            println!("space {}\ndevice {}", n.space(), n.device_id());
        }
        "join" => {
            let cfg = config_from(&a)?;
            let space = SpaceId(a.need("space")?);
            let (cold, coord) = cold_of(&cfg)?;
            let j = if dir.join(haystash_device::vault::IDENTITY_FILE).exists() {
                Joining::resume(&dir, clock()).await?
            } else {
                Joining::start(&dir, cfg, &space, clock()).await?
            };
            println!(
                "Approval code (compare it on the approving device):\n  {}",
                j.approval_code()
            );
            println!(
                "Join request (give it to the approving device):\n  {}",
                j.request().to_text()
            );
            eprintln!("waiting for approval...");
            loop {
                if j.is_approved().await.unwrap_or(false) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
            let n = j.finish(cold).await?;
            attach(&coord, &n)?;
            println!("joined: space {} device {}", n.space(), n.device_id());
        }
        "approve" => {
            let n = open(&dir).await?;
            n.sync().await?;
            let req = JoinRequest::from_text(&p(1)?)?;
            let id = n.approve(&req, &p(2)?).await?;
            println!("approved {id}");
        }
        "status" => {
            let n = open(&dir).await?;
            let _ = n.sync().await;
            print(&n.status());
        }
        "put" => {
            let n = open(&dir).await?;
            let v: Value = serde_json::from_str(&p(3)?)?;
            let fields = v
                .as_object()
                .cloned()
                .ok_or_else(|| DeviceError::Invalid("fields must be a JSON object".into()))?;
            let c = n.put(&p(1)?, &p(2)?, fields)?;
            let _ = n.sync().await;
            println!("{}", c.to_b64());
        }
        "get" => {
            let n = open(&dir).await?;
            let _ = n.sync().await;
            match n.get(&p(1)?, &p(2)?) {
                Some(f) => print(&f),
                None => return Err(DeviceError::NotFound("no such record".into())),
            }
        }
        "list" => {
            let n = open(&dir).await?;
            let _ = n.sync().await;
            let recs: serde_json::Map<String, Value> = n
                .list(&p(1)?, None)
                .into_iter()
                .map(|(id, f)| (id, Value::Object(f)))
                .collect();
            print(&recs);
        }
        "sync" => {
            let n = open(&dir).await?;
            let r = n.sync().await?;
            println!(
                "relays ok {} failed {}; {} new changes, {} new deliveries, {} pushed",
                r.relays_ok, r.relays_failed, r.new_changes, r.new_deliveries, r.pushed
            );
        }
        "serve" => {
            let n = open(&dir).await?;
            let port: u16 = a.get("port").and_then(|x| x.parse().ok()).unwrap_or(7420);
            let (addr, task) = api::serve(n.clone(), ([127, 0, 0, 1], port).into()).await?;
            let sync = n.spawn_sync();
            println!(
                "local API on http://{addr} (token in {})",
                dir.join(api::TOKEN_FILE).display()
            );
            tokio::select! {
                _ = task => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            n.shutdown();
            let _ = sync.await;
        }
        "recovery-kit" => {
            let n = open(&dir).await?;
            let k = n.create_recovery_kit().await?;
            let out = a
                .get("out")
                .unwrap_or_else(|| "haystash-recovery-kit.json".into());
            std::fs::write(&out, k.kit.to_text())?;
            println!(
                "Recovery code (print it; keep it apart from the kit file):\n  {}",
                k.code
            );
            println!("Kit file: {out} (fingerprint {})", k.kit.fingerprint());
        }
        "recover" => {
            let kit = RecoveryKit::from_text(&std::fs::read_to_string(a.need("kit")?)?)?;
            let code = a.need("code")?;
            let via = if a.has("--escrow") {
                Via::Escrow
            } else {
                Via::Gate
            };
            if a.has("--announce") {
                let at = recovery::announce(&kit, &code, clock().as_ref()).await?;
                println!("recovery announced; the escrow releases at {at} ms (unix)");
                return Ok(());
            }
            let cold_dir = a.get("cold-dir").ok_or_else(|| {
                DeviceError::Invalid("--cold-dir is required (the cold tier)".into())
            })?;
            let cold = MemCold::in_dir(Path::new(&cold_dir))?;
            let r = recovery::recover(&kit, &code, via, clock().as_ref(), &cold).await?;
            eprintln!(
                "recovered {} changes from {} segments, {} epochs",
                r.changes,
                r.segments,
                r.keyring.epochs().count()
            );
            write_out(a.get("out"), &r.export(clock().now_ms()))?;
        }
        "gate" => {
            // A gate (or, with --escrow-delay-ms, a recovery escrow) for local development. In
            // production the platform mounts `GateService::router` in its own backend.
            let listen = a.get("listen").unwrap_or_else(|| "127.0.0.1:7430".into());
            let mode = match a.get("escrow-delay-ms") {
                Some(ms) => haystash_device::Mode::Escrow {
                    delay_ms: ms
                        .parse()
                        .map_err(|_| DeviceError::Invalid("--escrow-delay-ms".into()))?,
                },
                None => haystash_device::Mode::Gate,
            };
            let db = a.get("db").map(PathBuf::from);
            let svc = haystash_device::GateService::new(mode, clock(), db.as_deref())?
                .with_tokens(a.get("enroll-token"), a.get("admin-token"));
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            println!("gate ({mode:?}) on http://{}", listener.local_addr()?);
            axum::serve(listener, svc.router()).await?;
        }
        "export" => {
            let n = open(&dir).await?;
            let _ = n.sync().await;
            write_out(a.get("out"), &n.export())?;
        }
        _ => {
            println!("{USAGE}");
            return Err(DeviceError::Invalid(format!("unknown command {cmd}")));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    if let Err(e) = run(std::env::args().skip(1).collect()).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
