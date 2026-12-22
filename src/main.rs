//! XiaomiHub Native — Single-binary compiled Xiaomi Central Hub, Cloud OT & BLE/Mesh 2.0 gateway.

pub mod ble;
pub mod bus;
pub mod certs;
pub mod cloud_ot;
pub mod config;
pub use mesh_core::crypto;
pub use protocols_core::http_client;
pub mod integrations;
pub mod mdns;
pub use protocols_core::mips_wire;
pub mod primary;
pub mod props;
pub mod secondary;
pub mod store;
pub mod supervisor;
pub use protocols_core::tls_psk;
pub mod util;

use anyhow::{bail, Result};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::metadata::LevelFilter;
use tracing_subscriber::layer::{Context, Filter, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

#[derive(Debug, PartialEq, Eq)]
enum Commands {
    Run {
        config: PathBuf,
        haos_options: Option<PathBuf>,
    },
    Check {
        config: PathBuf,
        haos_options: Option<PathBuf>,
    },
    ServiceUnit {
        platform: String,
        config: PathBuf,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run(Commands),
    Print(String),
}

const CLI_HELP: &str = "\
XiaomiHub Native Single-Binary Gateway

Usage: xiaomihub <COMMAND>

Commands:
  run           Run the supervised XiaomiHub native daemon
  check         Validate configuration file and print active feature switches
  service-unit  Generate a macOS launchd plist or Linux systemd service unit on stdout

Options:
  -h, --help     Print help
  -V, --version  Print version";

fn next_flag_val<'a, I: Iterator<Item = &'a str>>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut I,
) -> Result<&'a str> {
    if let Some(v) = inline {
        return Ok(v);
    }
    iter.next()
        .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
}

fn parse_cli<'a, I: IntoIterator<Item = &'a str>>(
    args: I,
    env_haos_options: Option<&str>,
) -> Result<CliAction> {
    let mut it = args.into_iter().skip(1);
    let Some(sub) = it.next() else {
        bail!("{CLI_HELP}");
    };
    match sub {
        "-h" | "--help" => return Ok(CliAction::Print(CLI_HELP.to_string())),
        "-V" | "--version" => {
            return Ok(CliAction::Print(format!(
                "xiaomihub {}",
                env!("CARGO_PKG_VERSION")
            )));
        }
        _ => {}
    }

    let mut config = PathBuf::from("config.local.toml");
    let mut haos_options = env_haos_options
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut platform = "macos".to_string();

    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(CliAction::Print(CLI_HELP.to_string()));
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg, None),
        };
        match (sub, flag) {
            ("run" | "check" | "service-unit", "--config") => {
                config = PathBuf::from(next_flag_val(flag, inline, &mut it)?);
            }
            ("run" | "check", "--haos-options") => {
                let v = next_flag_val(flag, inline, &mut it)?;
                haos_options = (!v.is_empty()).then(|| PathBuf::from(v));
            }
            ("service-unit", "--platform") => {
                platform = next_flag_val(flag, inline, &mut it)?.to_string();
            }
            _ => bail!("unknown or unsupported argument '{arg}' for '{sub}'"),
        }
    }

    let cmd = match sub {
        "run" => Commands::Run { config, haos_options },
        "check" => Commands::Check { config, haos_options },
        "service-unit" => Commands::ServiceUnit { platform, config },
        _ => bail!("unknown command '{sub}'\n\n{CLI_HELP}"),
    };
    Ok(CliAction::Run(cmd))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RustLogFilter {
    default_level: LevelFilter,
    targets: Vec<(String, LevelFilter)>,
}

impl RustLogFilter {
    fn from_env() -> Self {
        match std::env::var("RUST_LOG") {
            Ok(s) => Self::parse(&s),
            Err(_) => Self::parse("info"),
        }
    }

    fn parse(spec: &str) -> Self {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Self {
                default_level: LevelFilter::INFO,
                targets: Vec::new(),
            };
        }
        let mut default_level: Option<LevelFilter> = None;
        let mut targets: Vec<(String, LevelFilter)> = Vec::new();
        for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((tgt, lvl_s)) = part.split_once('=') {
                if let Some(lvl) = parse_level_filter(lvl_s) {
                    let norm = tgt.trim().replace('-', "_");
                    if !norm.is_empty() {
                        targets.push((norm, lvl));
                    }
                }
            } else if let Some(lvl) = parse_level_filter(part) {
                default_level = Some(lvl);
            }
        }
        targets.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        let fallback = if targets.is_empty() {
            LevelFilter::INFO
        } else {
            LevelFilter::ERROR
        };
        Self {
            default_level: default_level.unwrap_or(fallback),
            targets,
        }
    }

    fn effective_level(&self, target: &str) -> LevelFilter {
        for (pat, lvl) in &self.targets {
            if target == pat
                || (target.starts_with(pat.as_str())
                    && target.as_bytes().get(pat.len()..pat.len() + 2) == Some(b"::"))
            {
                return *lvl;
            }
        }
        self.default_level
    }

    fn allows(&self, target: &str, level: tracing::Level) -> bool {
        level <= self.effective_level(target)
    }

    fn max_level(&self) -> LevelFilter {
        self.targets
            .iter()
            .map(|(_, l)| *l)
            .fold(self.default_level, |acc, l| acc.max(l))
    }
}

impl<S> Filter<S> for RustLogFilter {
    fn enabled(&self, meta: &tracing::Metadata<'_>, _ctx: &Context<'_, S>) -> bool {
        self.allows(meta.target(), *meta.level())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.max_level())
    }
}

fn parse_level_filter(s: &str) -> Option<LevelFilter> {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::OFF),
        "error" => Some(LevelFilter::ERROR),
        "warn" | "warning" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(RustLogFilter::from_env()))
        .init();

    let raw_args: Vec<String> = std::env::args().collect();
    let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let env_haos = std::env::var("XH_HAOS_OPTIONS").ok();
    let cmd = match parse_cli(arg_refs, env_haos.as_deref()) {
        Ok(CliAction::Print(msg)) => {
            println!("{msg}");
            return Ok(());
        }
        Ok(CliAction::Run(cmd)) => cmd,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    match cmd {
        Commands::Check { config, haos_options } => {
            let mut cfg = if config.is_file() {
                config::NativeConfig::load(&config)?
            } else {
                config::NativeConfig::default()
            };
            if let Some(ref hp) = haos_options {
                cfg.apply_haos_options(hp)?;
                cfg.hydrate_from_legacy_dirs();
                cfg.validate()?;
            }
            println!(
                "config valid: did={:?} uid={:?} lan_ip={} features={:?}",
                cfg.identity.did,
                cfg.identity.uid,
                cfg.effective_lan_ip(),
                cfg.features
            );
            Ok(())
        }
        Commands::ServiceUnit { platform, config } => {
            let exe = std::env::current_exe()?.display().to_string();
            let cfg_abs = std::fs::canonicalize(&config).unwrap_or(config).display().to_string();
            if platform == "linux" {
                println!(
                    "[Unit]\nDescription=XiaomiHub Native Gateway\nAfter=network-online.target\n\n[Service]\nExecStart={exe} run --config {cfg_abs}\nRestart=always\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target"
                );
            } else {
                println!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>io.xiaomihub.native</string><key>ProgramArguments</key><array><string>{exe}</string><string>run</string><string>--config</string><string>{cfg_abs}</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>"
                );
            }
            Ok(())
        }
        Commands::Run { config, haos_options } => {
            let worker_threads = std::env::var("XH_WORKER_THREADS")
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(2);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(worker_threads)
                .max_blocking_threads(8)
                .thread_stack_size(512 * 1024)
                .enable_all()
                .build()?;
            rt.block_on(run_daemon(config, haos_options))
        }
    }
}

async fn run_daemon(config_path: PathBuf, haos_options: Option<PathBuf>) -> Result<()> {
    let mut loaded = if config_path.is_file() {
        config::NativeConfig::load(&config_path)?
    } else {
        if haos_options.is_none() {
            tracing::warn!(path = %config_path.display(), "config not found; using defaults");
        }
        config::NativeConfig::default()
    };
    if let Some(ref hp) = haos_options {
        loaded.apply_haos_options(hp)?;
    }
    loaded.hydrate_from_legacy_dirs();
    if loaded.ensure_admin_password()? {
        tracing::info!(
            path = %loaded.core.identity_dir.join("current/luci_password").display(),
            "generated random Web Console admin password on first boot (mode 0600)"
        );
    }
    if loaded.ensure_unihome_link_key()? {
        tracing::info!(
            path = %loaded.core.data_dir.join("local/unihome-link.json").display(),
            "generated random 32-byte UniHome Link shared key on first boot (mode 0600)"
        );
    }
    loaded.validate()?;
    if haos_options.is_some() && !config_path.is_file() {
        if let Some(parent) = config_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = loaded.save_atomic(&config_path);
    }

    let flags = loaded.features.clone();
    let cfg = Arc::new(RwLock::new(loaded.clone()));
    let bus = Arc::new(bus::MipsBus::new());
    let props = Arc::new(props::PropertyStore::new(
        loaded.core.data_dir.join("local/persist.json"),
        &[("ro.sys.model", loaded.identity.model.as_str())],
    ));
    let store = Arc::new(store::HubStore::open(&loaded.core.data_dir)?);
    let role_state = Arc::new(secondary::HubRoleState::new(secondary::ROLE_UNKNOWN));
    let peers = mdns::PeerDiscoveryStore::new();
    let link_hub = integrations::unihome_link::UniHomeLinkHub::new();
    let ble_stats = ble::BleStats::new();
    let mesh_cmd_bus = ble::mesh_proxy::MeshCommandBus::new();
    let ha_stats = integrations::ha_mqtt::HaMqttStats::new();
    let geek_state = integrations::geek_ui::GeekUiState::new(&loaded.core.data_dir);
    let qr_store = integrations::offline_qr::OfflineQrStore::new();

    link_hub.attach_mesh_bus(Arc::clone(&mesh_cmd_bus));
    link_hub.seed_from_store(&store, &role_state);

    let root_cancel = CancellationToken::new();
    let sup = Arc::new(supervisor::Supervisor::new(root_cancel.clone()));

    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let r = Arc::clone(&role_state);
        sup.register("cloud_ot", |f| f.cloud_ot, move |tok| {
            cloud_ot::run_cloud_ot(Arc::clone(&c), Arc::clone(&b), Arc::clone(&r), tok)
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let r = Arc::clone(&role_state);
        let p = Arc::clone(&peers);
        sup.register("mdns_discovery", |f| f.secondary || f.primary_failover, move |tok| {
            mdns::run_mdns_discovery(Arc::clone(&c), Arc::clone(&b), Arc::clone(&r), Arc::clone(&p), tok)
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let p = Arc::clone(&props);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role_state);
        let pd = Arc::clone(&peers);
        sup.register("secondary", |f| f.secondary, move |tok| {
            secondary::run_secondary_hub(
                Arc::clone(&c),
                Arc::clone(&b),
                Arc::clone(&p),
                Arc::clone(&s),
                Arc::clone(&r),
                Arc::clone(&pd),
                tok,
            )
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role_state);
        sup.register("primary_failover", |f| f.primary_failover, move |tok| {
            primary::run_primary_failover(Arc::clone(&c), Arc::clone(&b), Arc::clone(&s), Arc::clone(&r), tok)
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role_state);
        let lh = Arc::clone(&link_hub);
        let bs = Arc::clone(&ble_stats);
        let mcb = Arc::clone(&mesh_cmd_bus);
        sup.register_versioned(
            "ble_gateway",
            |f| f.ble_gateway || f.ble_mesh || f.esphome_proxies || f.host_ble,
            ble::features_bitmask,
            move |tok| {
                ble::run_ble_engine(
                    Arc::clone(&c),
                    Arc::clone(&b),
                    Arc::clone(&s),
                    Arc::clone(&r),
                    Arc::clone(&lh),
                    Arc::clone(&bs),
                    Arc::clone(&mcb),
                    tok,
                )
            },
        )
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role_state);
        let lh = Arc::clone(&link_hub);
        sup.register("unihome_link", |f| f.unihome_link, move |tok| {
            integrations::run_unihome_link(
                Arc::clone(&c),
                Arc::clone(&b),
                Arc::clone(&s),
                Arc::clone(&r),
                Arc::clone(&lh),
                tok,
            )
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let mcb = Arc::clone(&mesh_cmd_bus);
        let hs = Arc::clone(&ha_stats);
        sup.register("ha_mqtt", |f| f.ha_mqtt, move |tok| {
            integrations::run_ha_mqtt(Arc::clone(&c), Arc::clone(&b), Arc::clone(&s), Arc::clone(&mcb), Arc::clone(&hs), tok)
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role_state);
        let lh = Arc::clone(&link_hub);
        let mcb = Arc::clone(&mesh_cmd_bus);
        let gs = Arc::clone(&geek_state);
        sup.register("geek_ui", |f| f.geek_ui, move |tok| {
            integrations::run_geek_ui(
                Arc::clone(&c),
                Arc::clone(&b),
                Arc::clone(&s),
                Arc::clone(&r),
                Arc::clone(&lh),
                Arc::clone(&mcb),
                Arc::clone(&gs),
                tok,
            )
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg);
        let cp = config_path.clone();
        let sup_c = Arc::clone(&sup);
        let r = Arc::clone(&role_state);
        let s = Arc::clone(&store);
        let lh = Arc::clone(&link_hub);
        let bs = Arc::clone(&ble_stats);
        let hs = Arc::clone(&ha_stats);
        let gs = Arc::clone(&geek_state);
        let mcb = Arc::clone(&mesh_cmd_bus);
        let qr = Arc::clone(&qr_store);
        sup.register("web_console", |f| f.web_console, move |tok| {
            integrations::run_web_console(
                Arc::clone(&c),
                cp.clone(),
                Arc::clone(&sup_c),
                Arc::clone(&r),
                Arc::clone(&s),
                Arc::clone(&lh),
                Arc::clone(&bs),
                Arc::clone(&hs),
                Arc::clone(&gs),
                Arc::clone(&mcb),
                Arc::clone(&qr),
                tok,
            )
        })
        .await;
    }

    sup.reconcile(&flags).await;
    tracing::info!("xiaomihub native supervisor started cleanly");

    let wal_tok = root_cancel.child_token();
    let wal_tok_c = wal_tok.clone();
    let wal_store = Arc::clone(&store);
    let wal_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(900));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = wal_tok_c.cancelled() => break,
                _ = tick.tick() => {
                    let st = Arc::clone(&wal_store);
                    let _ = tokio::task::spawn_blocking(move || st.checkpoint_passive()).await;
                }
            }
        }
    });

    wait_shutdown_signal().await;
    tracing::info!("shutdown signal received; draining all modules");
    wal_tok.cancel();
    let _ = wal_task.await;
    sup.shutdown_all().await;
    let st_ckpt = Arc::clone(&store);
    let _ = tokio::task::spawn_blocking(move || st_ckpt.checkpoint_truncate()).await;
    Ok(())
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to install SIGTERM handler; waiting on ctrl_c only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::ble::BleStats;
    use crate::bus::MipsBus;
    use crate::certs::load_or_generate_central_certs;
    use crate::config::{FeatureFlags, NativeConfig};
    use crate::integrations::unihome_link::{
        encode_frame, try_decode_frame, LinkVal, UniHomeLinkHub, ERR_READONLY, ERR_UNREADABLE,
        FT_AUTH, FT_BYE, FT_DEVICES, FT_GET, FT_HELLO, FT_PING, FT_PONG, FT_PROPS, FT_READY,
        FT_RESULT, FT_SET, FT_SUB, FT_WELCOME, MAX_FRAME, PIID_TEMPERATURE, SENSOR_SIID,
    };
    use crate::integrations::{
        check_admin_auth, run_geek_ui, run_unihome_link, run_web_console, LoginThrottle,
    };
    use crate::mdns::PeerDiscoveryStore;
    use crate::primary::automation::{load_graphs_from_dir, AutomationEngine};
    use crate::primary::{collect_filesync_snapshot, run_primary_failover};
    use crate::props::PropertyStore;
    use crate::secondary::{
        run_secondary_hub, sync_filesync_psk, sync_filesync_psk_detailed,
        sync_filesync_psk_with_fault, FileSyncFault, FileSyncOutcome, HubRoleState, ROLE_PRIMARY,
        ROLE_SECONDARY,
    };
    use crate::store::{DeviceRecord, HubStore, TablePatch};
    use crate::supervisor::{ModuleState, Supervisor};
    use flate2::{write::DeflateEncoder, Compression};
    use hyper::StatusCode;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn free_tcp_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().unwrap().port()
    }

    async fn wait_tcp_ready(port: u16) {
        for _ in 0..40 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn make_test_jsonz(id: &str) -> Vec<u8> {
        let raw = format!(
            r#"{{"id":"{id}","nodes":[{{"id":"1","type":"property","props":{{"did":"d1","siid":2,"piid":1}},"outputs":{{"output":["2.in"]}}}},{{"id":"2","type":"legacyRPC","props":{{"method":"{id}"}}}}]}}"#
        );
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw.as_bytes()).unwrap();
        let defl = enc.finish().unwrap();
        let mut wire = (raw.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&defl);
        wire
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("xiaomihub_it_{tag}_{ts}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn http_exchange(port: u16, req_bytes: &[u8]) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req_bytes).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let code = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (code, body)
    }

    #[tokio::test]
    async fn primary_secondary_mtls_sync2_and_filesync_roundtrip() {
        let root = temp_test_dir("p2s");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000001", "123456789");

        let p_mqtt = free_tcp_port();
        let p_fs = free_tcp_port();

        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456789".into();
        pri_cfg.identity.uid = "1000000001".into();
        pri_cfg.identity.mac = "00:11:22:33:44:55".into();
        pri_cfg.identity.miot_key = "0123456789abcdef".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = p_fs;
        pri_cfg.features.primary_automation = false;

        let mut sec_cfg = NativeConfig::default();
        sec_cfg.identity.did = "987654321".into();
        sec_cfg.identity.uid = "1000000001".into();
        sec_cfg.identity.mac = "00:11:22:33:44:66".into();
        sec_cfg.identity.miot_key = "0123456789abcdef".into();
        sec_cfg.core.production_host = "127.0.0.1".into();
        sec_cfg.core.production_did = "123456789".into();
        sec_cfg.core.offline_floor = false;
        sec_cfg.core.data_dir = sec_data.clone();
        sec_cfg.core.identity_dir = id_dir.clone();
        sec_cfg.ports.central_mqtt_tls = p_mqtt;
        sec_cfg.ports.filesync_tls_psk = p_fs;

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        pri_store.hot_set("config", "sync_k", "sync_v").unwrap();
        pri_store.hot_set("appMsg", "seed_k", "seed_v").unwrap();
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();

        let pri_task = {
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            tokio::spawn(async move {
                let _ = run_primary_failover(c, b, s, r, t).await;
            })
        };

        tokio::time::sleep(Duration::from_millis(150)).await;

        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        let sec_bus = Arc::new(MipsBus::new());
        let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
        let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let peers = PeerDiscoveryStore::new();
        let sec_tok = CancellationToken::new();

        let sec_task = {
            let c = Arc::new(RwLock::new(sec_cfg));
            let b = Arc::clone(&sec_bus);
            let p = Arc::clone(&sec_props);
            let s = Arc::clone(&sec_store);
            let r = Arc::clone(&sec_role);
            let t = sec_tok.clone();
            tokio::spawn(async move {
                let _ = run_secondary_hub(c, b, p, s, r, peers, t).await;
            })
        };

        let mut connected = false;
        for _ in 0..30 {
            if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
                && sec_store.hot_get("appMsg", "seed_k").unwrap().as_deref() == Some("seed_v")
            {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(connected, "secondary did not sync initial MIPS sync2 snapshot");

        let resp = pri_bus
            .call_rpc(
                "local/hotDataSync/commit",
                br#"{"clear":false,"data":{"appMsg":{"change":{"k1":"v1"}}}}"#.to_vec(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("ok"));

        let mut synced = false;
        for _ in 0..30 {
            if sec_store.hot_get("appMsg", "k1").unwrap().as_deref() == Some("v1") {
                synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(synced, "secondary did not receive hotDataSync sync2 delta over mTLS");

        let mut patch_map = BTreeMap::new();
        let dels = TablePatch {
            delete: Some(vec!["seed_k".into()]),
            ..Default::default()
        };
        patch_map.insert("appMsg".to_string(), dels);
        sec_store.hot_apply_sync2(false, &patch_map).unwrap();
        assert!(sec_store.hot_get("appMsg", "seed_k").unwrap().is_none());

        // Wait briefly for startup fileSync if still in flight, then verify idempotent 0-change repeat + fresh delta.
        for _ in 0..20 {
            if sec_store.hot_get("config", "sync_k").unwrap().as_deref() == Some("sync_v") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let chg_before = sec_store.hot_total_changes();
        let fs_noop = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(fs_noop, 0);
        assert_eq!(sec_store.hot_total_changes() - chg_before, 0);
        assert_eq!(sec_store.hot_get("config", "sync_k").unwrap().as_deref(), Some("sync_v"));

        pri_store.hot_set("config", "fs_only_k", "fs_only_v").unwrap();
        let fs_cnt = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(fs_cnt, 1);
        assert_eq!(sec_store.hot_get("config", "fs_only_k").unwrap().as_deref(), Some("fs_only_v"));
        let chg_after = sec_store.hot_total_changes();
        let fs_noop2 = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(fs_noop2, 0);
        assert_eq!(sec_store.hot_total_changes() - chg_after, 0);

        sec_tok.cancel();
        pri_tok.cancel();
        let _ = sec_task.await;
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn web_console_status_hot_toggle_and_auth_guard() {
        let root = temp_test_dir("web");
        let cfg_path = root.join("config.toml");
        let http_port = free_tcp_port();
        let geek_port = free_tcp_port();

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.join("data");
        cfg.core.identity_dir = root.join("identity");
        cfg.identity.admin_password = "TestStrongPassword!42".into();
        cfg.ports.luci_http = http_port;
        cfg.ports.geek_ui = geek_port;
        cfg.features = FeatureFlags {
            geek_ui: true,
            web_console: true,
            ..FeatureFlags::minimal()
        };
        cfg.save_atomic(&cfg_path).unwrap();

        let cfg_rw = Arc::new(RwLock::new(cfg.clone()));
        let bus = Arc::new(MipsBus::new());
        let store = Arc::new(HubStore::open(&cfg.core.data_dir).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let link_hub = UniHomeLinkHub::new();
        let ble_stats = BleStats::new();
        let mesh_bus = crate::ble::mesh_proxy::MeshCommandBus::new();
        let ha_stats = crate::integrations::ha_mqtt::HaMqttStats::new();
        let geek_state = crate::integrations::geek_ui::GeekUiState::new(&cfg.core.data_dir);
        let qr_store = crate::integrations::offline_qr::OfflineQrStore::new();
        let root_tok = CancellationToken::new();
        let sup = Arc::new(Supervisor::new(root_tok.clone()));

        {
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let st = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let mb = Arc::clone(&mesh_bus);
            let gs = Arc::clone(&geek_state);
            sup.register("geek_ui", |f| f.geek_ui, move |t| {
                run_geek_ui(
                    Arc::clone(&c),
                    Arc::clone(&b),
                    Arc::clone(&st),
                    Arc::clone(&r),
                    Arc::clone(&lh),
                    Arc::clone(&mb),
                    Arc::clone(&gs),
                    t,
                )
            })
            .await;
        }
        {
            let c = Arc::clone(&cfg_rw);
            let cp = cfg_path.clone();
            let s = Arc::clone(&sup);
            let r = Arc::clone(&role);
            let st = Arc::clone(&store);
            let lh = Arc::clone(&link_hub);
            let bs = Arc::clone(&ble_stats);
            let hs = Arc::clone(&ha_stats);
            let gs = Arc::clone(&geek_state);
            let mb = Arc::clone(&mesh_bus);
            let qr = Arc::clone(&qr_store);
            sup.register("web_console", |f| f.web_console, move |t| {
                run_web_console(
                    Arc::clone(&c),
                    cp.clone(),
                    Arc::clone(&s),
                    Arc::clone(&r),
                    Arc::clone(&st),
                    Arc::clone(&lh),
                    Arc::clone(&bs),
                    Arc::clone(&hs),
                    Arc::clone(&gs),
                    Arc::clone(&mb),
                    Arc::clone(&qr),
                    t,
                )
            })
            .await;
        }
        sup.reconcile(&cfg.features).await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        let (c1, b1) = http_exchange(
            http_port,
            b"GET /identity HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(c1, 200);
        assert!(b1.contains("Xiaomi Hub \u{7ba1}\u{7406}"));

        // Pre-gzipped /identity when Accept-Encoding: gzip is sent, and Limited 413 on oversized POST
        {
            let mut s = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
            s.write_all(b"GET /identity HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut gz_raw = Vec::new();
            s.read_to_end(&mut gz_raw).await.unwrap();
            let split = gz_raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdr_txt = String::from_utf8_lossy(&gz_raw[..split]).to_ascii_lowercase();
            assert!(hdr_txt.contains("content-encoding: gzip"));
            let mut dec = flate2::read::GzDecoder::new(&gz_raw[split + 4..]);
            let mut html = String::new();
            std::io::Read::read_to_string(&mut dec, &mut html).unwrap();
            assert!(html.contains("Xiaomi Hub \u{7ba1}\u{7406}"));

            let too_big = "x".repeat(300 * 1024);
            let big_req = format!(
                "POST /api/features HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                too_big.len(),
                too_big
            );
            let (c_big, _) = http_exchange(http_port, big_req.as_bytes()).await;
            assert_eq!(c_big, 413);
        }

        let (chome, bhome) = http_exchange(
            http_port,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(chome, 200);
        assert!(bhome.contains("/identity"));

        let (cb, bb) = http_exchange(
            http_port,
            b"GET /api/bootstrap HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(cb, 200);
        let boot_json: serde_json::Value = serde_json::from_str(&bb).unwrap();
        assert!(boot_json["identity"].is_object());
        assert!(boot_json["ble"].is_object());
        assert!(boot_json["ha"].is_object());
        assert!(boot_json["link"].is_object());
        assert!(boot_json["offline"].is_object());
        assert!(boot_json["hub_lan"].is_object());

        // Test Xiaoqiang LuCI SHA-256 login -> ;stok=... session + endpoints
        let nonce = "0_1700000000_123456";
        let admin_pw = cfg.identity.admin_password.clone();
        let inner = hex::encode(crate::crypto::sha256_bytes(
            format!("{}{}", admin_pw, crate::integrations::luci_api::XQ_KEY).as_bytes(),
        ));
        let pw_hash = hex::encode(crate::crypto::sha256_bytes(
            format!("{nonce}{inner}").as_bytes(),
        ));
        let bad_login = serde_json::json!({"username":"admin","nonce":nonce,"password":"bad"}).to_string();
        let bad_req = format!(
            "POST /cgi-bin/luci/api/xqsystem/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_login.len(),
            bad_login
        );
        let (cl_bad, bl_bad) = http_exchange(http_port, bad_req.as_bytes()).await;
        assert_eq!(cl_bad, 200);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&bl_bad).unwrap()["code"], 401);

        let ok_login = serde_json::json!({"username":"admin","nonce":nonce,"password":pw_hash}).to_string();
        let ok_req = format!(
            "POST /cgi-bin/luci/api/xqsystem/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ok_login.len(),
            ok_login
        );
        let (cl_ok, bl_ok) = http_exchange(http_port, ok_req.as_bytes()).await;
        assert_eq!(cl_ok, 200);
        let tok = serde_json::from_str::<serde_json::Value>(&bl_ok).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!tok.is_empty());

        let ble_body = serde_json::json!({
            "enabled": true,
            "gateway_mode": "auto",
            "local_ble_enabled": false,
            "esphome_enabled": false,
            "esphome_proxies_text": "",
            "rssi_min": -90,
            "keepalive_s": 60,
            "offline_s": 3600,
            "mesh_enabled": false,
            "mesh_prov_enabled": false,
            "mesh_proxy_rssi_min": -85,
            "mesh_reconnect_s": 30,
            "mesh_proxy_filter": ""
        })
        .to_string();
        let ble_req = format!(
            "POST /;stok={}/api/ble-gateway HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            tok,
            ble_body.len(),
            ble_body
        );
        let (cble, bble) = http_exchange(http_port, ble_req.as_bytes()).await;
        assert_eq!(cble, 200);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&bble).unwrap()["rssi_min"], -90);
        assert!(root.join("data/local/ble-gateway.json").is_file());

        let mr_req = format!(
            "POST /;stok={}/api/mesh-reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            tok
        );
        let (cmr, _) = http_exchange(http_port, mr_req.as_bytes()).await;
        assert_eq!(cmr, 200);
        assert!(root.join("data/local/mesh_role.json").is_file());

        let (cg, bg) = http_exchange(
            geek_port,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(cg, 200);
        assert!(bg.contains("18088/identity"));

        let (c2, b2) = http_exchange(
            http_port,
            b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(c2, 200);
        let st_json: serde_json::Value = serde_json::from_str(&b2).unwrap();
        let mods = st_json["modules"].as_array().unwrap();
        assert!(mods.iter().any(|m| m["name"] == "geek_ui" && m["state"] == "running"));

        let body = serde_json::to_string(&FeatureFlags::minimal()).unwrap();
        let req = format!(
            "POST /api/features HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (c3, _) = http_exchange(http_port, req.as_bytes()).await;
        assert_eq!(c3, 200);

        let snap = sup.snapshot();
        let geek_mod = snap.iter().find(|m| m.name == "geek_ui").unwrap();
        assert_eq!(geek_mod.state, ModuleState::Disabled);
        let reloaded = NativeConfig::load(&cfg_path).unwrap();
        assert!(!reloaded.features.geek_ui);

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)), 12345);
        let mut thr = LoginThrottle::new();
        assert!(check_admin_auth(loopback, "", "secret", &mut thr).is_ok());
        assert_eq!(check_admin_auth(remote, "secret", "", &mut thr), Err(StatusCode::UNAUTHORIZED));
        for _ in 0..4 {
            assert_eq!(check_admin_auth(remote, "wrong", "secret", &mut thr), Err(StatusCode::UNAUTHORIZED));
        }
        assert_eq!(
            check_admin_auth(remote, "secret", "secret", &mut thr),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        let mut fresh_thr = LoginThrottle::new();
        assert!(check_admin_auth(remote, "secret", "secret", &mut fresh_thr).is_ok());

        sup.shutdown_all().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unihome_link_v1_binary_protocol_and_python_interop() {
        let root = temp_test_dir("linkv1");
        let port = free_tcp_port();
        let store = Arc::new(HubStore::open(&root).unwrap());
        for i in 1..=2 {
            store
                .upsert_device(&DeviceRecord {
                    did: format!("blt.3.d{i}"),
                    roomid: "1".into(),
                    dev_name: format!("Sensor {i}"),
                    connect_type: "6".into(),
                    pdid: "1371".into(),
                    mac: format!("00:11:22:33:44:0{i}"),
                    room_name: "Hall".into(),
                    model: "miaomiaoce.sensor_ht.t2".into(),
                    online: "1".into(),
                    homeid: "1".into(),
                    ..Default::default()
                })
                .unwrap();
        }
        let mut cfg = NativeConfig::default();
        cfg.ports.unihome_link_tcp = port;
        cfg.ports.unihome_link_sock = root.join("link.sock");
        cfg.unihome_link.key = String::new();
        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let link_hub = UniHomeLinkHub::new();
        let tok = CancellationToken::new();

        let task = tokio::spawn({
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let t = tok.clone();
            async move {
                let _ = run_unihome_link(cfg_rw, b, s, r, lh, t).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut rx_buf = Vec::new();
        async fn next_link_frame(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
            let mut tmp = [0u8; 4096];
            loop {
                if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
                    buf.drain(..used);
                    return (ft, seq, body);
                }
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        // HELLO -> WELCOME
        let hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(1),
                LinkVal::Str("test-client".into()),
                LinkVal::Bytes(vec![0x11; 16]),
            ])),
        )
        .unwrap();
        cli.write_all(&hello).await.unwrap();
        let (ft, _, wbody) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_WELCOME);
        assert_eq!(wbody.unwrap().as_list().unwrap()[0].as_i64(), Some(1));

        // AUTH -> READY
        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap())
            .await
            .unwrap();
        let (ft, _, _) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_READY);

        // SUB -> RESULT snapshot with 2 seeded BLE devices
        cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
        let (ft, seq, rbody) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!((ft, seq), (FT_RESULT, 1));
        let j = rbody.unwrap().to_json();
        assert_eq!(j["bridge_online"], true);
        assert_eq!(j["devices"].as_array().unwrap().len(), 2);

        // Push MiBeacon -> PROPS live broadcast
        link_hub.publish_mibeacon(
            "blt.3.d1",
            1371,
            -58,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.5))],
        );
        let (ft, _, pbody) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_PROPS);
        assert!(pbody.unwrap().to_json().to_string().contains("24.5"));

        // GET cached prop -> [24.5, 0]
        cli.write_all(
            &encode_frame(
                FT_GET,
                2,
                Some(&LinkVal::List(vec![LinkVal::List(vec![
                    LinkVal::Str("blt.3.d1".into()),
                    LinkVal::Int(SENSOR_SIID as i64),
                    LinkVal::Int(PIID_TEMPERATURE as i64),
                ])])),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let (ft, seq, gbody) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!((ft, seq), (FT_RESULT, 2));
        assert_eq!(gbody.unwrap().to_json()[0][1], 0);

        // SET on Secondary -> ERR_READONLY (-4003)
        cli.write_all(
            &encode_frame(
                FT_SET,
                3,
                Some(&LinkVal::List(vec![LinkVal::List(vec![
                    LinkVal::Str("blt.3.d1".into()),
                    LinkVal::Int(2),
                    LinkVal::Int(1),
                    LinkVal::Bool(true),
                ])])),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let (ft, seq, sbody) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!((ft, seq), (FT_RESULT, 3));
        assert_eq!(sbody.unwrap().to_json()[0], ERR_READONLY);

        // PING -> PONG
        cli.write_all(&encode_frame(FT_PING, 4, None).unwrap()).await.unwrap();
        let (ft, seq, _) = next_link_frame(&mut cli, &mut rx_buf).await;
        assert_eq!((ft, seq), (FT_PONG, 4));
        cli.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();

        // Python lib/unihome_link.py wire interoperability test if available
        let py_dir_opt = std::env::var_os("XIAOMIHUB_PY_LIB")
            .map(PathBuf::from)
            .or_else(|| {
                let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("lib");
                p.join("unihome_link.py").is_file().then_some(p)
            })
            .or_else(|| {
                let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib");
                p.join("unihome_link.py").is_file().then_some(p)
            });
        if let Some(py_dir) = py_dir_opt {
            let py_dir_str = py_dir.to_string_lossy().into_owned();
            let py_script = format!(
                "import os, sys, socket\nsys.path.insert(0, sys.argv[1])\nimport unihome_link as ul\ns = socket.create_connection(('127.0.0.1', {port}), timeout=3)\ndec = ul.FrameDecoder()\ns.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, 'py-it', os.urandom(16)]))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(4096))\nassert frames[0][0] == ul.WELCOME\ns.sendall(ul.encode_frame(ul.AUTH, 0, [None]))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(4096))\nassert frames[0][0] == ul.READY\ns.sendall(ul.encode_frame(ul.SUB, 9, None))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(65536))\nassert frames[0][0] == ul.RESULT and len(frames[0][2]['devices']) == 2\ns.close()\n"
            );
            let st = std::process::Command::new("python3")
                .args(["-c", &py_script, &py_dir_str])
                .status()
                .unwrap();
            assert!(st.success(), "Python lib/unihome_link.py interop failed");
        } else {
            eprintln!("SKIPPED: Python lib/unihome_link.py interop (not found)");
        }

        tok.cancel();
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn unihome_link_role_switch_preserves_metadata_and_updates_writable() {
        let root = temp_test_dir("link_role");
        let store = Arc::new(HubStore::open(&root).unwrap());
        store
            .upsert_device(&DeviceRecord {
                did: "mesh.d1".into(),
                dev_name: "Fixture".into(),
                connect_type: "16".into(),
                pdid: "3169".into(),
                model: "demo.light".into(),
                online: "1".into(),
                ..Default::default()
            })
            .unwrap();

        let port = free_tcp_port();
        let mut cfg = NativeConfig::default();
        cfg.ports.unihome_link_tcp = port;
        cfg.ports.unihome_link_sock = PathBuf::new();
        cfg.unihome_link.key = String::new();
        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let link_hub = UniHomeLinkHub::new();
        let tok = CancellationToken::new();

        let task = tokio::spawn({
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let t = tok.clone();
            async move {
                let _ = run_unihome_link(cfg_rw, b, s, r, lh, t).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut rx_buf = Vec::new();
        async fn next_f(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
            let mut tmp = [0u8; 4096];
            loop {
                if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
                    buf.drain(..used);
                    return (ft, seq, body);
                }
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        cli.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("rtest".into()), LinkVal::Bytes(vec![0x22; 16])]))).unwrap()).await.unwrap();
        assert_eq!(next_f(&mut cli, &mut rx_buf).await.0, FT_WELCOME);
        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
        assert_eq!(next_f(&mut cli, &mut rx_buf).await.0, FT_READY);
        cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
        let (ft, _, snap) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_RESULT);
        let j = snap.unwrap().to_json();
        assert_eq!(j["devices"][0][2], "demo.light");
        assert_eq!(j["devices"][0][3], "Fixture");
        assert_eq!(j["devices"][0][6]["writable"], false);

        // Secondary SET -> ERR_READONLY (-4003)
        cli.write_all(&encode_frame(FT_SET, 2, Some(&LinkVal::List(vec![LinkVal::List(vec![LinkVal::Str("mesh.d1".into()), LinkVal::Int(2), LinkVal::Int(1), LinkVal::Bool(true)])]))).unwrap()).await.unwrap();
        let (_, _, sres1) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(sres1.unwrap().to_json()[0], ERR_READONLY);

        // Promote Secondary -> Primary via bus selfRoleChange: must broadcast FT_DEVICES with writable=true
        role.set(ROLE_PRIMARY);
        bus.publish("local/central/selfRoleChange", br#"{"role":1,"source":"failover"}"#.to_vec());
        let (ft, _, devs_bcast) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_DEVICES);
        assert_eq!(devs_bcast.unwrap().to_json()[0][6]["writable"], true);

        // SET as Primary without mesh bus -> ERR_UNREADABLE (-4001), NEVER 0 or ERR_READONLY
        cli.write_all(&encode_frame(FT_SET, 3, Some(&LinkVal::List(vec![LinkVal::List(vec![LinkVal::Str("mesh.d1".into()), LinkVal::Int(2), LinkVal::Int(1), LinkVal::Bool(true)])]))).unwrap()).await.unwrap();
        let (_, _, sres2) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(sres2.unwrap().to_json()[0], ERR_UNREADABLE);

        // Step back to Secondary + push Mesh property update -> metadata & writable=false preserved!
        role.set(ROLE_SECONDARY);
        bus.publish("local/central/selfRoleChange", br#"{"role":2,"source":"abdicate"}"#.to_vec());
        let (ft, _, devs_bcast2) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_DEVICES);
        assert_eq!(devs_bcast2.unwrap().to_json()[0][6]["writable"], false);

        link_hub.publish_mesh_props("mesh.d1", &[(2, 1, LinkVal::Bool(false))]);
        let (ft, _, _) = next_f(&mut cli, &mut rx_buf).await;
        assert_eq!(ft, FT_PROPS);
        let snap_after = link_hub.snapshot_devices_json();
        assert_eq!(snap_after[0]["name"], "Fixture");
        assert_eq!(snap_after[0]["model"], "demo.light");
        assert_eq!(snap_after[0]["writable"], false);

        tok.cancel();
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ble_mesh_guard_and_jsonz_dir_automation_integration() {
        let sec = HubRoleState::new(ROLE_SECONDARY);
        let pri = HubRoleState::new(ROLE_PRIMARY);
        assert!(!ble::mesh_writes_allowed("auto", &sec));
        assert!(ble::mesh_writes_allowed("auto", &pri));
        assert!(ble::mesh_writes_allowed("parallel", &sec));

        let frame = ble::encode_miot_mesh_frame(2, 1, 1, 42);
        assert_eq!(frame, [2, 1, 1, 0, 0, 0, 42, 0]);

        let dir = temp_test_dir("jsonz");
        let raw_json = br#"{"id":"g_dir","nodes":[
            {"id":"n1","type":"property","props":{"did":"777","siid":2,"piid":1},"outputs":{"output":["n2.input"]}},
            {"id":"n2","type":"legacyNumberLogic","props":{"operator":"bool","v1":true},"outputs":{"next":["n3.trigger"]}},
            {"id":"n3","type":"legacyRPC","props":{"method":"set_properties","did":"888"}}
        ]}"#;
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_json).unwrap();
        let defl = enc.finish().unwrap();
        let mut wire = (raw_json.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&defl);
        std::fs::write(dir.join("rule1.jsonz"), &wire).unwrap();

        let graphs = load_graphs_from_dir(&dir);
        assert_eq!(graphs.len(), 1);
        let engine = AutomationEngine::new(graphs);
        let bus = MipsBus::new();
        let mut rx = bus.subscribe("local/appMsg/rpcReq");

        let acts = engine.on_property_change("777", 2, 1, &serde_json::Value::Bool(true), 1700000000);
        assert_eq!(acts.len(), 1);
        for (_gid, act) in acts {
            bus.publish("local/appMsg/rpcReq", act.to_string().into_bytes());
        }
        let msg = rx.try_recv().unwrap();
        assert!(String::from_utf8_lossy(&msg.payload).contains("\"888\""));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn primary_failover_promotion_and_abdication_roundtrip() {
        let root = temp_test_dir("failover");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000001", "123456789");

        let p_mqtt = free_tcp_port();
        let sec_mqtt = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456789".into();
        pri_cfg.identity.uid = "1000000001".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = 0;
        pri_cfg.features.primary_automation = false;

        let mut sec_cfg = NativeConfig::default();
        sec_cfg.identity.did = "987654321".into();
        sec_cfg.identity.uid = "1000000001".into();
        sec_cfg.identity.priority = "160.0.0".into();
        sec_cfg.core.production_host = "127.0.0.1".into();
        sec_cfg.core.production_did = "123456789".into();
        sec_cfg.core.production_port = p_mqtt;
        sec_cfg.core.failover_timeout_secs = 2;
        sec_cfg.core.offline_floor = false;
        sec_cfg.core.data_dir = sec_data.clone();
        sec_cfg.core.identity_dir = id_dir.clone();
        sec_cfg.ports.central_mqtt_tls = sec_mqtt;
        sec_cfg.ports.filesync_tls_psk = 0;
        sec_cfg.features.primary_failover = true;
        sec_cfg.features.primary_automation = false;

        // 1. Start Primary
        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg.clone()));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 2. Start Secondary + lazy Primary failover listener
        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        let sec_bus = Arc::new(MipsBus::new());
        let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
        let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let peers = PeerDiscoveryStore::new();
        let sec_tok = CancellationToken::new();
        let sec_cfg_rw = Arc::new(RwLock::new(sec_cfg));

        let sec_task = tokio::spawn({
            let c = Arc::clone(&sec_cfg_rw);
            let b = Arc::clone(&sec_bus);
            let p = Arc::clone(&sec_props);
            let s = Arc::clone(&sec_store);
            let r = Arc::clone(&sec_role);
            let pd = Arc::clone(&peers);
            let t = sec_tok.clone();
            async move { let _ = run_secondary_hub(c, b, p, s, r, pd, t).await; }
        });
        let failover_task = tokio::spawn({
            let c = Arc::clone(&sec_cfg_rw);
            let b = Arc::clone(&sec_bus);
            let s = Arc::clone(&sec_store);
            let r = Arc::clone(&sec_role);
            let t = sec_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });

        let mut is_sec = false;
        for _ in 0..30 {
            if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
                && sec_role.get() == ROLE_SECONDARY
            {
                is_sec = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(is_sec, "secondary failed to connect initially");

        // 3. Simulate Primary outage -> Secondary must promote to ROLE_PRIMARY
        pri_tok.cancel();
        let _ = pri_task.await;
        let mut promoted = false;
        for _ in 0..60 {
            if sec_role.get() == ROLE_PRIMARY {
                promoted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(promoted, "secondary did not promote to Primary after Primary outage");

        // 4. Open raw TCP listener on Primary port (accepts TCP, drops without mTLS/MQTT):
        // Secondary MUST NOT abdicate prematurely on TCP-only reachability!
        let fake_listener = tokio::net::TcpListener::bind(("127.0.0.1", p_mqtt)).await.unwrap();
        let fake_tok = CancellationToken::new();
        let fake_task = tokio::spawn({
            let ft = fake_tok.clone();
            async move {
                loop {
                    tokio::select! {
                        _ = ft.cancelled() => break,
                        res = fake_listener.accept() => {
                            if let Ok((sock, _)) = res {
                                drop(sock);
                            }
                        }
                    }
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(2400)).await;
        assert_eq!(sec_role.get(), ROLE_PRIMARY, "abdicated on broken non-mTLS TCP peer!");
        fake_tok.cancel();
        let _ = fake_task.await;

        // 5. Restart real higher-priority Primary on p_mqtt -> Secondary must AUTOMATICALLY abdicate!
        let pri2_tok = CancellationToken::new();
        let pri2_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri2_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        let mut abdicated = false;
        for _ in 0..60 {
            if sec_role.get() == ROLE_SECONDARY
                && sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
            {
                abdicated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(abdicated, "secondary failed to automatically abdicate after real Primary recovery");

        pri2_tok.cancel();
        sec_tok.cancel();
        let _ = pri2_task.await;
        let _ = sec_task.await;
        let _ = failover_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn filesync_graphs_create_update_delete_and_corrupt_rollback() {
        let root = temp_test_dir("fs_graphs");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000002", "123456790");

        let p_mqtt = free_tcp_port();
        let p_fs = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456790".into();
        pri_cfg.identity.uid = "1000000002".into();
        pri_cfg.identity.miot_key = "0123456789abcdef".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = p_fs;
        pri_cfg.features.primary_automation = false;

        let make_jsonz = |id: &str| -> Vec<u8> {
            let raw = format!(
                r#"{{"id":"{id}","nodes":[{{"id":"1","type":"property","props":{{"did":"d1","siid":2,"piid":1}},"outputs":{{"output":["2.in"]}}}},{{"id":"2","type":"legacyRPC","props":{{"method":"{id}"}}}}]}}"#
            );
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(raw.as_bytes()).unwrap();
            let defl = enc.finish().unwrap();
            let mut wire = (raw.len() as u32).to_le_bytes().to_vec();
            wire.extend_from_slice(&defl);
            wire
        };

        let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
        std::fs::create_dir_all(&pri_cloud).unwrap();
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_jsonz("rule_a_v1")).unwrap();
        std::fs::write(pri_cloud.join("rule_b.jsonz"), make_jsonz("rule_b_v1")).unwrap();

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        wait_tcp_ready(p_fs).await;

        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        let n1 = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(n1, 2);

        let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
        let sec_local = sec_data.join("share/custom/autoLocal/graphs");
        let eng = AutomationEngine::new(load_graphs_from_dir(&sec_cloud));
        assert_eq!(eng.graph_count(), 2);

        // Update rule_a and delete rule_b on Primary -> Secondary reflects update + deletion on reload.
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_jsonz("rule_a_v2")).unwrap();
        std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
        sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(eng.reload_from_dirs(&[&sec_cloud, &sec_local]).unwrap(), 1);
        let acts = eng.on_property_change("d1", 2, 1, &serde_json::Value::Bool(true), 100);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0].1["method"], "rule_a_v2");

        // Corrupt SHA-256 response must fail cleanly AND preserve Secondary's valid rule_a_v2.
        let bad_port = free_tcp_port();
        let bad_listener = tokio::net::TcpListener::bind(("127.0.0.1", bad_port)).await.unwrap();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = bad_listener.accept().await {
                if let Ok((mut sess, _)) = crate::tls_psk::PskSession::accept(tcp, |_| Some(b"0123456789abcdef".to_vec())).await {
                    let _ = sess.read_app_chunk(1024).await;
                    let bad_body = serde_json::json!({
                        "config": {},
                        "files": [{
                            "dir": "cloudGraphs",
                            "name": "rule_a.jsonz",
                            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                            "data_b64": "AAAA"
                        }]
                    })
                    .to_string()
                    .into_bytes();
                    let _ = sess.write_all_app(&bad_body).await;
                    sess.close().await;
                }
            }
        });
        assert!(sync_filesync_psk("127.0.0.1", bad_port, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(eng.reload_from_dirs(&[&sec_cloud, &sec_local]).unwrap(), 1);

        pri_tok.cancel();
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hotdatasync_single_write_failed_commit_rejected_and_empty_bootstrap_clears_stale() {
        let root = temp_test_dir("hds_single");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000003", "123456791");

        let p_mqtt = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456791".into();
        pri_cfg.identity.uid = "1000000003".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = 0;
        pri_cfg.features.primary_automation = false;

        let mut sec_cfg = NativeConfig::default();
        sec_cfg.identity.did = "987654322".into();
        sec_cfg.identity.uid = "1000000003".into();
        sec_cfg.core.production_host = "127.0.0.1".into();
        sec_cfg.core.production_did = "123456791".into();
        sec_cfg.core.production_port = p_mqtt;
        sec_cfg.core.offline_floor = false;
        sec_cfg.core.data_dir = sec_data.clone();
        sec_cfg.core.identity_dir = id_dir.clone();
        sec_cfg.ports.central_mqtt_tls = free_tcp_port();
        sec_cfg.ports.filesync_tls_psk = 0;
        sec_cfg.features.primary_failover = false;

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Pre-seed stale key in Secondary's empty Primary `automation` table!
        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        sec_store.hot_set("automation", "stale_k", "stale_v").unwrap();
        let sec_bus = Arc::new(MipsBus::new());
        let mut sec_hds_rx = sec_bus.subscribe("#");
        let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
        let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
        let peers = PeerDiscoveryStore::new();
        let sec_tok = CancellationToken::new();
        let sec_task = tokio::spawn({
            let c = Arc::new(RwLock::new(sec_cfg));
            let b = Arc::clone(&sec_bus);
            let p = Arc::clone(&sec_props);
            let s = Arc::clone(&sec_store);
            let r = Arc::clone(&sec_role);
            let t = sec_tok.clone();
            async move { let _ = run_secondary_hub(c, b, p, s, r, peers, t).await; }
        });

        let mut synced_bootstrap = false;
        for _ in 0..30 {
            if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
                && sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed) > 0
            {
                synced_bootstrap = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(synced_bootstrap);
        // Empty `automation` table on Primary must clear stale row on Secondary during bootstrap!
        assert!(sec_store.hot_get("automation", "stale_k").unwrap().is_none());

        while sec_hds_rx.try_recv().is_ok() {}

        // 1. Valid commit: exactly 1 SQLite change on Primary and 1 SQLite change on Secondary (NOT 2)!
        let pri_before = pri_store.hot_total_changes();
        let sec_before = sec_store.hot_total_changes();
        let ok_rep = pri_bus
            .call_rpc(
                "local/hotDataSync/commit",
                br#"{"clear":false,"data":{"appMsg":{"change":{"single_k":"single_v"}}}}"#.to_vec(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&ok_rep).contains(r#""result":"ok""#));

        let mut got_single = false;
        for _ in 0..50 {
            if sec_store.hot_get("appMsg", "single_k").unwrap().as_deref() == Some("single_v") {
                got_single = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(got_single);
        assert_eq!(pri_store.hot_total_changes() - pri_before, 1);
        assert_eq!(sec_store.hot_total_changes() - sec_before, 1);

        while sec_hds_rx.try_recv().is_ok() {}
        let ts_before = sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed);

        // 2. Rejected payload: Primary must return error AND NOT forward anything to Secondary!
        let err_rep = pri_bus
            .call_rpc(
                "local/hotDataSync/commit",
                br#"{"clear":true,"data":"bad"}"#.to_vec(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let err_str = String::from_utf8_lossy(&err_rep);
        assert!(err_str.contains(r#""result":"error""#), "expected error reply, got {err_str}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(sec_store.hot_get("appMsg", "single_k").unwrap().as_deref(), Some("single_v"));
        assert_eq!(sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed), ts_before);
        while let Ok(m) = sec_hds_rx.try_recv() {
            assert!(!m.topic.contains("hotDataSync"), "rejected payload was forwarded to secondary: {}", m.topic);
        }

        sec_tok.cancel();
        pri_tok.cancel();
        let _ = sec_task.await;
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn filesync_r1_rejects_incomplete_oversized_unreadable_and_rolls_back_mid_batch_failures() {
        let root = temp_test_dir("fs_r1_err");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000004", "123456792");

        let p_mqtt = free_tcp_port();
        let p_fs = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456792".into();
        pri_cfg.identity.uid = "1000000004".into();
        pri_cfg.identity.miot_key = "0123456789abcdef".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = p_fs;
        pri_cfg.features.primary_automation = false;

        let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
        let pri_local = pri_data.join("share/custom/autoLocal/graphs");
        std::fs::create_dir_all(&pri_cloud).unwrap();
        std::fs::create_dir_all(&pri_local).unwrap();
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v1")).unwrap();
        std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();
        std::fs::write(pri_local.join("loc_1.jsonz"), make_test_jsonz("loc_1_v1")).unwrap();

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        pri_store.hot_set("config", "k", "old").unwrap();
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        wait_tcp_ready(p_fs).await;

        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
        let sec_local = sec_data.join("share/custom/autoLocal/graphs");
        let out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(out.files_written, 3);
        assert_eq!(out.config_changes, 1);
        let prior_a = std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap();
        let prior_b = std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap();

        // 1. Oversized single rule (4 MiB + 1) -> snapshot marked incomplete/files=null -> Secondary Err, keeps valid rule_b + config.
        {
            let oversized = std::fs::File::create(pri_cloud.join("rule_b.jsonz")).unwrap();
            oversized.set_len(4 * 1024 * 1024 + 1).unwrap();
        }
        pri_store.hot_set("config", "k", "should_not_apply").unwrap();
        assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
        assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));

        // 2. Cumulative payload > 6 MiB (two 3.5 MiB files) -> rejected cleanly.
        {
            let f1 = std::fs::File::create(pri_cloud.join("rule_b.jsonz")).unwrap();
            f1.set_len(3_500_000).unwrap();
            let f2 = std::fs::File::create(pri_cloud.join("rule_big2.jsonz")).unwrap();
            f2.set_len(3_500_000).unwrap();
        }
        assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
        let _ = std::fs::remove_file(pri_cloud.join("rule_big2.jsonz"));

        // 3. Non-regular .jsonz directory or broken entry on Primary -> snapshot marked incomplete -> keeps rule_b.
        std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();
        std::fs::create_dir_all(pri_cloud.join("broken_dir.jsonz")).unwrap();
        assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
        std::fs::remove_dir_all(pri_cloud.join("broken_dir.jsonz")).unwrap();

        // 4. Mid-batch write failure (last file rule_c.jsonz occupied by dir on Secondary) -> rolls back BOTH rule_a & config.
        pri_store.hot_set("config", "k", "new_failed").unwrap();
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_updated")).unwrap();
        std::fs::write(pri_cloud.join("rule_c.jsonz"), make_test_jsonz("rule_c_added")).unwrap();
        std::fs::create_dir_all(sec_cloud.join("rule_c.jsonz")).unwrap();
        assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), prior_a);
        assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));
        std::fs::remove_dir_all(sec_cloud.join("rule_c.jsonz")).unwrap();
        std::fs::remove_file(pri_cloud.join("rule_c.jsonz")).unwrap();

        // 5. Delete failure (stale directory stale_bad.jsonz on Secondary fails remove_file) -> rolls back rule_a & config!
        std::fs::create_dir_all(sec_cloud.join("stale_bad.jsonz")).unwrap();
        assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), prior_a);
        assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));
        std::fs::remove_dir_all(sec_cloud.join("stale_bad.jsonz")).unwrap();

        // 6. Legitimate complete empty cloudGraphs clears sec_cloud, while unprovided autoLocal preserves sec_local!
        std::fs::remove_file(pri_cloud.join("rule_a.jsonz")).unwrap();
        std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
        std::fs::remove_dir_all(&pri_local).unwrap();
        pri_store.hot_set("config", "k", "final_ok").unwrap();
        let clean_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(clean_out.files_deleted, 2);
        assert_eq!(clean_out.config_changes, 1);
        assert!(!sec_cloud.join("rule_a.jsonz").exists());
        assert!(!sec_cloud.join("rule_b.jsonz").exists());
        assert!(sec_local.join("loc_1.jsonz").is_file(), "unprovided autoLocal must preserve existing rules");
        assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("final_ok"));

        pri_tok.cancel();
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn filesync_r1_crash_recovery_all_stages_and_mixed_versions() {
        let root = temp_test_dir("fs_r1_crash");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000005", "123456793");

        let p_mqtt = free_tcp_port();
        let p_fs = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456793".into();
        pri_cfg.identity.uid = "1000000005".into();
        pri_cfg.identity.miot_key = "0123456789abcdef".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = p_fs;
        pri_cfg.features.primary_automation = false;

        let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
        std::fs::create_dir_all(&pri_cloud).unwrap();
        let v1_a = make_test_jsonz("rule_a_v1");
        let v1_b = make_test_jsonz("rule_b_v1");
        std::fs::write(pri_cloud.join("rule_a.jsonz"), &v1_a).unwrap();
        std::fs::write(pri_cloud.join("rule_b.jsonz"), &v1_b).unwrap();

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        pri_store.hot_set("config", "k", "v1").unwrap();
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
        {
            let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
            sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
                .await
                .unwrap();
        }

        // Prepare v2 delta: update rule_a, add rule_c, delete rule_b, update config k="v2".
        let v2_a = make_test_jsonz("rule_a_v2");
        let v2_c = make_test_jsonz("rule_c_v2");
        std::fs::write(pri_cloud.join("rule_a.jsonz"), &v2_a).unwrap();
        std::fs::write(pri_cloud.join("rule_c.jsonz"), &v2_c).unwrap();
        std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
        pri_store.hot_set("config", "k", "v2").unwrap();

        // Pre-commit crash stages must ALL recover to 100% Old (v1) after restart!
        for fault in [
            FileSyncFault::AfterPrepare,
            FileSyncFault::AfterFirstFileWrite,
            FileSyncFault::AfterAllFilesBeforeCommit,
        ] {
            {
                let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
                assert!(
                    sync_filesync_psk_with_fault("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store, Some(fault))
                        .await
                        .is_err()
                );
            }
            let reopened = Arc::new(HubStore::open(&sec_data).unwrap());
            assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v1_a, "rollback failed for {fault:?}");
            assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), v1_b, "rollback failed for {fault:?}");
            assert!(!sec_cloud.join("rule_c.jsonz").exists(), "new rule leaked on rollback for {fault:?}");
            assert_eq!(reopened.hot_get("config", "k").unwrap().as_deref(), Some("v1"));
            assert!(!sec_data.join("local/filesync/txn").exists());
        }

        // Post-commit crash must recover cleanly to 100% New (v2) with prev_gen retained!
        {
            let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
            assert!(
                sync_filesync_psk_with_fault(
                    "127.0.0.1",
                    p_fs,
                    "DID=test",
                    b"0123456789abcdef",
                    &sec_store,
                    Some(FileSyncFault::AfterCommitBeforeCleanup)
                )
                .await
                .is_err()
            );
        }
        let reopened = Arc::new(HubStore::open(&sec_data).unwrap());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v2_a);
        assert_eq!(std::fs::read(sec_cloud.join("rule_c.jsonz")).unwrap(), v2_c);
        assert!(!sec_cloud.join("rule_b.jsonz").exists());
        assert_eq!(reopened.hot_get("config", "k").unwrap().as_deref(), Some("v2"));
        assert!(!sec_data.join("local/filesync/txn").exists());
        assert!(sec_data.join("local/filesync/prev_gen/manifest.json").is_file());

        // File-only change + post-commit crash (no config change) also commits deterministically!
        let v3_a = make_test_jsonz("rule_a_v3");
        std::fs::write(pri_cloud.join("rule_a.jsonz"), &v3_a).unwrap();
        assert!(
            sync_filesync_psk_with_fault(
                "127.0.0.1",
                p_fs,
                "DID=test",
                b"0123456789abcdef",
                &reopened,
                Some(FileSyncFault::AfterCommitBeforeCleanup)
            )
            .await
            .is_err()
        );
        let reopened2 = Arc::new(HubStore::open(&sec_data).unwrap());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v3_a);

        // Concurrent sync_filesync_psk batches serialize cleanly via filesync_lock.
        let v4_a = make_test_jsonz("rule_a_v4");
        std::fs::write(pri_cloud.join("rule_a.jsonz"), &v4_a).unwrap();
        let (r1, r2) = tokio::join!(
            sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &reopened2),
            sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &reopened2),
        );
        assert!(r1.is_ok() && r2.is_ok());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v4_a);

        // Mixed version 1: legacy v1 Primary payload (no version/dirs/complete) updates rule_a without pruning rule_c!
        let v1_mock_port = free_tcp_port();
        let mock_listener = tokio::net::TcpListener::bind(("127.0.0.1", v1_mock_port)).await.unwrap();
        let legacy_a = make_test_jsonz("rule_a_legacy");
        let legacy_sha = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&legacy_a))
        };
        let legacy_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(&legacy_a)
        };
        tokio::spawn(async move {
            if let Ok((tcp, _)) = mock_listener.accept().await {
                if let Ok((mut sess, _)) = crate::tls_psk::PskSession::accept(tcp, |_| Some(b"0123456789abcdef".to_vec())).await {
                    let _ = sess.read_app_chunk(1024).await;
                    let body = serde_json::json!({
                        "config": {"k": "v_legacy"},
                        "files": [{
                            "dir": "cloudGraphs",
                            "name": "rule_a.jsonz",
                            "sha256": legacy_sha,
                            "data_b64": legacy_b64,
                        }]
                    })
                    .to_string()
                    .into_bytes();
                    let _ = sess.write_all_app(&body).await;
                    sess.close().await;
                }
            }
        });
        let legacy_out = sync_filesync_psk_detailed("127.0.0.1", v1_mock_port, "DID=test", b"0123456789abcdef", &reopened2)
            .await
            .unwrap();
        assert_eq!(legacy_out.files_written, 1);
        assert_eq!(legacy_out.files_deleted, 0);
        assert!(sec_cloud.join("rule_c.jsonz").is_file(), "legacy v1 payload must never prune unlisted rules");
        assert_eq!(reopened2.hot_get("config", "k").unwrap().as_deref(), Some("v_legacy"));

        // Mixed version 2: Primary error snapshot sets ok=false, complete=false, files=null for legacy clients too.
        std::fs::create_dir_all(pri_cloud.join("bad_dir.jsonz")).unwrap();
        let snap = collect_filesync_snapshot(&pri_store);
        assert_eq!(snap["ok"], false);
        assert_eq!(snap["complete"], false);
        assert!(snap["files"].is_null());

        pri_tok.cancel();
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn filesync_p1c_100x_noop_zero_rewrites_and_single_item_delta() {
        use std::os::unix::fs::MetadataExt;

        let root = temp_test_dir("fs_p1c_noop");
        let pri_data = root.join("pri_data");
        let sec_data = root.join("sec_data");
        let id_dir = root.join("identity");
        let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000006", "123456794");

        let p_mqtt = free_tcp_port();
        let p_fs = free_tcp_port();
        let mut pri_cfg = NativeConfig::default();
        pri_cfg.identity.did = "123456794".into();
        pri_cfg.identity.uid = "1000000006".into();
        pri_cfg.identity.miot_key = "0123456789abcdef".into();
        pri_cfg.core.data_dir = pri_data.clone();
        pri_cfg.core.identity_dir = id_dir.clone();
        pri_cfg.ports.central_mqtt_tls = p_mqtt;
        pri_cfg.ports.filesync_tls_psk = p_fs;
        pri_cfg.features.primary_automation = false;

        let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
        std::fs::create_dir_all(&pri_cloud).unwrap();
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v1")).unwrap();
        std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();

        let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
        pri_store.hot_set("config", "k", "v1").unwrap();
        let pri_bus = Arc::new(MipsBus::new());
        let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let pri_tok = CancellationToken::new();
        let pri_task = tokio::spawn({
            let c = Arc::new(RwLock::new(pri_cfg));
            let b = Arc::clone(&pri_bus);
            let s = Arc::clone(&pri_store);
            let r = Arc::clone(&pri_role);
            let t = pri_tok.clone();
            async move { let _ = run_primary_failover(c, b, s, r, t).await; }
        });
        wait_tcp_ready(p_fs).await;

        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
        let fa = sec_cloud.join("rule_a.jsonz");
        let fb = sec_cloud.join("rule_b.jsonz");

        let init = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(init.files_written, 2);
        assert_eq!(init.config_changes, 1);

        let ino_a = std::fs::metadata(&fa).unwrap().ino();
        let ino_b = std::fs::metadata(&fb).unwrap().ino();
        let chg_0 = sec_store.hot_total_changes();
        let wal_0 = sec_store.hot_wal_bytes();
        let t0 = std::time::Instant::now();

        for i in 0..100 {
            let out: FileSyncOutcome = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
                .await
                .unwrap();
            assert_eq!(out.total_changes(), 0, "iter {i} had unexpected changes: {out:?}");
            assert!(!out.rules_changed());
        }
        let elapsed_ms = t0.elapsed().as_millis();
        let chg_delta = sec_store.hot_total_changes() - chg_0;
        let wal_delta = sec_store.hot_wal_bytes().saturating_sub(wal_0);
        println!("P1-C 100x_noop elapsed_ms={elapsed_ms} db_changes={chg_delta} wal_delta={wal_delta}");

        assert_eq!(std::fs::metadata(&fa).unwrap().ino(), ino_a);
        assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
        assert_eq!(chg_delta, 0);
        assert_eq!(wal_delta, 0);

        // Single rule change writes ONLY that rule and leaves rule_b & DB untouched.
        std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v2")).unwrap();
        let rule_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(rule_out.files_written, 1);
        assert_eq!(rule_out.files_deleted, 0);
        assert_eq!(rule_out.config_changes, 0);
        assert_ne!(std::fs::metadata(&fa).unwrap().ino(), ino_a);
        assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
        assert_eq!(sec_store.hot_total_changes() - chg_0, 0);

        // Single config change writes ONLY DB config and leaves BOTH rule inodes untouched.
        let ino_a2 = std::fs::metadata(&fa).unwrap().ino();
        pri_store.hot_set("config", "k", "v2").unwrap();
        let cfg_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(cfg_out.config_changes, 1);
        assert_eq!(cfg_out.files_written, 0);
        assert_eq!(cfg_out.files_deleted, 0);
        assert_eq!(std::fs::metadata(&fa).unwrap().ino(), ino_a2);
        assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
        assert_eq!(sec_store.hot_total_changes() - chg_0, 1);
        assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("v2"));

        pri_tok.cancel();
        let _ = pri_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_dep_cli_and_rust_log_parser() {
        assert_eq!(
            parse_cli(["xiaomihub", "run", "--config", "/etc/xh.toml"], Some("/data/options.json")).unwrap(),
            CliAction::Run(Commands::Run {
                config: PathBuf::from("/etc/xh.toml"),
                haos_options: Some(PathBuf::from("/data/options.json")),
            })
        );
        assert_eq!(
            parse_cli(["xiaomihub", "check", "--haos-options=/tmp/opts.json"], None).unwrap(),
            CliAction::Run(Commands::Check {
                config: PathBuf::from("config.local.toml"),
                haos_options: Some(PathBuf::from("/tmp/opts.json")),
            })
        );
        assert_eq!(
            parse_cli(["xiaomihub", "service-unit", "--platform", "linux", "--config=/a/b.toml"], None).unwrap(),
            CliAction::Run(Commands::ServiceUnit {
                platform: "linux".into(),
                config: PathBuf::from("/a/b.toml"),
            })
        );
        assert!(matches!(parse_cli(["xiaomihub", "--version"], None).unwrap(), CliAction::Print(s) if s.contains("xiaomihub")));
        assert!(parse_cli(["xiaomihub", "unknown"], None).is_err());

        let flt = RustLogFilter::parse("info,xiaomihub::ble=trace,xiaomihub=debug,hyper=warn");
        assert!(flt.allows("xiaomihub::ble::mesh", tracing::Level::TRACE));
        assert!(flt.allows("xiaomihub::primary", tracing::Level::DEBUG));
        assert!(!flt.allows("xiaomihub::primary", tracing::Level::TRACE));
        assert!(!flt.allows("hyper::proto", tracing::Level::INFO));
        assert!(flt.allows("hyper::proto", tracing::Level::WARN));
        assert!(flt.allows("other_crate", tracing::Level::INFO));
        assert!(!flt.allows("other_crate", tracing::Level::DEBUG));

        let tgt_only = RustLogFilter::parse("xiaomihub=debug");
        assert!(tgt_only.allows("xiaomihub::bus", tracing::Level::DEBUG));
        assert!(!tgt_only.allows("other", tracing::Level::INFO));
        assert!(tgt_only.allows("other", tracing::Level::ERROR));
    }
}
