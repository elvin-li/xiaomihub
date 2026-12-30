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
            }
            cfg.hydrate_from_legacy_dirs();
            cfg.validate()?;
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
                let exe_q = escape_systemd_arg(&exe);
                let cfg_q = escape_systemd_arg(&cfg_abs);
                println!(
                    "[Unit]\nDescription=XiaomiHub Native Gateway\nAfter=network-online.target\n\n[Service]\nExecStart={exe_q} run --config {cfg_q}\nRestart=always\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target"
                );
            } else {
                let exe_x = escape_xml_text(&exe);
                let cfg_x = escape_xml_text(&cfg_abs);
                println!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>io.xiaomihub.native</string><key>ProgramArguments</key><array><string>{exe_x}</string><string>run</string><string>--config</string><string>{cfg_x}</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>"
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

fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_systemd_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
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
    // One routing place for device RPC: the geek engine calls it directly, the primary role also
    // serves it on `local/appMsg/rpcReq` / `local/appMsg/get`.
    let appmsg_router = primary::appmsg::AppMsgRouter::for_store(
        Arc::clone(&store),
        Arc::clone(&mesh_cmd_bus),
        Arc::clone(&link_hub),
    );
    primary::appmsg::install_router(Arc::clone(&appmsg_router));
    primary::appmsg::set_self_did(loaded.identity.did.trim().parse().unwrap_or(0));
    primary::geek::install_device_io(primary::geek::device::NativeDeviceIo::new(appmsg_router));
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
        let b = Arc::clone(&bus);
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
                Arc::clone(&b),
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
    let bus_drops = bus.dropped_messages();
    if bus_drops > 0 {
        tracing::warn!(dropped_messages = bus_drops, "MIPS bus experienced overflow drops during run");
    }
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
#[path = "main_integration_tests.rs"]
mod integration_tests;

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod test_rng;
