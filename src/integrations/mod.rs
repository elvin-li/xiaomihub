//! Local integrations & UI: UniHome Link v1 (:18089 / link.sock), HA MQTT Discovery,
//! Geek Web UI (:18086 /centrallinkws/), and Web Management Console (:18088/identity).

pub mod geek_ui;
pub mod ha_mqtt;
pub mod luci_api;
pub mod luci_auth;
pub mod offline_qr;
pub mod unihome_link;

use crate::ble::mesh_proxy::MeshCommandBus;
use crate::ble::BleStats;
use crate::bus::MipsBus;
use crate::config::NativeConfig;
use crate::secondary::HubRoleState;
use crate::store::HubStore;
use crate::supervisor::Supervisor;
use crate::util::{http_response, json_resp};
use anyhow::{bail, Result};
use flate2::read::GzDecoder;
use geek_ui::GeekUiState;
use ha_mqtt::HaMqttStats;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use offline_qr::OfflineQrStore;
use serde_json::json;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use unihome_link::UniHomeLinkHub;

const MAX_HTTP_BODY: usize = 256 * 1024;
const MAX_LOGIN_BODY: usize = 4 * 1024;
const THROTTLE_FAIL_WINDOW: Duration = Duration::from_secs(120);
/// After a 413, keep reading (and discarding) the rest of the request body for at most this
/// long / this many bytes, so the socket is closed with no unread data and the kernel sends
/// FIN instead of RST (an RST can make the client lose the 413 response).
const OVERSIZE_DRAIN_MAX_TIME: Duration = Duration::from_secs(2);
const OVERSIZE_DRAIN_MAX_BYTES: u64 = 1024 * 1024;
const IDENTITY_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/console.html.gz"));

/// Run UniHome Link v1 (`link-tcp` `:18089` & `link.sock`).
pub async fn run_unihome_link(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    cancel: CancellationToken,
) -> Result<()> {
    unihome_link::run_unihome_link_server(cfg, bus, store, role_state, link_hub, cancel).await
}

/// Home Assistant 2026.12 MQTT Discovery & reverse control loop (`features.ha_mqtt`).
pub async fn run_ha_mqtt(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    ha_stats: Arc<HaMqttStats>,
    cancel: CancellationToken,
) -> Result<()> {
    ha_mqtt::run_ha_mqtt_bridge(cfg, bus, store, mesh_cmd_bus, ha_stats, cancel).await
}

/// Geek Web UI (:18086 role-aware landing, FDS CDN proxy, and `/centrallinkws/` WebSocket).
#[allow(clippy::too_many_arguments)]
pub async fn run_geek_ui(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    geek_state: Arc<GeekUiState>,
    cancel: CancellationToken,
) -> Result<()> {
    geek_ui::run_geek_ui_server(
        cfg,
        bus,
        store,
        role_state,
        link_hub,
        mesh_cmd_bus,
        geek_state,
        cancel,
    )
    .await
}

#[derive(Default)]
struct ThrottleSlot {
    failures: u32,
    last_fail: Option<Instant>,
    locked_until: Option<Instant>,
}

/// Per-IP rate limiter guarding non-loopback admin/passcode attempts against brute-force guessing.
pub(crate) struct LoginThrottle {
    by_ip: HashMap<IpAddr, ThrottleSlot>,
}

impl LoginThrottle {
    pub(crate) fn new() -> Self {
        Self { by_ip: HashMap::new() }
    }

    pub(crate) fn check(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.by_ip
            .get(&ip)
            .and_then(|s| s.locked_until)
            .is_some_and(|u| Instant::now() < u)
    }

    pub(crate) fn record_fail(&mut self, ip: IpAddr) {
        let now = Instant::now();
        let ip = ip.to_canonical();
        if self.by_ip.len() >= 1024 && !self.by_ip.contains_key(&ip) {
            self.by_ip.retain(|_, s| {
                s.locked_until.is_some_and(|u| u > now)
                    || s.last_fail
                        .is_some_and(|t| now.saturating_duration_since(t) < THROTTLE_FAIL_WINDOW)
            });
            if self.by_ip.len() >= 1024 {
                let victim = self
                    .by_ip
                    .iter()
                    .filter(|(_, s)| !s.locked_until.is_some_and(|u| u > now))
                    .min_by_key(|(_, s)| s.last_fail)
                    .or_else(|| {
                        self.by_ip
                            .iter()
                            .min_by_key(|(_, s)| s.locked_until.unwrap_or(now))
                    })
                    .map(|(k, _)| *k);
                if let Some(k) = victim {
                    self.by_ip.remove(&k);
                }
            }
        }
        let s = self.by_ip.entry(ip).or_default();
        if s.locked_until.is_some_and(|u| now >= u) {
            s.locked_until = None;
        }
        if s.locked_until.is_none()
            && s.last_fail
                .is_some_and(|t| now.saturating_duration_since(t) >= THROTTLE_FAIL_WINDOW)
        {
            s.failures = 0;
        }
        s.last_fail = Some(now);
        s.failures += 1;
        if s.failures >= 5 {
            s.locked_until = Some(now + Duration::from_secs(60));
            s.failures = 0;
        }
    }

    pub(crate) fn reset(&mut self, ip: IpAddr) {
        self.by_ip.remove(&ip.to_canonical());
    }
}

pub(crate) fn check_admin_auth(
    peer: SocketAddr,
    supplied: &str,
    expected: &str,
    thr: &mut LoginThrottle,
) -> std::result::Result<(), StatusCode> {
    let ip = peer.ip().to_canonical();
    if ip.is_loopback() {
        return Ok(());
    }
    if thr.check(ip) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if expected.is_empty() || !mesh_core::crypto::ct_eq(supplied.as_bytes(), expected.as_bytes()) {
        thr.record_fail(ip);
        return Err(StatusCode::UNAUTHORIZED);
    }
    thr.reset(ip);
    Ok(())
}

const MAX_WEB_CONNS: usize = 64;

/// Discard the remainder of an over-limit request body in a separate task, bounded by
/// `OVERSIZE_DRAIN_MAX_TIME` and roughly `OVERSIZE_DRAIN_MAX_BYTES` (plus at most one
/// in-flight frame). hyper writes the 413 as soon as the handler returns; while this task
/// still holds the body, hyper keeps reading it instead of closing with unread data. When the
/// task finishes or gives up, the body is dropped and hyper closes as before.
fn spawn_drain_oversized_body(mut body: Incoming) {
    tokio::spawn(async move {
        let _ = tokio::time::timeout(OVERSIZE_DRAIN_MAX_TIME, async {
            let mut left = OVERSIZE_DRAIN_MAX_BYTES;
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(data) = frame.into_data() {
                    let n = data.len() as u64;
                    if n >= left {
                        break;
                    }
                    left -= n;
                }
            }
        })
        .await;
    });
}

/// Web Management Console (:18088 `/identity`, LuCI `init_info`, `/api/status`, `/api/devices`, `/api/features`).
#[allow(clippy::too_many_arguments)]
pub async fn run_web_console(
    cfg: Arc<RwLock<NativeConfig>>,
    config_path: std::path::PathBuf,
    supervisor: Arc<Supervisor>,
    bus: Arc<MipsBus>,
    role_state: Arc<HubRoleState>,
    store: Arc<HubStore>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    ha_stats: Arc<HaMqttStats>,
    geek_state: Arc<GeekUiState>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    qr_store: Arc<OfflineQrStore>,
    cancel: CancellationToken,
) -> Result<()> {
    let (port, bind_str) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.ports.luci_http, g.core.luci_bind.clone())
    };
    if port == 0 {
        bail!("ports.luci_http cannot be 0 when web_console is enabled");
    }
    let bind_ip: IpAddr = if bind_str.trim().is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        bind_str
            .trim()
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    };
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
    tracing::info!(bind = %bind_ip, port, "Web Management Console listening at /identity");
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_WEB_CONNS));
    let throttle = Arc::new(tokio::sync::Mutex::new(LoginThrottle::new()));
    let stoks = Arc::new(tokio::sync::Mutex::new(luci_api::StokStore::new()));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let (tcp, peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Web console listener accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    tracing::warn!("Web console connection cap ({MAX_WEB_CONNS}) reached; dropping connection");
                    drop(tcp);
                    continue;
                };
                let io = TokioIo::new(tcp);
                let cfg_c = Arc::clone(&cfg);
                let cp_c = config_path.clone();
                let sup_c = Arc::clone(&supervisor);
                let bus_c = Arc::clone(&bus);
                let role_c = Arc::clone(&role_state);
                let st_c = Arc::clone(&store);
                let lh_c = Arc::clone(&link_hub);
                let bs_c = Arc::clone(&ble_stats);
                let hs_c = Arc::clone(&ha_stats);
                let gs_c = Arc::clone(&geek_state);
                let mb_c = Arc::clone(&mesh_cmd_bus);
                let qr_c = Arc::clone(&qr_store);
                let thr_c = Arc::clone(&throttle);
                let stok_c = Arc::clone(&stoks);
                let tok = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let svc = service_fn(move |req| {
                        handle_http(
                            req,
                            peer,
                            Arc::clone(&cfg_c),
                            cp_c.clone(),
                            Arc::clone(&sup_c),
                            Arc::clone(&bus_c),
                            Arc::clone(&role_c),
                            Arc::clone(&st_c),
                            Arc::clone(&lh_c),
                            Arc::clone(&bs_c),
                            Arc::clone(&hs_c),
                            Arc::clone(&gs_c),
                            Arc::clone(&mb_c),
                            Arc::clone(&qr_c),
                            Arc::clone(&thr_c),
                            Arc::clone(&stok_c),
                            port,
                        )
                    });
                    let conn = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = tok.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
                        }
                        _ = tokio::time::timeout(Duration::from_secs(120), &mut conn) => {}
                    }
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_http(
    req: Request<Incoming>,
    peer: SocketAddr,
    cfg: Arc<RwLock<NativeConfig>>,
    config_path: std::path::PathBuf,
    supervisor: Arc<Supervisor>,
    bus: Arc<MipsBus>,
    role_state: Arc<HubRoleState>,
    store: Arc<HubStore>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    ha_stats: Arc<HaMqttStats>,
    geek_state: Arc<GeekUiState>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    qr_store: Arc<OfflineQrStore>,
    throttle: Arc<tokio::sync::Mutex<LoginThrottle>>,
    stoks: Arc<tokio::sync::Mutex<luci_api::StokStore>>,
    listen_port: u16,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let raw_path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers().clone();

    let Some((tok, api, via_luci)) = luci_api::split_luci_path(&raw_path) else {
        return Ok(luci_api::json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "malformed path"}),
        ));
    };

    if method == Method::GET && api == "identity" && !via_luci {
        let ingress_base = luci_api::verified_ingress_path(peer, &headers);
        let wants_gzip = headers
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("gzip"))
            .unwrap_or(false);
        if wants_gzip && ingress_base.is_none() {
            return Ok(http_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                Bytes::from_static(IDENTITY_HTML_GZ),
                &[
                    ("content-encoding", "gzip"),
                    ("vary", "Accept-Encoding"),
                    ("cache-control", "no-store"),
                    ("x-content-type-options", "nosniff"),
                ],
            ));
        }
        let mut dec = GzDecoder::new(IDENTITY_HTML_GZ);
        let mut plain = Vec::with_capacity(68 * 1024);
        if dec.read_to_end(&mut plain).is_err() {
            return Ok(json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "console decompress failed"}),
            ));
        }
        if let Some(base) = ingress_base {
            let tag = format!("<script>window.__XH_INGRESS_BASE__=\"{base}\";</script>");
            if let Ok(mut html_str) = String::from_utf8(plain.clone()) {
                if let Some(pos) = html_str.find("<head>") {
                    html_str.insert_str(pos + 6, &tag);
                    plain = html_str.into_bytes();
                }
            }
        }
        return Ok(http_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            plain,
            &[
                ("vary", "Accept-Encoding"),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
            ],
        ));
    }

    if method == Method::GET && api == "api/xqsystem/init_info" {
        let (model, hw) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (g.identity.model.clone(), g.identity.hardware.clone())
        };
        let body = json!({
            "inited": 1,
            "model": model,
            "romversion": env!("CARGO_PKG_VERSION"),
            "hardware": if hw.is_empty() { "RD08" } else { &hw },
            "code": 0
        });
        return Ok(json_resp(StatusCode::OK, &body));
    }

    if method == Method::GET && api == "api/status" && !via_luci {
        if let Some(denied) = luci_auth::deny_identity_read(peer, &tok, &headers, &stoks).await {
            return Ok(denied);
        }
        let (flags, did, model, lan_ip) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                g.features.clone(),
                g.identity.did.clone(),
                g.identity.model.clone(),
                g.effective_lan_ip().to_string(),
            )
        };
        let modules = supervisor.snapshot();
        let master_did = role_state.master_did.read().unwrap_or_else(|e| e.into_inner()).clone();
        let master_ip = role_state.master_ip.read().unwrap_or_else(|e| e.into_inner()).clone();
        let st_c = Arc::clone(&store);
        let (dev_count, hot_counts) = tokio::task::spawn_blocking(move || {
            (st_c.device_count().unwrap_or(0), st_c.hot_table_counts())
        })
        .await
        .unwrap_or_default();

        let (bus_subs, bus_rpcs) = bus.counts();
        let bus_dropped = bus.dropped_messages();

        let body = json!({
            "role": role_state.get(),
            "role_epoch": role_state.epoch(),
            "role_name": role_state.role_name(),
            "did": did,
            "model": model,
            "lan_ip": lan_ip,
            "rss_kib": read_rss_kib(),
            "cloud_connected": role_state.cloud_connected.load(Ordering::Relaxed),
            "secondary_connected": role_state.connected_to_primary.load(Ordering::Relaxed),
            "master_did": master_did,
            "master_ip": master_ip,
            "last_sync_ts": role_state.last_sync_ts.load(Ordering::Relaxed),
            "bus": {
                "dropped_messages": bus_dropped,
                "subscribers": bus_subs,
                "rpc_handlers": bus_rpcs,
            },
            "ble": {
                "scanning": ble_stats.scanning.load(Ordering::Relaxed),
                "frames_rx": ble_stats.frames_rx.load(Ordering::Relaxed),
                "frames_decrypted": ble_stats.frames_decrypted.load(Ordering::Relaxed),
                "authed_devices": ble_stats.authed_devices.load(Ordering::Relaxed),
                "esphome_connected": ble_stats.esphome_connected.load(Ordering::Relaxed),
                "mesh_keys_ready": ble_stats.mesh_keys_ready.load(Ordering::Relaxed),
                "mesh_proxy_connected": ble_stats.mesh_proxy_connected.load(Ordering::Relaxed),
                "mesh_cmds_sent": ble_stats.mesh_cmds_sent.load(Ordering::Relaxed),
                "mesh_events_sent": ble_stats.mesh_events_sent.load(Ordering::Relaxed),
            },
            "ha_mqtt": {
                "connected": ha_stats.connected.load(Ordering::Relaxed),
                "entities_discovered": ha_stats.entities_discovered.load(Ordering::Relaxed),
                "published": ha_stats.published.load(Ordering::Relaxed),
                "commands_rx": ha_stats.commands_rx.load(Ordering::Relaxed),
                "commands_ok": ha_stats.commands_ok.load(Ordering::Relaxed),
                "commands_failed": ha_stats.commands_failed.load(Ordering::Relaxed),
            },
            "geek_cached_count": geek_state.cached_count.load(Ordering::Relaxed),
            "unihome_link": {
                "clients": link_hub.clients_count.load(Ordering::Relaxed),
                "subscribed": link_hub.subscribed_count.load(Ordering::Relaxed),
                "devices": link_hub.device_count(),
                "tx_frames": link_hub.tx_frames.load(Ordering::Relaxed),
                "rx_cmds": link_hub.rx_cmds.load(Ordering::Relaxed),
            },
            "store": {
                "devinfo_count": dev_count,
                "hotdata_counts": hot_counts,
            },
            "features": flags,
            "modules": modules,
        });
        return Ok(json_resp(StatusCode::OK, &body));
    }

    if method == Method::GET && api == "api/devices" && !via_luci {
        if let Some(denied) = luci_auth::deny_identity_read(peer, &tok, &headers, &stoks).await {
            return Ok(denied);
        }
        let devs = link_hub.snapshot_devices_json();
        return Ok(json_resp(StatusCode::OK, &json!({"count": devs.len(), "devices": devs})));
    }

    if method == Method::POST && api == "api/features" && !via_luci {
        if !luci_api::is_verified_ingress(peer, &headers) {
            if !luci_auth::csrf_ok(&headers, listen_port) {
                return Ok(json_resp(
                    StatusCode::FORBIDDEN,
                    &json!({"code": 403, "error": "cross-origin request rejected"}),
                ));
            }
            let expected = cfg.read().unwrap_or_else(|e| e.into_inner()).identity.admin_password.clone();
            let supplied = headers
                .get("x-xiaomihub-pass")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let mut thr = throttle.lock().await;
            if let Err(code) = check_admin_auth(peer, supplied, &expected, &mut thr) {
                let msg = if code == StatusCode::TOO_MANY_REQUESTS { "locked" } else { "auth required" };
                return Ok(json_resp(code, &json!({"error": msg})));
            }
            drop(thr);
        }

        let mut body = req.into_body();
        let body_bytes = match tokio::time::timeout(
            Duration::from_secs(15),
            Limited::new(&mut body, MAX_HTTP_BODY).collect(),
        )
        .await
        {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) if e.is::<LengthLimitError>() => {
                spawn_drain_oversized_body(body);
                return Ok(json_resp(StatusCode::PAYLOAD_TOO_LARGE, &json!({"error": "too large"})));
            }
            Ok(Err(_)) => return Ok(json_resp(StatusCode::BAD_REQUEST, &json!({"error": "bad body"}))),
            Err(_) => return Ok(json_resp(StatusCode::REQUEST_TIMEOUT, &json!({"error": "body read timeout"}))),
        };
        let Ok(flags) = serde_json::from_slice::<crate::config::FeatureFlags>(&body_bytes) else {
            return Ok(json_resp(StatusCode::BAD_REQUEST, &json!({"error": "invalid features JSON"})));
        };
        let snapshot_cfg = {
            let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
            g.features = flags.clone();
            g.clone()
        };
        let cp = config_path.clone();
        let _ = tokio::task::spawn_blocking(move || snapshot_cfg.save_atomic(&cp)).await;
        supervisor.reconcile(&flags).await;
        ble_stats.notify_cfg_changed();
        return Ok(json_resp(StatusCode::OK, &json!({"ok": true, "features": flags})));
    }

    let raw_body = if method == Method::POST {
        let is_login = api == "api/xqsystem/login";
        let is_luci_write = matches!(
            api.as_str(),
            "identity"
                | "api/save"
                | "api/mesh-reset"
                | "api/ble-gateway"
                | "api/ha-bridge"
                | "api/ha-mesh-cmd"
                | "api/unihome-link"
                | "api/offline-keys"
                | "api/geek-passcode"
                | "api/offline-ota"
                | "api/offline-qr"
        ) && (api == "identity" || !via_luci);
        if !is_login && !is_luci_write {
            return Ok(http_response(
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"not found"),
                &[],
            ));
        }
        let max_body = if is_login {
            if !luci_api::is_verified_ingress(peer, &headers)
                && !luci_auth::csrf_ok(&headers, listen_port)
            {
                let msg = "cross-origin request rejected";
                return Ok(luci_api::json_resp_val(
                    StatusCode::FORBIDDEN,
                    &json!({"code": 403, "error": msg, "msg": msg}),
                ));
            }
            MAX_LOGIN_BODY
        } else {
            if let Some(denied) =
                luci_auth::deny_identity_write(peer, &tok, &headers, listen_port, &stoks).await
            {
                return Ok(denied);
            }
            luci_api::MAX_LUCI_BODY
        };
        let mut body = req.into_body();
        match tokio::time::timeout(
            Duration::from_secs(15),
            Limited::new(&mut body, max_body).collect(),
        )
        .await
        {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) if e.is::<LengthLimitError>() => {
                spawn_drain_oversized_body(body);
                return Ok(luci_api::json_resp_val(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &json!({"code": 413, "error": "request body too large"}),
                ));
            }
            Ok(Err(_)) => {
                return Ok(luci_api::json_resp_val(
                    StatusCode::BAD_REQUEST,
                    &json!({"code": 400, "error": "bad body"}),
                ));
            }
            Err(_) => {
                return Ok(luci_api::json_resp_val(
                    StatusCode::REQUEST_TIMEOUT,
                    &json!({"code": 408, "error": "request body timeout"}),
                ));
            }
        }
    } else {
        Bytes::new()
    };

    if let Some(resp) = luci_api::dispatch_luci_route(
        &method,
        &api,
        &tok,
        via_luci,
        peer,
        &headers,
        &raw_body,
        listen_port,
        &cfg,
        &config_path,
        &supervisor,
        &role_state,
        &store,
        &link_hub,
        &ble_stats,
        &ha_stats,
        &geek_state,
        &mesh_cmd_bus,
        &qr_store,
        &throttle,
        &stoks,
    )
    .await
    {
        return Ok(resp);
    }

    Ok(http_response(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        Bytes::from_static(b"not found"),
        &[],
    ))
}

/// Read current process resident memory (RSS in KiB) with zero subprocesses.
pub fn read_rss_kib() -> u64 {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [i32; 2],
            system_time: [i32; 2],
            policy: i32,
            suspend_count: i32,
        }
        extern "C" {
            static mach_task_self_: u32;
            fn task_info(target_task: u32, flavor: i32, task_info_out: *mut i32, count: *mut u32) -> i32;
        }
        let mut info = MachTaskBasicInfo {
            virtual_size: 0,
            resident_size: 0,
            resident_size_max: 0,
            user_time: [0, 0],
            system_time: [0, 0],
            policy: 0,
            suspend_count: 0,
        };
        let mut count = (std::mem::size_of::<MachTaskBasicInfo>() / 4) as u32;
        let rc = unsafe { task_info(mach_task_self_, 20, &mut info as *mut _ as *mut i32, &mut count) };
        if rc == 0 {
            return info.resident_size / 1024;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for ln in s.lines() {
                if let Some(rest) = ln.strip_prefix("VmRSS:") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(kb) = tok.parse::<u64>() {
                            return kb;
                        }
                    }
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn login_throttle_canonicalizes_ipv6_and_preserves_lockouts_on_churn() {
        let mut thr = LoginThrottle::new();
        let v4: IpAddr = "192.168.1.50".parse().unwrap();
        let v6_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0x0132));
        for _ in 0..5 {
            thr.record_fail(v6_mapped);
        }
        assert!(thr.check(v4), "IPv4 and v4-mapped IPv6 must share lockout bucket");

        // Record an in-progress failure counter (failures = 1)
        let pending_ip: IpAddr = "192.168.1.51".parse().unwrap();
        thr.record_fail(pending_ip);

        // Churn > 1024 distinct IPs (unlocked single failures)
        for i in 0..1100u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8));
            thr.record_fail(ip);
        }
        assert!(thr.check(v4), "active lockout must never be evicted by unlocked IP churn");
        assert!(thr.by_ip.len() <= 1024);

        // Verify pending_ip is preserved until evicted in oldest-first order (it was added before 1100 churn IPs,
        // so it may be evicted when capacity hits 1024; verify active lockout specifically survived AND reset works).
        thr.reset(v6_mapped);
        assert!(!thr.check(v4));
    }

    #[test]
    fn login_throttle_keeps_in_progress_counters_under_capacity() {
        let mut thr = LoginThrottle::new();
        // Seed 1023 older unlocked IPs first
        for i in 0..1023u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8));
            thr.record_fail(ip);
        }
        let target: IpAddr = "203.0.113.10".parse().unwrap();
        for _ in 0..4 {
            thr.record_fail(target);
        }
        assert!(!thr.check(target));
        // 1025th distinct IP triggers retain + oldest-first eviction; target must survive with 4/5 failures
        let newcomer: IpAddr = "203.0.113.250".parse().unwrap();
        thr.record_fail(newcomer);
        assert_eq!(thr.by_ip.len(), 1024);
        thr.record_fail(target);
        assert!(thr.check(target), "in-progress 4/5 failure counter must survive capacity prune");
    }
}
