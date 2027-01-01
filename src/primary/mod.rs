//! Lazy Primary Hub failover services.
//!
//! Zero Tokio tasks/sockets while running as Secondary (`ROLE_SECONDARY`).
//! Immediately activates upon failover (`ROLE_PRIMARY`) or standalone offline primary:
//! - mTLS `:18883` Primary MQTT 3.1.1 broker with MIPS TLV `hotDataSync/sync2` replication
//! - `devInfo` (`device_v4`), `hotDataSync`, `fileSync` TLS-PSK `:18873` server
//! - `appMsg_service` router, `lan_service`, `lightGroup_service`
//! - Native 11-node `.jsonz` DAG automation engine (`features.primary_automation`)
#![allow(unused_imports)]

pub mod appmsg;
pub mod automation;
pub mod geek;

use crate::bus::{topic_matches, MipsBus};
use crate::certs::{
    build_mtls_server_config, extract_leaf_cn_der, load_or_generate_central_certs,
    verify_peer_cert_did_strict, verify_peer_cert_uid_strict,
};
use crate::config::NativeConfig;
use crate::mips_wire::{pack_mips_message, unpack_mips_message};
use crate::secondary::mqtt_wire::{decode_mqtt_packet, encode_mqtt_packet, MqttPacket};
use crate::secondary::{apply_hotdata_delta, HubRoleState, ROLE_PRIMARY};
use crate::store::{DeviceRecord, HubStore};
use crate::tls_psk::PskSession;
use crate::util::{stop_task_grace, write_all_timed};
use anyhow::Result;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const MAX_PRIMARY_MQTT_RX_BYTES: usize = 4 * 1024 * 1024;
const MAX_PRIMARY_MQTT_CLIENTS: usize = 64;
const MAX_SUBS_PER_CLIENT: usize = 128;
const MAX_FILESYNC_CONCURRENT: usize = 4;

type PeerMap = Arc<Mutex<HashMap<u64, (String, Vec<String>, mpsc::Sender<Vec<u8>>)>>>;

struct PeerGuard {
    cid: u64,
    clients: PeerMap,
}

const MAX_FILESYNC_TOTAL_BYTES: usize = 6 * 1024 * 1024;
const MAX_FILESYNC_WIRE_BYTES: usize = 12 * 1024 * 1024;

#[inline]
fn is_active_primary(role_state: &HubRoleState, expected_epoch: u64) -> bool {
    role_state.get() == ROLE_PRIMARY && role_state.epoch() == expected_epoch
}

struct PrimaryRpcUnregGuard {
    bus: Arc<MipsBus>,
}

impl Drop for PrimaryRpcUnregGuard {
    fn drop(&mut self) {
        self.bus.unregister_rpc("local/devInfo/getInfo");
        self.bus.unregister_rpc("local/devInfo/devAdd");
        self.bus.unregister_rpc("local/appMsg/getDevList");
        self.bus.unregister_rpc("local/hotDataSync/pull");
        self.bus.unregister_rpc("local/hotDataSync/commit");
    }
}

pub(crate) fn is_allowed_secondary_sub_filter(filter: &str, peer_did: &str) -> bool {
    if filter.is_empty() || peer_did.is_empty() {
        return false;
    }
    if filter.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    filter == "master/#"
        || filter.starts_with("master/")
        || filter.starts_with("remote/")
        || filter
            .strip_prefix(peer_did)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn is_allowed_secondary_publish_topic(topic: &str, peer_did: &str) -> bool {
    if topic.is_empty() || peer_did.is_empty() {
        return false;
    }
    if topic.bytes().any(|b| b < 0x20 || b == 0x7f) || topic.contains('#') || topic.contains('+') {
        return false;
    }
    if topic.starts_with("local/")
        || topic.starts_with("remote/")
        || topic.ends_with("/hotDataSync/sync2")
    {
        return false;
    }
    if topic == "master/hotDataSync/secondaryReady" {
        return true;
    }
    topic
        .strip_prefix(peer_did)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrimaryRoleAction {
    None,
    Start,
    Stop,
}

pub(super) fn plan_primary_role_action(is_primary: bool, has_task: bool) -> PrimaryRoleAction {
    if is_primary && !has_task {
        PrimaryRoleAction::Start
    } else if !is_primary && has_task {
        PrimaryRoleAction::Stop
    } else {
        PrimaryRoleAction::None
    }
}

pub(super) fn take_role_drop_delta(
    counter: &std::sync::atomic::AtomicU64,
    last: &mut u64,
) -> u64 {
    let cur = counter.load(std::sync::atomic::Ordering::Relaxed);
    let delta = cur.saturating_sub(*last);
    *last = cur;
    delta
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_primary_role(
    cfg: &Arc<RwLock<NativeConfig>>,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    cancel: &CancellationToken,
    primary_task: &mut Option<(CancellationToken, tokio::task::JoinHandle<()>)>,
    restart_at: &mut Option<tokio::time::Instant>,
    backoff_ms: &mut u64,
    started_at: &mut Option<std::time::Instant>,
) {
    loop {
        let is_primary = role_state.get() == ROLE_PRIMARY;
        match plan_primary_role_action(is_primary, primary_task.is_some()) {
            PrimaryRoleAction::Start => {
                tracing::info!("Primary Hub promoted — activating full native Primary suite");
                *restart_at = None;
                *backoff_ms = 1000;
                *primary_task = Some(spawn_primary_task(cfg, bus, store, role_state, cancel));
                *started_at = Some(std::time::Instant::now());
                break;
            }
            PrimaryRoleAction::Stop => {
                *restart_at = None;
                if let Some((t, jh)) = primary_task.take() {
                    tracing::info!("Primary Hub yielded back to Secondary — stopping Primary suite");
                    stop_task_grace(t, jh, Duration::from_secs(2)).await;
                }
                // Re-check live role immediately after stop_task_grace in case a promotion flipped back during teardown.
            }
            PrimaryRoleAction::None => {
                if !is_primary {
                    *restart_at = None;
                }
                break;
            }
        }
    }
}

fn spawn_primary_task(
    cfg: &Arc<RwLock<NativeConfig>>,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    parent: &CancellationToken,
) -> (CancellationToken, tokio::task::JoinHandle<()>) {
    let tok = parent.child_token();
    let c2 = tok.clone();
    let cfg_c = Arc::clone(cfg);
    let bus_c = Arc::clone(bus);
    let store_c = Arc::clone(store);
    let role_c = Arc::clone(role_state);
    let expected_epoch = role_state.epoch();
    let jh = tokio::spawn(async move {
        if let Err(e) = run_primary_services(cfg_c, bus_c, store_c, role_c, expected_epoch, c2).await {
            tracing::error!(error = %e, "primary services exited with error");
        }
    });
    (tok, jh)
}

/// Lazy Primary Hub supervisor: waits silently while Secondary, starts Primary stack on promotion.
pub async fn run_primary_failover(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut role_rx, role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let mut last_role_drops = 0u64;
    let mut primary_task: Option<(CancellationToken, tokio::task::JoinHandle<()>)> = None;
    let mut restart_at: Option<tokio::time::Instant> = None;
    let mut backoff_ms: u64 = 1000;

    let mut started_at: Option<std::time::Instant> = None;
    if role_state.get() == ROLE_PRIMARY {
        primary_task = Some(spawn_primary_task(&cfg, &bus, &store, &role_state, &cancel));
        started_at = Some(std::time::Instant::now());
    }

    loop {
        let drop_delta = take_role_drop_delta(&role_drops, &mut last_role_drops);
        if drop_delta > 0 {
            tracing::warn!(
                dropped = drop_delta,
                current_role = role_state.get(),
                "primary failover missed selfRoleChange event(s); reconciling live role"
            );
            if !cancel.is_cancelled() {
                reconcile_primary_role(
                    &cfg,
                    &bus,
                    &store,
                    &role_state,
                    &cancel,
                    &mut primary_task,
                    &mut restart_at,
                    &mut backoff_ms,
                    &mut started_at,
                )
                .await;
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            join_res = async {
                match primary_task {
                    Some((_, ref mut jh)) => jh.await,
                    None => std::future::pending().await,
                }
            } => {
                primary_task = None;
                if cancel.is_cancelled() {
                    break;
                }
                if role_state.get() == ROLE_PRIMARY {
                    if started_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(30)) {
                        backoff_ms = 1000;
                    }
                    if let Err(e) = join_res {
                        tracing::error!(error = %e, backoff_ms, "primary services panicked; restarting");
                    } else {
                        tracing::warn!(backoff_ms, "primary services exited unexpectedly while ROLE_PRIMARY; restarting");
                    }
                    restart_at = Some(tokio::time::Instant::now() + Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(30_000);
                }
            }
            _ = async {
                match restart_at {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                restart_at = None;
                if role_state.get() == ROLE_PRIMARY && primary_task.is_none() && !cancel.is_cancelled() {
                    primary_task = Some(spawn_primary_task(&cfg, &bus, &store, &role_state, &cancel));
                    started_at = Some(std::time::Instant::now());
                }
            }
            Some(msg) = role_rx.recv() => {
                if &*msg.topic == "local/central/selfRoleChange" {
                    reconcile_primary_role(
                        &cfg,
                        &bus,
                        &store,
                        &role_state,
                        &cancel,
                        &mut primary_task,
                        &mut restart_at,
                        &mut backoff_ms,
                        &mut started_at,
                    )
                    .await;
                }
            }
        }
    }

    if let Some((t, jh)) = primary_task.take() {
        stop_task_grace(t, jh, Duration::from_secs(2)).await;
    }
    Ok(())
}

async fn run_primary_services(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    expected_epoch: u64,
    cancel: CancellationToken,
) -> Result<()> {
    let (did, uid, mqtt_port, fs_port, data_dir, identity_dir, enable_auto, enable_geek, miot_key) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.identity.did.clone(),
            g.identity.uid.clone(),
            g.ports.central_mqtt_tls,
            g.ports.filesync_tls_psk,
            g.core.data_dir.clone(),
            g.core.identity_dir.clone(),
            g.features.primary_automation,
            g.features.geek_engine,
            g.identity.miot_key.clone(),
        )
    };

    let (dd_c, id_c, uid_c, did_c) = (data_dir.clone(), identity_dir.clone(), uid.clone(), did.clone());
    let srv_cfg = tokio::task::spawn_blocking(move || -> Result<_> {
        let (ca_pem, dev_crt, dev_key) = load_or_generate_central_certs(&dd_c, &id_c, &uid_c, &did_c)?;
        build_mtls_server_config(&ca_pem, &dev_crt, &dev_key)
    })
    .await
    .map_err(|e| anyhow::anyhow!("primary cert init task panicked: {e}"))??;
    let acceptor = TlsAcceptor::from(srv_cfg);

    let clients: PeerMap = Arc::new(Mutex::new(HashMap::new()));

    let mut rpc_dev_get = bus.register_rpc("local/devInfo/getInfo");
    let mut rpc_dev_add = bus.register_rpc("local/devInfo/devAdd");
    let mut rpc_app_list = bus.register_rpc("local/appMsg/getDevList");
    let mut rpc_hds_pull = bus.register_rpc("local/hotDataSync/pull");
    let mut rpc_hds_commit = bus.register_rpc("local/hotDataSync/commit");
    let _rpc_unreg_guard = PrimaryRpcUnregGuard {
        bus: Arc::clone(&bus),
    };

    let store_rpc = Arc::clone(&store);
    let bus_rpc = Arc::clone(&bus);
    let clients_rpc = Arc::clone(&clients);
    let role_rpc = Arc::clone(&role_state);
    let rpc_tok = cancel.child_token();
    let rpc_tok_c = rpc_tok.clone();
    let rpc_handle = tokio::spawn(async move {
        let mut sync_seq: u32 = 1;
        loop {
            tokio::select! {
                _ = rpc_tok_c.cancelled() => break,
                Some((_req, rep)) = rpc_dev_get.recv() => {
                    let st_c = Arc::clone(&store_rpc);
                    let devs = tokio::task::spawn_blocking(move || st_c.list_devices().unwrap_or_default())
                        .await
                        .unwrap_or_default();
                    let _ = rep.send(json!({"result": devs}).to_string().into_bytes());
                }
                Some((req, rep)) = rpc_dev_add.recv() => {
                    if !is_active_primary(&role_rpc, expected_epoch) {
                        let _ = rep.send(br#"{"result":"error","error":"stale primary role"}"#.to_vec());
                        continue;
                    }
                    let st_c = Arc::clone(&store_rpc);
                    let req_c = req.clone();
                    let ok = tokio::task::spawn_blocking(move || {
                        serde_json::from_slice::<DeviceRecord>(&req_c)
                            .ok()
                            .is_some_and(|d| st_c.upsert_device(&d).is_ok())
                    })
                    .await
                    .unwrap_or(false);
                    if ok && is_active_primary(&role_rpc, expected_epoch) {
                        bus_rpc.publish("local/devInfo/devAdd", req);
                    }
                    let _ = rep.send(br#"{"result":"ok"}"#.to_vec());
                }
                Some((_req, rep)) = rpc_app_list.recv() => {
                    let st_c = Arc::clone(&store_rpc);
                    let devs = tokio::task::spawn_blocking(move || st_c.list_devices().unwrap_or_default())
                        .await
                        .unwrap_or_default();
                    let _ = rep.send(json!({"devList": devs}).to_string().into_bytes());
                }
                Some((req, rep)) = rpc_hds_pull.recv() => {
                    let tbl = serde_json::from_slice::<Value>(&req)
                        .ok()
                        .and_then(|v| v.get("table").and_then(|x| x.as_str()).map(str::to_string))
                        .unwrap_or_else(|| "appMsg".into());
                    let st_c = Arc::clone(&store_rpc);
                    let tbl_c = tbl.clone();
                    let dump = tokio::task::spawn_blocking(move || st_c.hot_dump(&tbl_c).unwrap_or_default())
                        .await
                        .unwrap_or_default();
                    let _ = rep.send(json!({"table": tbl, "items": dump}).to_string().into_bytes());
                }
                Some((req, rep)) = rpc_hds_commit.recv() => {
                    if !is_active_primary(&role_rpc, expected_epoch) {
                        let _ = rep.send(br#"{"result":"error","error":"stale primary role"}"#.to_vec());
                        continue;
                    }
                    let st_c = Arc::clone(&store_rpc);
                    let req_c = req.clone();
                    let commit_res: Result<usize> = tokio::task::spawn_blocking(move || {
                        serde_json::from_slice::<Value>(&req_c)
                            .map_err(anyhow::Error::from)
                            .and_then(|obj| apply_hotdata_delta(&st_c, &obj))
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("hotDataSync task failed: {e}")));
                    match commit_res {
                        Ok(applied) => {
                            if !is_active_primary(&role_rpc, expected_epoch) {
                                let _ = rep.send(br#"{"result":"error","error":"stale primary role"}"#.to_vec());
                                continue;
                            }
                            bus_rpc.publish("remote/hotDataSync/commit", req.clone());
                            let wire_legacy = encode_mqtt_packet(&MqttPacket::Publish {
                                topic: "remote/hotDataSync/commit".into(),
                                payload: req.clone(),
                                qos: 0,
                                packet_id: None,
                            });
                            let msg_id = sync_seq;
                            sync_seq = sync_seq.wrapping_add(1).max(1);
                            let mips_sync2 = pack_mips_message(msg_id, &req, None, "master");
                            let peers = clients_rpc.lock().unwrap_or_else(|e| e.into_inner());
                            for (peer_did, subs, ptx) in peers.values() {
                                let t_sync2 = (!peer_did.is_empty()).then(|| format!("{peer_did}/hotDataSync/sync2"));
                                let wants_sync2 = t_sync2
                                    .as_ref()
                                    .map(|ts| subs.iter().any(|f| topic_matches(f, ts)))
                                    .unwrap_or(false);
                                if wants_sync2 {
                                    if let Some(ts) = t_sync2 {
                                        if let Ok(wire2) = encode_mqtt_packet(&MqttPacket::Publish {
                                            topic: ts,
                                            payload: mips_sync2.clone(),
                                            qos: 0,
                                            packet_id: None,
                                        }) {
                                            let _ = ptx.try_send(wire2);
                                        }
                                    }
                                } else if subs.iter().any(|f| topic_matches(f, "remote/hotDataSync/commit")) {
                                    if let Ok(ref w) = wire_legacy {
                                        let _ = ptx.try_send(w.clone());
                                    }
                                }
                            }
                            let _ = rep.send(json!({"result":"ok","applied": applied}).to_string().into_bytes());
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "hotDataSync commit rejected; not forwarding");
                            let _ = rep.send(json!({"result":"error","error": e.to_string()}).to_string().into_bytes());
                        }
                    }
                }
            }
        }
    });

    let auto_tok = cancel.child_token();
    let auto_handle = if enable_auto {
        let st = Arc::clone(&store);
        let b = Arc::clone(&bus);
        let rs = Arc::clone(&role_state);
        let tok = auto_tok.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = automation::run_automation_daemon_fenced(st, b, Some((rs, expected_epoch)), enable_geek, tok).await {
                tracing::error!(error = %e, "primary automation daemon exited with error");
            }
        }))
    } else {
        None
    };

    // Native geek-graph engine: primary only, same role/epoch fence as the DAG daemon.
    let geek_tok = cancel.child_token();
    let geek_handle = if enable_geek {
        let st = Arc::clone(&store);
        let b = Arc::clone(&bus);
        let rs = Arc::clone(&role_state);
        let tok = geek_tok.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = geek::run_geek_engine_fenced(st, b, Some((rs, expected_epoch)), tok).await {
                tracing::error!(error = %e, "primary geek engine exited with error");
            }
        }))
    } else {
        None
    };

    // appMsg device RPC (`local/appMsg/rpcReq`, `local/appMsg/get`): primary only, same fence.
    let appmsg_tok = cancel.child_token();
    let appmsg_handle = appmsg::router().map(|router| {
        let b = Arc::clone(&bus);
        let rs = Arc::clone(&role_state);
        let tok = appmsg_tok.clone();
        tokio::spawn(async move {
            if let Err(e) = appmsg::run_appmsg_service_fenced(b, router, Some((rs, expected_epoch)), tok).await {
                tracing::error!(error = %e, "primary appMsg service exited with error");
            }
        })
    });

    let fs_store = Arc::clone(&store);
    let fs_tok = cancel.child_token();
    let fs_tok_c = fs_tok.clone();
    let trimmed_key = miot_key.trim();
    let fs_handle = if fs_port > 0 && !trimmed_key.is_empty() {
        let psk_secret = trimmed_key.as_bytes().to_vec();
        Some(tokio::spawn(async move {
            if let Err(e) = run_primary_filesync_server(fs_port, psk_secret, fs_store, fs_tok_c).await {
                tracing::debug!(error = %e, "primary filesync exited");
            }
        }))
    } else {
        if fs_port > 0 {
            tracing::warn!("identity.miot_key is empty; refusing to expose fileSync TLS-PSK server (fail-closed)");
        }
        None
    };

    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, mqtt_port))).await?;
    tracing::info!(port = mqtt_port, "Primary mTLS MQTT broker listening");
    let client_sem = Arc::new(tokio::sync::Semaphore::new(MAX_PRIMARY_MQTT_CLIENTS));
    let mut next_cid = 1u64;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let (tcp, _peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Primary MQTT listener accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                    tracing::warn!("Primary MQTT client cap ({MAX_PRIMARY_MQTT_CLIENTS}) reached; dropping connection");
                    drop(tcp);
                    continue;
                };
                let cid = next_cid;
                next_cid += 1;
                let acc = acceptor.clone();
                let cl_map = Arc::clone(&clients);
                let st_c = Arc::clone(&store);
                let bus_c = Arc::clone(&bus);
                let uid_peer = uid.clone();
                let c_tok = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_primary_mqtt_peer(cid, tcp, acc, cl_map, st_c, bus_c, uid_peer, c_tok).await;
                });
            }
        }
    }

    drop(listener);
    stop_task_grace(rpc_tok, rpc_handle, Duration::from_millis(500)).await;
    if let Some(h) = auto_handle {
        stop_task_grace(auto_tok, h, Duration::from_millis(500)).await;
    }
    if let Some(h) = appmsg_handle {
        stop_task_grace(appmsg_tok, h, Duration::from_millis(500)).await;
    }
    if let Some(h) = geek_handle {
        stop_task_grace(geek_tok, h, Duration::from_millis(1500)).await;
    }
    if let Some(h) = fs_handle {
        stop_task_grace(fs_tok, h, Duration::from_millis(500)).await;
    }
    Ok(())
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.cid);
    }
}

async fn primary_write_timed<S: AsyncWriteExt + Unpin>(tls: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(tls, buf, Duration::from_secs(5), "primary MQTT").await
}

#[allow(clippy::too_many_arguments)]
async fn handle_primary_mqtt_peer(
    cid: u64,
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    clients: PeerMap,
    store: Arc<HubStore>,
    bus: Arc<MipsBus>,
    expected_uid: String,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tls = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        r = tokio::time::timeout(Duration::from_secs(6), acceptor.accept(tcp)) => r??,
    };
    let peer_cn = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|leaf| extract_leaf_cn_der(leaf.as_ref()))
        .unwrap_or_default();
    if !verify_peer_cert_uid_strict(&peer_cn, &expected_uid) {
        tracing::warn!(cid, peer_cn = %peer_cn, expected_uid = %expected_uid, "rejecting mTLS client certificate: UID mismatch or unconfigured identity.uid");
        return Ok(());
    }
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
    clients.lock().unwrap_or_else(|e| e.into_inner()).insert(cid, (String::new(), Vec::new(), tx.clone()));
    let _peer_guard = PeerGuard {
        cid,
        clients: Arc::clone(&clients),
    };

    let mut rx_buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut peer_did = String::new();
    let mut idle_timeout = Duration::from_secs(120);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        while let Some((pkt, used)) = decode_mqtt_packet(&rx_buf)? {
            if used == rx_buf.len() {
                rx_buf.clear();
            } else {
                rx_buf.drain(..used);
            }
            if peer_did.is_empty() && !matches!(pkt, MqttPacket::Connect { .. }) {
                tracing::warn!(cid, peer_cn = %peer_cn, "rejecting MQTT packet before authenticated CONNECT");
                return Ok(());
            }
            match pkt {
                MqttPacket::Connect { client_id, keepalive, .. } => {
                    if !peer_did.is_empty() {
                        tracing::warn!(cid, peer_did = %peer_did, "rejecting duplicate MQTT CONNECT");
                        return Ok(());
                    }
                    let candidate = client_id.trim();
                    if candidate.is_empty()
                        || candidate.len() > 128
                        || candidate.eq_ignore_ascii_case("master")
                        || candidate.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'+' || b == b'#')
                    {
                        let _ = primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::ConnAck { code: 2 })?).await;
                        return Ok(());
                    }
                    if !verify_peer_cert_did_strict(&peer_cn, &expected_uid, candidate) {
                        tracing::warn!(
                            cid,
                            peer_cn = %peer_cn,
                            claimed_did = %candidate,
                            "rejecting MQTT CONNECT whose client_id does not match mTLS certificate CN"
                        );
                        let _ = primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::ConnAck { code: 5 })?).await;
                        return Ok(());
                    }
                    peer_did = candidate.to_string();
                    idle_timeout = if keepalive > 0 {
                        Duration::from_secs(((keepalive as u64) * 3 / 2).max(45))
                    } else {
                        Duration::from_secs(120)
                    };
                    if let Some(entry) = clients.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&cid) {
                        entry.0 = peer_did.clone();
                    }
                    primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::ConnAck { code: 0 })?)
                        .await?;
                }
                MqttPacket::Subscribe { packet_id, filters } => {
                    if peer_did.is_empty() {
                        return Ok(());
                    }
                    let mut codes = Vec::with_capacity(filters.len());
                    if let Some((_, subs, _)) = clients.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&cid) {
                        for f in filters {
                            if !is_allowed_secondary_sub_filter(&f, &peer_did) {
                                tracing::warn!(cid, peer_did = %peer_did, filter = %f, "rejecting unauthorized Secondary MQTT subscription");
                                codes.push(0x80);
                            } else if subs.contains(&f) {
                                codes.push(0x00);
                            } else if subs.len() < MAX_SUBS_PER_CLIENT {
                                subs.push(f);
                                codes.push(0x00);
                            } else {
                                codes.push(0x80);
                            }
                        }
                    } else {
                        codes.resize(filters.len(), 0x80);
                    }
                    primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::SubAck { packet_id, codes })?)
                        .await?;
                }
                MqttPacket::Publish { topic, payload, qos, packet_id } => {
                    if peer_did.is_empty() {
                        return Ok(());
                    }
                    if qos == 1 {
                        if let Some(pid) = packet_id {
                            primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PubAck { packet_id: pid })?)
                                .await?;
                        }
                    }
                    // Allowlist client-publishable MQTT topics; never forward local/*, remote/*, or foreign peer topics.
                    if !is_allowed_secondary_publish_topic(&topic, &peer_did) {
                        tracing::warn!(cid, peer_did = %peer_did, topic = %topic, "dropping unauthorized Secondary MQTT publish");
                        continue;
                    }
                    // Unpack MIPS TLV if Secondary sent official `master/hotDataSync/secondaryReady`
                    let inner_bytes = unpack_mips_message(&payload)
                        .map(|m| m.payload)
                        .unwrap_or_else(|| payload.clone());

                    if topic == "master/hotDataSync/secondaryReady" && !peer_did.is_empty() {
                        let st_c = Arc::clone(&store);
                        if let Ok(Ok(all)) = tokio::task::spawn_blocking(move || st_c.hot_dump_all_tables()).await {
                            let mut data_map = serde_json::Map::new();
                            for (tbl, kvs) in all {
                                let mut rep_obj = serde_json::Map::new();
                                for (k, v) in kvs {
                                    rep_obj.insert(k, Value::String(v));
                                }
                                data_map.insert(tbl, json!({"replace": rep_obj}));
                            }
                            let snap = json!({"clear": true, "data": data_map}).to_string().into_bytes();
                            let mips_snap = pack_mips_message(1, &snap, None, "master");
                            let target_topic = format!("{peer_did}/hotDataSync/sync2");
                            if let Ok(wire) = encode_mqtt_packet(&MqttPacket::Publish {
                                topic: target_topic,
                                payload: mips_snap,
                                qos: 0,
                                packet_id: None,
                            }) {
                                let _ = tx.try_send(wire);
                            }
                        }
                    }

                    bus.publish(&topic, inner_bytes);
                    {
                        let peers = clients.lock().unwrap_or_else(|e| e.into_inner());
                        let has_match = peers
                            .iter()
                            .any(|(&other_id, (_pdid, subs, _ptx))| {
                                other_id != cid && subs.iter().any(|f| topic_matches(f, &topic))
                            });
                        if has_match {
                            if let Ok(wire) = encode_mqtt_packet(&MqttPacket::Publish {
                                topic: topic.clone(),
                                payload,
                                qos: 0,
                                packet_id: None,
                            }) {
                                for (&other_id, (_pdid, subs, ptx)) in peers.iter() {
                                    if other_id != cid && subs.iter().any(|f| topic_matches(f, &topic)) {
                                        let _ = ptx.try_send(wire.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                MqttPacket::PingReq => {
                    primary_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PingResp)?)
                        .await?;
                }
                MqttPacket::Disconnect => {
                    return Ok(());
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep_until(last_rx + idle_timeout) => {
                tracing::debug!(cid, peer_did = %peer_did, "primary MQTT peer idle/keepalive timeout");
                break;
            }
            Some(out) = rx.recv() => {
                primary_write_timed(&mut tls, &out).await?;
            }
            n_res = tls.read(&mut tmp) => {
                let n = n_res?;
                if n == 0 {
                    break;
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() + n > MAX_PRIMARY_MQTT_RX_BYTES {
                    anyhow::bail!("primary MQTT rx buffer overflow");
                }
                rx_buf.extend_from_slice(&tmp[..n]);
            }
        }
    }

    Ok(())
}

/// Collect `config` + automation rule directories with explicit completeness status.
/// Any unreadable directory, non-regular rule entry, invalid filename, size overflow, or
/// mid-scan I/O error marks the snapshot incomplete (`ok=false`, `complete=false`, `files=null`)
/// so receivers never mistake a partial listing for an authoritative deletion manifest.
pub fn collect_filesync_snapshot(store: &HubStore) -> Value {
    collect_filesync_snapshot_filtered(store, None, true)
}

/// fileSync capability: the receiver understands geek rule `<id>.cfg` files.
/// A receiver advertises it in its request (`{"cmd":"list","caps":["cfg"]}`); only then are
/// `autoLocal/*.cfg` files sent and the payload marked with the same `caps`, which tells the
/// receiver it may prune `.cfg` files missing from the manifest. Receivers from 0.9.27 and
/// older reject `.cfg` names, so they never get one.
pub const FILESYNC_CAP_CFG: &str = "cfg";

/// Parse a fileSync request: requested dirs (None = all) and whether the receiver takes `.cfg`.
pub(crate) fn parse_filesync_request(chunk: &[u8]) -> (Option<Vec<String>>, bool) {
    let Ok(v) = serde_json::from_slice::<Value>(chunk) else {
        return (None, false);
    };
    let dirs = v
        .get("dirs")
        .and_then(|d| d.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>())
        .filter(|v| !v.is_empty());
    let with_cfg = v
        .get("caps")
        .and_then(|c| c.as_array())
        .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some(FILESYNC_CAP_CFG)));
    (dirs, with_cfg)
}

pub fn collect_filesync_snapshot_filtered(
    store: &HubStore,
    only_dirs: Option<&[String]>,
    with_cfg: bool,
) -> Value {
    let cfg_dump = match store.hot_dump("config") {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "version": 2,
                "ok": false,
                "complete": false,
                "config_complete": false,
                "error": format!("config dump failed: {e}"),
                "dirs": {},
                "files": Value::Null,
            });
        }
    };
    let cfg_wire_len = match serde_json::to_vec(&cfg_dump) {
        Ok(b) => b.len(),
        Err(e) => {
            return json!({
                "version": 2,
                "ok": false,
                "complete": false,
                "config_complete": false,
                "error": format!("config serialize failed: {e}"),
                "dirs": {},
                "files": Value::Null,
            });
        }
    };
    if cfg_wire_len > MAX_FILESYNC_WIRE_BYTES {
        return json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("config payload ({cfg_wire_len} bytes) exceeds 12 MiB wire limit"),
            "dirs": {},
            "files": Value::Null,
        });
    }

    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    let mut dirs_meta = serde_json::Map::new();
    let mut overall_err: Option<String> = None;

    let dirs = [
        ("cloudGraphs", store.data_dir.join("share/custom/automation/cloudGraphs")),
        ("autoLocal", store.data_dir.join("share/custom/autoLocal/graphs")),
    ];

    for (dir_tag, path) in dirs {
        if let Some(wanted) = only_dirs {
            if !wanted.is_empty() && !wanted.iter().any(|d| d == dir_tag) {
                dirs_meta.insert(
                    dir_tag.to_string(),
                    json!({"status": "not_provided", "count": 0}),
                );
                continue;
            }
        }
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                dirs_meta.insert(
                    dir_tag.to_string(),
                    json!({"status": "not_provided", "count": 0}),
                );
                continue;
            }
            Err(e) => {
                let msg = format!("stat {dir_tag} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            Ok(m) if m.file_type().is_symlink() => {
                let msg = format!("{dir_tag} must not be a symlink");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                let msg = format!("{dir_tag} is not a directory");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
        }

        let rd = match std::fs::read_dir(&path) {
            Ok(rd) => rd,
            Err(e) => {
                let msg = format!("read_dir {dir_tag} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
        };

        let mut candidates: Vec<(String, std::path::PathBuf)> = Vec::new();
        for ent_res in rd {
            let ent = match ent_res {
                Ok(ent) => ent,
                Err(e) => {
                    let msg = format!("read_dir entry in {dir_tag} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            let p = ent.path();
            let raw_name = ent.file_name();
            let name = match raw_name.to_str() {
                Some(s) => s,
                None => {
                    let lossy = raw_name.to_string_lossy();
                    if lossy.ends_with(".json") || lossy.ends_with(".jsonz") || lossy.ends_with(".cfg") {
                        let msg = format!("non-UTF-8 rule filename in {dir_tag}");
                        dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                        overall_err = Some(msg);
                        break;
                    }
                    continue;
                }
            };
            if name.starts_with('.') {
                continue;
            }
            let is_cfg = name.ends_with(".cfg");
            if !(name.ends_with(".jsonz") || name.ends_with(".json") || is_cfg) {
                continue;
            }
            // `.cfg` belongs to the geek engine (`autoLocal`) only, and goes only to receivers
            // that advertised support for it.
            if is_cfg && (!with_cfg || dir_tag != "autoLocal") {
                continue;
            }
            if !crate::secondary::safe_sync_filename(name) {
                let msg = format!("invalid rule filename {name} in {dir_tag}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            candidates.push((name.to_string(), p));
        }
        if overall_err.is_some() {
            break;
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut dir_count = 0usize;
        for (name, p) in candidates {
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("stat {dir_tag}/{name} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let msg = format!("{dir_tag}/{name} is not a regular file");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if meta.len() > automation::MAX_JSONZ_BYTES as u64 {
                let msg = format!("{dir_tag}/{name} exceeds 4 MiB limit");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if (total_bytes as u64).saturating_add(meta.len()) > MAX_FILESYNC_TOTAL_BYTES as u64 {
                let msg = format!("total fileSync payload exceeds 6 MiB limit at {dir_tag}/{name}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }

            let (file, _) = match crate::secondary::open_nofollow_read(&p) {
                Ok(pair) => pair,
                Err(e) => {
                    let msg = format!("open {dir_tag}/{name} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            if let Err(e) = file.take((automation::MAX_JSONZ_BYTES + 1) as u64).read_to_end(&mut bytes) {
                let msg = format!("read {dir_tag}/{name} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if bytes.len() > automation::MAX_JSONZ_BYTES {
                let msg = format!("{dir_tag}/{name} exceeds 4 MiB limit during read");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if total_bytes.saturating_add(bytes.len()) > MAX_FILESYNC_TOTAL_BYTES {
                let msg = "total fileSync payload exceeds 6 MiB limit during read".to_string();
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }

            total_bytes += bytes.len();
            dir_count += 1;
            let digest = hex::encode(Sha256::digest(&bytes));
            let data_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            entries.push(json!({
                "dir": dir_tag,
                "name": name,
                "sha256": digest,
                "data_b64": data_b64,
            }));
        }
        if overall_err.is_some() {
            break;
        }
        dirs_meta.insert(
            dir_tag.to_string(),
            json!({"status": "complete", "count": dir_count}),
        );
    }

    if let Some(err_msg) = overall_err {
        return json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": err_msg,
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        });
    }

    let mut snap = json!({
        "version": 2,
        "ok": true,
        "complete": true,
        "config_complete": true,
        "error": Value::Null,
        "config": cfg_dump,
        "dirs": Value::Object(dirs_meta.clone()),
        "files": entries,
    });
    if with_cfg {
        snap["caps"] = json!([FILESYNC_CAP_CFG]);
    }
    match serde_json::to_vec(&snap) {
        Ok(wire) if wire.len() <= MAX_FILESYNC_WIRE_BYTES => snap,
        Ok(wire) => json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("serialized fileSync snapshot ({} bytes) exceeds 12 MiB wire limit", wire.len()),
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        }),
        Err(e) => json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("serialize fileSync snapshot failed: {e}"),
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        }),
    }
}

async fn run_primary_filesync_server(
    port: u16,
    psk: Vec<u8>,
    store: Arc<HubStore>,
    cancel: CancellationToken,
) -> Result<()> {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).await?;
    let fs_sem = Arc::new(tokio::sync::Semaphore::new(MAX_FILESYNC_CONCURRENT));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => {
                let (tcp, _) = match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Primary fileSync listener accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&fs_sem).try_acquire_owned() else {
                    tracing::warn!("primary fileSync concurrency cap ({MAX_FILESYNC_CONCURRENT}) reached");
                    drop(tcp);
                    continue;
                };
                let psk_c = psk.clone();
                let st_c = Arc::clone(&store);
                let conn_tok = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let accept_res = tokio::select! {
                        _ = conn_tok.cancelled() => return,
                        r = tokio::time::timeout(
                            Duration::from_secs(6),
                            PskSession::accept(tcp, |_| Some(psk_c.clone())),
                        ) => r,
                    };
                    if let Ok(Ok((mut sess, _id))) = accept_res {
                        let (req_dirs, with_cfg): (Option<Vec<String>>, bool) = tokio::select! {
                            _ = conn_tok.cancelled() => {
                                let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                                return;
                            }
                            r = tokio::time::timeout(Duration::from_secs(5), sess.read_app_chunk(1024)) => match r {
                                Ok(Ok(chunk)) if !chunk.is_empty() => parse_filesync_request(&chunk),
                                _ => (None, false),
                            }
                        };
                        let body = tokio::select! {
                            _ = conn_tok.cancelled() => {
                                let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                                return;
                            }
                            r = tokio::task::spawn_blocking(move || {
                                serde_json::to_vec(&collect_filesync_snapshot_filtered(&st_c, req_dirs.as_deref(), with_cfg))
                                    .unwrap_or_default()
                            }) => r.unwrap_or_default(),
                        };
                        if conn_tok.is_cancelled() {
                            let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                            return;
                        }
                        tokio::select! {
                            _ = conn_tok.cancelled() => {}
                            _ = tokio::time::timeout(Duration::from_secs(15), sess.write_all_app(&body)) => {}
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(2), sess.close()).await;
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
