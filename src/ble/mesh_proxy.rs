//! Pure-Rust Bluetooth Mesh 1.0/2.0 & Xiaomi `0x038F` Vendor Model GATT Proxy Engine (`0x1828`).

use crate::ble::esphome::{
    EsphomeGattConn, EsphomeProxyPool, AD_UUID_MESH_BEACON, AD_UUID_MESH_MESSAGE,
};
use crate::ble::mesh_health::{
    classify_power_source, is_wifi_override_model, HealthMonitorConfig, LifeguardObserver,
    MeshHealthTracker, PowerSource, ProbeOutcome, TrafficSource,
};
use crate::ble::{BleStats, MeshSeqStore};
use crate::bus::MipsBus;
use crate::integrations::unihome_link::{LinkVal, UniHomeLinkHub};
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::{bail, Result};
pub use mesh_core::crypto::sar_encode;
pub use mesh_core::mesh_pdu::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub enum MeshOp {
    Set {
        did: String,
        siid: u8,
        piid: u8,
        value: Value,
        ack: bool,
    },
    Get {
        did: String,
        siid: u8,
        piid: u8,
    },
    Action {
        did: String,
        siid: u8,
        aiid: u8,
        in_params: Vec<Value>,
    },
}

#[derive(Debug)]
pub struct MeshCmdEnvelope {
    pub op: MeshOp,
    pub deadline: Instant,
    pub cancelled: Arc<AtomicBool>,
    pub reply: Option<oneshot::Sender<Result<()>>>,
}

impl MeshCmdEnvelope {
    pub fn is_expired(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || Instant::now() >= self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

struct EnvelopeCancelGuard {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for EnvelopeCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

/// Shared lock-free dispatcher connecting UniHome Link, HA MQTT, REST, and BLE Mesh TX loop.
#[derive(Default)]
pub struct MeshCommandBus {
    tx: RwLock<Option<mpsc::Sender<MeshCmdEnvelope>>>,
}

impl MeshCommandBus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn attach(&self, sender: Option<mpsc::Sender<MeshCmdEnvelope>>) {
        *self.tx.write().unwrap_or_else(|e| e.into_inner()) = sender;
    }

    pub async fn dispatch(&self, op: MeshOp) -> Result<()> {
        self.dispatch_with_timeout(op, Duration::from_secs(6)).await
    }

    pub async fn dispatch_with_timeout(&self, op: MeshOp, timeout: Duration) -> Result<()> {
        let sender = self
            .tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| anyhow::anyhow!("BLE Mesh proxy task not active"))?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut cancel_guard = EnvelopeCancelGuard {
            flag: Arc::clone(&cancelled),
            armed: true,
        };
        let deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::now() + timeout;
        let (rt, rr) = oneshot::channel();
        let env = MeshCmdEnvelope {
            op,
            deadline,
            cancelled: Arc::clone(&cancelled),
            reply: Some(rt),
        };
        if let Err(err) = tokio::time::timeout_at(tokio_deadline, sender.send(env)).await {
            let _ = err;
            bail!("BLE Mesh enqueue timed out");
        }
        let res = tokio::time::timeout_at(tokio_deadline, rr)
            .await
            .map_err(|_| anyhow::anyhow!("BLE Mesh dispatch timed out (caller gave up)"))?
            .map_err(|_| anyhow::anyhow!("BLE Mesh command handler dropped"))?;
        cancel_guard.armed = false;
        res
    }
}

/// Send EVERY SAR chunk in order, failing immediately if any intermediate chunk write fails.
pub async fn send_sar_chunks<F, Fut>(chunks: &[Vec<u8>], mut write_fn: F) -> Result<usize>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    if chunks.is_empty() {
        bail!("cannot transmit empty Mesh SAR chunk list");
    }
    let total = chunks.len();
    for (idx, pkt) in chunks.iter().enumerate() {
        write_fn(pkt.clone())
            .await
            .map_err(|e| anyhow::anyhow!("partial Mesh SAR write failed at chunk {}/{total}: {e}", idx + 1))?;
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Xiaomi 0x038F & SIG Mesh Opcode Codecs
// ---------------------------------------------------------------------------

pub fn encode_xiaomi_set(siid: u8, piid: u8, val: &Value, tid: u8, ack: bool) -> Result<Vec<u8>> {
    let mv = match val {
        Value::Bool(b) => MeshValue::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                MeshValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                let u32_v = u32::try_from(u).map_err(|_| {
                    anyhow::anyhow!("Xiaomi Mesh integer {u} out of 32-bit range for {siid}.{piid}")
                })?;
                MeshValue::Int(u32_v as i64)
            } else {
                MeshValue::Float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        other => bail!("unsupported Xiaomi Mesh property value type for {siid}.{piid}: {other}"),
    };
    encode_xiaomi_set_val(siid, piid, &mv, tid, ack)
}

pub fn encode_xiaomi_action(siid: u8, aiid: u8, tid: u8, in_params: &[Value]) -> Vec<u8> {
    let vals: Vec<MeshValue> = in_params
        .iter()
        .filter_map(|v| {
            if let Some(i) = v.as_i64() {
                Some(MeshValue::Int(i))
            } else {
                v.as_bool().map(MeshValue::Bool)
            }
        })
        .collect();
    encode_xiaomi_action_vals(siid, aiid, tid, &vals)
}

#[derive(Debug, Clone)]
pub struct MeshDeviceEntry {
    pub did: String,
    pub unicast: u16,
    pub mac: String,
    pub use_sig: bool,
    pub model: String,
    pub category: String,
}

#[derive(Default)]
pub struct MeshDeviceIndex {
    pub by_did: HashMap<String, MeshDeviceEntry>,
    pub by_unicast: HashMap<u16, String>,
}

impl MeshDeviceIndex {
    pub fn load(store: &HubStore) -> Self {
        let mut idx = Self::default();
        if let Ok(okeys) = store.load_offline_keys() {
            for item in &okeys.mesh_devices {
                let did = item
                    .get("did")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mac = item
                    .get("mac")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                let uni = item
                    .get("pri_address")
                    .or_else(|| item.get("unicast"))
                    .or_else(|| item.get("addr"))
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(parse_hex_or_dec_u16))
                    })
                    .unwrap_or(0) as u16;
                let use_sig = item.get("sig").and_then(|v| v.as_bool()).unwrap_or(false);
                let model = item
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let category = item
                    .get("category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !did.is_empty()
                    && uni > 0
                    && !did.starts_with("blt.")
                    && !did.starts_with("proxy.")
                    && !is_wifi_override_model(&model)
                {
                    idx.by_unicast.insert(uni, did.clone());
                    idx.by_did.insert(
                        did.clone(),
                        MeshDeviceEntry {
                            did,
                            unicast: uni,
                            mac,
                            use_sig,
                            model,
                            category,
                        },
                    );
                }
            }
        }
        idx
    }
}

fn parse_hex_or_dec_u16(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

const MAX_MESH_CANDS: usize = 64;

fn prune_and_cap_cands(
    proxy_cands: &mut HashMap<String, (i32, Instant)>,
    unprov_cands: &mut HashMap<String, (Instant, u16)>,
    now: Instant,
) {
    proxy_cands.retain(|_, (_, ts)| now.duration_since(*ts) <= Duration::from_secs(120));
    while proxy_cands.len() > MAX_MESH_CANDS {
        if let Some(worst) = proxy_cands
            .iter()
            .min_by_key(|(_, (rssi, ts))| (*rssi, *ts))
            .map(|(m, _)| m.clone())
        {
            proxy_cands.remove(&worst);
        } else {
            break;
        }
    }
    unprov_cands.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(120));
    while unprov_cands.len() > MAX_MESH_CANDS {
        if let Some(oldest) = unprov_cands
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(m, _)| m.clone())
        {
            unprov_cands.remove(&oldest);
        } else {
            break;
        }
    }
}

type ActiveProbe = (String, Instant, u64, Option<Instant>, (u32, u32), bool);

#[allow(clippy::too_many_arguments)]
async fn publish_decoded_mesh_event(
    ev: DecodedMeshEvent,
    decoder: &MeshDecoderState,
    seq_store: &mut MeshSeqStore,
    active_conn: &mut Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)>,
    dev_index: &MeshDeviceIndex,
    ble_stats: &BleStats,
    link_hub: &UniHomeLinkHub,
    bus: &MipsBus,
    health_tracker: &mut MeshHealthTracker,
    lifeguard: &mut LifeguardObserver,
    active_probe: &mut Option<ActiveProbe>,
) {
    if let Some(ref ack_params) = ev.ind_ack_params {
        let ack_pdu = encode_xiaomi_ind_ack(ack_params);
        if active_conn.is_some() {
            let _ = seq_store.ensure_headroom_async(8).await;
            let write_failed = if let Some((ref gatt, h_in, _)) = *active_conn {
                if let Ok(pks) =
                    build_access_tx_chunks(&decoder.keys, ev.src, &ack_pdu, seq_store, 7, gatt.mtu as usize)
                {
                    let gatt_ref = gatt;
                    send_sar_chunks(&pks, |p| async move {
                        gatt_ref.write_char(h_in, &p, false).await?;
                        tokio::time::sleep(Duration::from_millis(12)).await;
                        Ok(())
                    })
                    .await
                    .is_err()
                } else {
                    false
                }
            } else {
                false
            };
            if write_failed {
                if let Some((gatt, _, _)) = active_conn.take() {
                    gatt.disconnect().await;
                }
                ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
            }
        }
    }
    if let Some(did) = dev_index.by_unicast.get(&ev.src).cloned() {
        let now = Instant::now();
        lifeguard.record_rx(now);
        ble_stats.mesh_events_sent.fetch_add(1, Ordering::Relaxed);
        let link_props: Vec<(u32, u32, LinkVal)> = ev
            .props
            .into_iter()
            .map(|(s, p, v)| (s, p, LinkVal::from(v)))
            .collect();
        let cmd_key = link_props.first().map(|(s, p, _)| (*s, *p));
        let is_probe_reply = active_probe.as_ref().is_some_and(|(pd, ..)| pd == &did);
        if is_probe_reply {
            if let Some((_, t0, gen, tr, pcmd, pver)) = active_probe.take() {
                let rtt_ms = now.saturating_duration_since(t0).as_secs_f64() * 1000.0;
                lifeguard.record_tx_result(true, now, health_tracker.config.tx_fail_breaker_threshold, health_tracker.config.breaker_cooldown_s);
                if let Some(true) = health_tracker.record_probe_result(
                    &did,
                    ProbeOutcome::Responded,
                    Some(gen),
                    tr,
                    Some(rtt_ms),
                    None,
                    Some(pcmd),
                    pver,
                    now,
                ) {
                    link_hub.set_device_availability(&did, true);
                }
            }
        } else if health_tracker.record_seen(&did, TrafficSource::PassivePropEvent, now, None, None, cmd_key) {
            link_hub.set_device_availability(&did, true);
        }
        link_hub.publish_mesh_props(&did, &link_props);
        for (siid, piid, val) in &link_props {
            let payload = json!({
                "did": did,
                "siid": siid,
                "piid": piid,
                "value": val.to_json(),
            });
            bus.publish(
                &format!("local/appMsg/notify/iot/{did}"),
                payload.to_string().into_bytes(),
            );
        }
    }
}

#[derive(Clone)]
pub struct MeshAdvCandidate {
    pub mac: String,
    pub rssi: i32,
    pub local_name: String,
    pub svc_data_16: Vec<(u16, Vec<u8>)>,
    pub seen_at: Instant,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_mesh_proxy_manager(
    data_dir: PathBuf,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    esphome_pool: Arc<EsphomeProxyPool>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    mut adv_rx: mpsc::Receiver<MeshAdvCandidate>,
    ble_mode: String,
    proxy_rssi_min: i32,
    reconnect_secs: u64,
    proxy_filter: String,
    prov_enabled: bool,
    cancel: CancellationToken,
) {
    let st_init = Arc::clone(&store);
    let seq_path = data_dir.join("local/mesh_seq.json");
    let Some((okeys, keys, mut seq_store, dev_index)) = tokio::task::spawn_blocking(move || {
        let okeys = st_init.load_offline_keys().unwrap_or_default();
        let mut keys = MeshKeySet::from_hex(
            &okeys.mesh_netkey,
            &okeys.mesh_appkey,
            okeys.mesh_iv_index,
            0x0001,
        )?;
        let seq_store = MeshSeqStore::open(seq_path, keys.iv_index);
        keys.iv_index = keys.iv_index.max(seq_store.iv_index());
        let dev_index = MeshDeviceIndex::load(&st_init);
        Some((okeys, keys, seq_store, dev_index))
    })
    .await
    .unwrap_or(None)
    else {
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        mesh_cmd_bus.attach(None);
        return;
    };

    ble_stats.mesh_keys_ready.store(true, Ordering::Relaxed);
    ble_stats
        .mesh_dev_count
        .store(okeys.mesh_devices.len().max(dev_index.by_did.len()), Ordering::Relaxed);

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MeshCmdEnvelope>(64);
    mesh_cmd_bus.attach(Some(cmd_tx));

    let mut decoder = MeshDecoderState::new(keys.clone());
    let mut proxy_cands: HashMap<String, (i32, Instant)> = HashMap::new();
    let mut unprov_cands: HashMap<String, (Instant, u16)> = HashMap::new();
    let mut active_conn: Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)> = None;
    type PendingGattConnect = tokio::task::JoinHandle<Result<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>, i32)>>;
    let mut pending_connect: Option<(CancellationToken, PendingGattConnect)> = None;
    let reconnect_wait = Duration::from_secs(reconnect_secs.max(10));
    let mut last_connect_try: Option<Instant> = None;
    let mut health_tracker = MeshHealthTracker::new(HealthMonitorConfig::default());
    let mut lifeguard = LifeguardObserver::default();
    let mut mac_to_did: HashMap<String, String> = HashMap::new();
    let mut last_adv_health: HashMap<String, Instant> = HashMap::new();
    let mut active_probe: Option<ActiveProbe> = None;
    let mut last_probe_sent: Option<Instant> = None;
    let init_now = Instant::now();
    for entry in dev_index.by_did.values() {
        if entry.unicast == 0 || entry.did.starts_with("blt.") || entry.did.starts_with("proxy.") {
            continue;
        }
        if !entry.mac.is_empty() {
            mac_to_did.insert(entry.mac.clone(), entry.did.clone());
        }
        let ps = classify_power_source(&entry.model, &entry.category, false, false, false);
        health_tracker.register(&entry.did, ps, init_now, true);
        if !ps.is_passive_only() && (entry.use_sig || matches!(ps, PowerSource::Mains)) {
            health_tracker.register_probe_candidate(&entry.did, 2, 1, false);
        }
    }
    let mut health_tick = tokio::time::interval(Duration::from_secs(1));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_cand_prune = Instant::now();
    let proxy_filter_upper = proxy_filter.to_ascii_uppercase();
    let mut tid_counter: u8 = 1;

    loop {
        let connect_sleep_dur = if active_conn.is_none() && pending_connect.is_none() && !proxy_cands.is_empty() {
            Some(
                last_connect_try
                    .map(|t| reconnect_wait.saturating_sub(t.elapsed()))
                    .unwrap_or(Duration::ZERO),
            )
        } else {
            None
        };
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(cand) = adv_rx.recv() => {
                let now = Instant::now();
                lifeguard.record_rx(now);
                if !cand.mac.is_empty() {
                    if let Some(did) = mac_to_did.get(&cand.mac) {
                        let allow = last_adv_health
                            .get(did)
                            .is_none_or(|prev| now.duration_since(*prev) >= Duration::from_secs(5));
                        if allow {
                            last_adv_health.insert(did.clone(), now);
                            if health_tracker.record_seen(did, TrafficSource::PassiveBeacon, now, None, None, None) {
                                link_hub.set_device_availability(did, true);
                            }
                        }
                    }
                }
                let has_proxy_1828 = cand
                    .svc_data_16
                    .iter()
                    .any(|(u, d)| *u == SVC_MESH_PROXY && !d.is_empty());
                let fe95_prov_hint = cand
                    .svc_data_16
                    .iter()
                    .find_map(|(u, d)| (*u == 0xFE95).then(|| mesh_core::mibeacon::is_fe95_provisioned(d)).flatten());
                if (has_proxy_1828 || fe95_prov_hint == Some(true)) && !cand.mac.is_empty() {
                    unprov_cands.remove(&cand.mac);
                }
                for (u16_id, data) in &cand.svc_data_16 {
                    if *u16_id == SVC_MESH_PROXY && decoder.keys.matches_proxy_service_data(data) {
                        if !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        if cand.rssi >= proxy_rssi_min && (proxy_filter.is_empty() || cand.mac.contains(&proxy_filter_upper) || cand.local_name.contains(&proxy_filter)) {
                            proxy_cands.insert(cand.mac.clone(), (cand.rssi, now));
                        }
                    } else if *u16_id == AD_UUID_MESH_MESSAGE {
                        ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                        let events = decoder.ingest_network_pdu(data);
                        if !events.is_empty() && !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        for ev in events {
                            publish_decoded_mesh_event(
                                ev,
                                &decoder,
                                &mut seq_store,
                                &mut active_conn,
                                &dev_index,
                                &ble_stats,
                                &link_hub,
                                &bus,
                                &mut health_tracker,
                                &mut lifeguard,
                                &mut active_probe,
                            )
                            .await;
                        }
                    } else if *u16_id == AD_UUID_MESH_BEACON {
                        if decoder.ingest_mesh_beacon(data).is_some() {
                            if !cand.mac.is_empty() {
                                unprov_cands.remove(&cand.mac);
                            }
                            if decoder.keys.iv_index > seq_store.iv_index() {
                                if let Err(e) = seq_store.sync_iv_index_async(decoder.keys.iv_index).await {
                                    tracing::warn!(error = %e, "failed to persist advanced Mesh IV index from ADV beacon");
                                }
                            }
                        } else if !has_proxy_1828
                            && fe95_prov_hint != Some(true)
                            && data.len() >= 17
                            && data.first() == Some(&0x00)
                            && !cand.mac.is_empty()
                        {
                            unprov_cands.insert(cand.mac.clone(), (now, 0));
                        }
                    } else if *u16_id == 0xFE95 && data.len() >= 5 {
                        if let Ok(hdr) = mesh_core::mibeacon::parse_mibeacon_header(data) {
                            if hdr.provisioned_hint() == Some(true) {
                                unprov_cands.remove(&cand.mac);
                            } else if !has_proxy_1828 && hdr.is_mesh_unprovisioned() && !cand.mac.is_empty() {
                                unprov_cands.insert(cand.mac.clone(), (now, hdr.product_id));
                            }
                        }
                    } else if *u16_id == 0x1827
                        && !has_proxy_1828
                        && fe95_prov_hint != Some(true)
                        && data.len() >= 16
                        && !cand.mac.is_empty()
                    {
                        let pdid = u16::from_le_bytes([data[10], data[11]]);
                        unprov_cands.insert(cand.mac.clone(), (now, pdid));
                    }
                }
                if now.duration_since(last_cand_prune) >= Duration::from_secs(30)
                    || proxy_cands.len() > MAX_MESH_CANDS
                    || unprov_cands.len() > MAX_MESH_CANDS
                {
                    prune_and_cap_cands(&mut proxy_cands, &mut unprov_cands, now);
                    last_cand_prune = now;
                }
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);

                if prov_enabled {
                    if let Some((umac, (_, up_pdid))) = unprov_cands.iter().next().map(|(m, (t, p))| (m.clone(), (*t, *p))) {
                        if up_pdid > 0 && *ble_stats.mesh_prov_stage.read().unwrap_or_else(|e| e.into_inner()) == "idle" {
                            tracing::debug!(mac = %umac, pdid = up_pdid, "unprovisioned Mesh candidate tracked");
                        }
                    }
                }
            }
            Some(env) = cmd_rx.recv() => {
                if env.is_expired() {
                    tracing::debug!("dropping expired/cancelled BLE Mesh command before SEQ allocation");
                    if let Some(tx) = env.reply {
                        let _ = tx.send(Err(anyhow::anyhow!("BLE Mesh command expired before transmit")));
                    }
                    continue;
                }
                let allowed = ble_mode == "parallel" || role_state.get() == ROLE_PRIMARY;
                let res = if !allowed {
                    Err(anyhow::anyhow!("ERR_READONLY: secondary node cannot write Mesh"))
                } else {
                    tid_counter = tid_counter.wrapping_add(1);
                    let access_res: Result<Vec<u8>> = match &env.op {
                        MeshOp::Set { did, siid, piid, value, ack } => {
                            let use_sig = dev_index.by_did.get(did).map(|d| d.use_sig).unwrap_or(false);
                            if use_sig && *siid == 2 && *piid == 1 {
                                let on = match value {
                                    Value::Bool(b) => Ok(*b),
                                    Value::Number(n) if n.as_i64() == Some(0) => Ok(false),
                                    Value::Number(n) if n.as_i64() == Some(1) => Ok(true),
                                    other => Err(anyhow::anyhow!("unsupported SIG OnOff value: {other}")),
                                };
                                on.map(|b| encode_sig_onoff(b, tid_counter, *ack))
                            } else {
                                encode_xiaomi_set(*siid, *piid, value, tid_counter, *ack)
                            }
                        }
                        MeshOp::Get { siid, piid, .. } => Ok(encode_xiaomi_get(*siid, *piid)),
                        MeshOp::Action { siid, aiid, in_params, .. } => Ok(encode_xiaomi_action(*siid, *aiid, tid_counter, in_params)),
                    };
                    let target_did = match &env.op {
                        MeshOp::Set { did, .. } | MeshOp::Get { did, .. } | MeshOp::Action { did, .. } => did,
                    };
                    let dst = dev_index.by_did.get(target_did).map(|d| d.unicast).unwrap_or(0);
                    if dst == 0 {
                        Err(anyhow::anyhow!("unknown mesh unicast address for {target_did}"))
                    } else {
                        match access_res {
                            Err(e) => Err(e),
                            Ok(access) => {
                                let rem = env.remaining();
                                if rem.is_zero() || env.is_expired() {
                                    Err(anyhow::anyhow!("BLE Mesh command expired before transmit"))
                                } else if let Some((ref gatt, h_in, _)) = active_conn {
                                    let _ = seq_store.ensure_headroom_async(32).await;
                                    let mut drop_dead_conn = false;
                                    let mtu = gatt.mtu as usize;
                                    let tx_out = match build_access_tx_chunks(&decoder.keys, dst, &access, &mut seq_store, 7, mtu) {
                                        Ok(sar_pkts) => {
                                            let gatt_ref = gatt;
                                            let tx_fut = send_sar_chunks(&sar_pkts, |pkt| async move {
                                                gatt_ref.write_char(h_in, &pkt, false).await?;
                                                tokio::time::sleep(Duration::from_millis(12)).await;
                                                Ok(())
                                            });
                                            match tokio::time::timeout(rem, tx_fut).await {
                                                Ok(Ok(n)) => {
                                                    ble_stats.mesh_tx_pdus.fetch_add(n as u64, Ordering::Relaxed);
                                                    ble_stats.mesh_cmds_sent.fetch_add(1, Ordering::Relaxed);
                                                    Ok(())
                                                }
                                                Ok(Err(e)) => {
                                                    drop_dead_conn = true;
                                                    Err(e)
                                                }
                                                Err(_) => {
                                                    drop_dead_conn = true;
                                                    Err(anyhow::anyhow!(
                                                        "dispatched Mesh SAR write unconfirmed before deadline"
                                                    ))
                                                }
                                            }
                                        }
                                        Err(e) => Err(e),
                                    };
                                    if drop_dead_conn {
                                        if let Some((gatt, _, _)) = active_conn.take() {
                                            gatt.disconnect().await;
                                        }
                                        ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
                                    }
                                    tx_out
                                } else {
                                    let _ = seq_store.ensure_headroom_async(1).await;
                                    match seq_store.reserve(1).and_then(|adv_seq| {
                                        let enc = encrypt_access_payload(
                                            &decoder.keys.app_key,
                                            decoder.keys.iv_index,
                                            adv_seq,
                                            decoder.keys.uni_address,
                                            dst,
                                            &access,
                                            0,
                                        )?;
                                        let mut lt = vec![0x40 | (decoder.keys.aid & 0x3F)];
                                        lt.extend_from_slice(&enc);
                                        encrypt_network_pdu(
                                            &decoder.keys,
                                            false,
                                            7,
                                            adv_seq,
                                            decoder.keys.uni_address,
                                            dst,
                                            &lt,
                                            false,
                                        )
                                    }) {
                                        Ok(raw_net) => {
                                            match tokio::time::timeout(rem, esphome_pool.send_mesh_pdu_adv(&raw_net)).await {
                                                Ok(Ok(true)) => {
                                                    ble_stats.mesh_tx_pdus.fetch_add(1, Ordering::Relaxed);
                                                    ble_stats.mesh_cmds_sent.fetch_add(1, Ordering::Relaxed);
                                                    Ok(())
                                                }
                                                Ok(_) => Err(anyhow::anyhow!("no connected Mesh GATT proxy or send_mesh_pdu relay")),
                                                Err(_) => Err(anyhow::anyhow!("dispatched Mesh ADV relay unconfirmed before deadline")),
                                            }
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                            }
                        }
                    }
                };
                if let Some(tx) = env.reply {
                    if res.is_err() {
                        let cmd_did = match &env.op {
                            MeshOp::Set { did, .. }
                            | MeshOp::Get { did, .. }
                            | MeshOp::Action { did, .. } => Some(did.as_str()),
                        };
                        if let Some(did) = cmd_did {
                            health_tracker.submit_suspect_evidence(did, "control_timeout", Instant::now(), None);
                        }
                    }
                    let _ = tx.send(res);
                }
            }
            _ = health_tick.tick() => {
                let now = Instant::now();
                let proxy_up = active_conn.is_some();
                lifeguard.proxy_connected = proxy_up;
                if let Some((pd, t0, gen, tr, pcmd, pver)) = active_probe.as_ref() {
                    let timeout_s = health_tracker
                        .records
                        .get(pd)
                        .map(|r| health_tracker.probe_timeout_s(r))
                        .unwrap_or(health_tracker.config.probe_timeout_s);
                    if now.saturating_duration_since(*t0).as_secs_f64() >= timeout_s {
                        let pd = pd.clone();
                        let (gen, tr, pcmd, pver) = (*gen, *tr, *pcmd, *pver);
                        active_probe = None;
                        if let Some(rec) = health_tracker.records.get_mut(&pd) {
                            rec.probe_inflight = false;
                        }
                        let rx_ok = lifeguard.is_rx_healthy(
                            now,
                            health_tracker.config.scanner_stale_timeout_s,
                            health_tracker.has_active_devices(),
                        );
                        let outcome = if !proxy_up {
                            ProbeOutcome::ProxyDisconnected
                        } else if !rx_ok {
                            ProbeOutcome::ScannerUnhealthy
                        } else {
                            ProbeOutcome::NoResponse
                        };
                        if let Some(false) = health_tracker.record_probe_result(
                            &pd,
                            outcome,
                            Some(gen),
                            tr,
                            None,
                            None,
                            Some(pcmd),
                            pver,
                            now,
                        ) {
                            if health_tracker.is_device_offline_authoritative(&pd, proxy_up)
                                && dev_index.by_did.get(&pd).is_some_and(|e| e.unicast > 0)
                            {
                                link_hub.set_device_availability(&pd, false);
                            }
                        }
                    }
                }
                let (due_probes, newly_offline) = health_tracker.evaluate_due(now);
                for off_did in newly_offline {
                    if dev_index.by_did.get(&off_did).is_some_and(|e| e.unicast > 0) {
                        link_hub.set_device_availability(&off_did, false);
                    }
                }
                if active_probe.is_none()
                    && proxy_up
                    && !lifeguard.is_breaker_open(now)
                    && last_probe_sent.is_none_or(|t| {
                        now.duration_since(t).as_secs_f64() >= health_tracker.config.probe_min_interval_s
                    })
                {
                    if let Some(did) = due_probes.into_iter().next() {
                        if !(health_tracker.avalanche_detected()
                            && !lifeguard.is_rx_healthy(
                                now,
                                health_tracker.config.scanner_stale_timeout_s,
                                health_tracker.has_active_devices(),
                            ))
                        {
                            if let (Some(entry), Some(cmd)) = (
                                dev_index.by_did.get(&did),
                                health_tracker.select_probe_command(&did),
                            ) {
                                let pdu = encode_xiaomi_get(cmd.siid as u8, cmd.piid as u8);
                                let _ = seq_store.ensure_headroom_async(4).await;
                                let sent = if let Some((ref gatt, h_in, _)) = active_conn {
                                    if let Ok(pks) = build_access_tx_chunks(
                                        &decoder.keys,
                                        entry.unicast,
                                        &pdu,
                                        &mut seq_store,
                                        7,
                                        gatt.mtu as usize,
                                    ) {
                                        let gatt_ref = gatt;
                                        send_sar_chunks(&pks, |p| async move {
                                            gatt_ref.write_char(h_in, &p, false).await?;
                                            tokio::time::sleep(Duration::from_millis(12)).await;
                                            Ok(())
                                        })
                                        .await
                                        .is_ok()
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                                last_probe_sent = Some(now);
                                lifeguard.record_tx_result(
                                    sent,
                                    now,
                                    health_tracker.config.tx_fail_breaker_threshold,
                                    health_tracker.config.breaker_cooldown_s,
                                );
                                if sent {
                                    if let Some(rec) = health_tracker.records.get_mut(&did) {
                                        rec.probe_inflight = true;
                                        active_probe = Some((
                                            did,
                                            now,
                                            rec.generation,
                                            rec.last_trusted,
                                            (cmd.siid, cmd.piid),
                                            cmd.verified,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            n_res = async {
                match active_conn {
                    Some((_, _, ref mut rx)) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(chunk) = n_res {
                    ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                    let events = decoder.ingest_proxy_chunk(&chunk);
                    if decoder.keys.iv_index > seq_store.iv_index() {
                        if let Err(e) = seq_store.sync_iv_index_async(decoder.keys.iv_index).await {
                            tracing::warn!(error = %e, "failed to persist advanced Mesh IV index");
                        }
                    }
                    for ev in events {
                        publish_decoded_mesh_event(
                            ev,
                            &decoder,
                            &mut seq_store,
                            &mut active_conn,
                            &dev_index,
                            &ble_stats,
                            &link_hub,
                            &bus,
                            &mut health_tracker,
                            &mut lifeguard,
                            &mut active_probe,
                        )
                        .await;
                    }
                } else {
                    if let Some((gatt, _, _)) = active_conn.take() {
                        gatt.disconnect().await;
                    }
                    ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
                }
            }
            conn_res = async {
                match pending_connect {
                    Some((_, ref mut jh)) => jh.await,
                    None => std::future::pending().await,
                }
            } => {
                pending_connect = None;
                if let Ok(Ok((gatt, h_in, rx, rssi))) = conn_res {
                    if active_conn.is_some() {
                        gatt.disconnect().await;
                    } else {
                        let _ = seq_store.ensure_headroom_async(8).await;
                        match seq_store.reserve(1) {
                            Ok(fseq) => {
                                let mut filter_failed = false;
                                if let Ok(fpkts) = build_proxy_blacklist_filter(&decoder.keys, fseq, gatt.mtu as usize) {
                                    let gatt_ref = &gatt;
                                    if send_sar_chunks(&fpkts, |p| async move {
                                        gatt_ref.write_char(h_in, &p, false).await?;
                                        tokio::time::sleep(Duration::from_millis(12)).await;
                                        Ok(())
                                    })
                                    .await
                                    .is_err()
                                    {
                                        filter_failed = true;
                                    }
                                }
                                if filter_failed {
                                    gatt.disconnect().await;
                                } else {
                                    ble_stats.mesh_proxy_connected.store(true, Ordering::Relaxed);
                                    ble_stats.mesh_proxy_rssi.store(rssi, Ordering::Relaxed);
                                    active_conn = Some((gatt, h_in, rx));
                                    tracing::info!(rssi, "BLE Mesh GATT Proxy session active");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "refusing Mesh proxy filter setup: SEQ persistence failed");
                                gatt.disconnect().await;
                            }
                        }
                    }
                }
            }
            _ = async {
                match connect_sleep_dur {
                    Some(d) if d.is_zero() => {}
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let now = Instant::now();
                prune_and_cap_cands(&mut proxy_cands, &mut unprov_cands, now);
                last_cand_prune = now;
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);
                if active_conn.is_none() && pending_connect.is_none() && last_connect_try.is_none_or(|t| t.elapsed() >= reconnect_wait) {
                    if let Some((best_mac, (rssi, _))) = proxy_cands.iter().max_by_key(|(_, (r, _))| *r).map(|(m, (r, t))| (m.clone(), (*r, *t))) {
                        last_connect_try = Some(Instant::now());
                        let pool = Arc::clone(&esphome_pool);
                        let ctok = cancel.child_token();
                        let ctok_c = ctok.clone();
                        let jh = tokio::spawn(async move {
                            let gatt = tokio::select! {
                                _ = ctok_c.cancelled() => anyhow::bail!("cancelled"),
                                r = pool.connect_gatt(&best_mac, Duration::from_secs(12)) => r?,
                            };
                            let Some(c_in) = gatt.find_char(SVC_MESH_PROXY, CHAR_PROXY_DATA_IN) else {
                                gatt.disconnect().await;
                                anyhow::bail!("missing Mesh Proxy Data In char");
                            };
                            let Some(c_out) = gatt.find_char(SVC_MESH_PROXY, CHAR_PROXY_DATA_OUT) else {
                                gatt.disconnect().await;
                                anyhow::bail!("missing Mesh Proxy Data Out char");
                            };
                            let h_in = c_in.handle;
                            let h_out = c_out.handle;
                            let cccd = c_out.cccd_handle();
                            match gatt.start_notify(h_out, cccd).await {
                                Ok(rx) => Ok((gatt, h_in, rx, rssi)),
                                Err(e) => {
                                    gatt.disconnect().await;
                                    Err(e)
                                }
                            }
                        });
                        pending_connect = Some((ctok, jh));
                    }
                }
            }
        }
    }

    if let Some((ctok, jh)) = pending_connect.take() {
        crate::util::stop_task_grace(ctok, jh, Duration::from_millis(300)).await;
    }
    if let Some((gatt, _, _)) = active_conn.take() {
        gatt.disconnect().await;
    }
    ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
    mesh_cmd_bus.attach(None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes128_cmac;
    use crate::ble::SeqAllocator;

    #[test]
    fn mesh_network_proxy_config_and_access_roundtrip() {
        let netkey = *b"0123456789abcdef";
        let appkey = *b"fedcba9876543210";
        let keys = MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0001);

        // Proxy Blacklist config
        let proxy_chunks = build_proxy_blacklist_filter(&keys, 42, 23).unwrap();
        assert_eq!(proxy_chunks.len(), 1);
        let mut sar = ProxySarAssembler::default();
        let (mtype, raw_cfg) = sar.feed(&proxy_chunks[0]).unwrap();
        assert_eq!(mtype, PROXY_MSG_CONFIG);
        let dec_cfg = decrypt_network_pdu(&keys, &raw_cfg, true).unwrap();
        assert_eq!(dec_cfg.transport_pdu, &[PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST]);

        // Xiaomi 0x038F Set + Decode (segmented if long + unsegmented)
        let mut dec_state = MeshDecoderState::new(MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0022));
        let mut seqs = SeqAllocator::new(100);
        let set_pdu = encode_xiaomi_set(2, 1, &Value::Bool(true), 7, true).unwrap();
        assert_eq!(&set_pdu[..5], &[0xC3, 0x8F, 0x03, 2, 1]);
        let chunks = build_access_tx_chunks(&keys, 0x0022, &set_pdu, &mut seqs, 7, 23).unwrap();
        assert!(!chunks.is_empty());

        // Simulate status notification from node 0x0022 -> decrypt in dec_state
        let status_access = vec![0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 7, 1];
        let mut node_seqs = SeqAllocator::new(10);
        let node_keys = MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0022);
        let rx_chunks = build_access_tx_chunks(&node_keys, 0x0001, &status_access, &mut node_seqs, 5, 20).unwrap();
        let mut events = Vec::new();
        for c in &rx_chunks {
            events.extend(dec_state.ingest_proxy_chunk(c));
        }
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].src, 0x0022);
        assert_eq!(events[0].props[0].0, 2);
        assert_eq!(events[0].props[0].1, 1);
        assert_eq!(events[0].props[0].2, MeshValue::Bool(true));

        // SIG OnOff / Lightness / CTL roundtrip decode
        let ev_onoff = decode_access_pdu(0x0033, &[0x82, 0x04, 1]).unwrap();
        assert_eq!(ev_onoff.props[0], (2, 1, MeshValue::Bool(true)));
        let ev_ctl = decode_access_pdu(0x0033, &[0x82, 0x60, 0xFF, 0x7F, 0xA0, 0x0F]).unwrap();
        assert_eq!(ev_ctl.props[0].0, 2);
        assert_eq!(ev_ctl.props[1], (2, 3, MeshValue::Int(4000)));
    }

    #[test]
    fn mesh_secure_beacon_iv_update_and_segmentation() {
        let netkey = *b"0123456789abcdef";
        let appkey = *b"fedcba9876543210";
        let mut keys = MeshKeySet::new(netkey, appkey, 10, 0x0001);

        let mut beacon = vec![0x01u8, 0x00];
        beacon.extend_from_slice(&keys.network_id);
        beacon.extend_from_slice(&12u32.to_be_bytes());
        let auth = aes128_cmac(&keys.beacon_key, &beacon[1..14]);
        beacon.extend_from_slice(&auth[..8]);
        assert_eq!(keys.verify_and_apply_beacon(&beacon), Some(12));
        assert_eq!(keys.iv_index, 12);

        // Long segmented access message (> 15B encrypted)
        let mut rx_state = MeshDecoderState::new(MeshKeySet::new(netkey, appkey, 12, 0x0001));
        let sender_keys = MeshKeySet::new(netkey, appkey, 12, 0x0044);
        let mut seqs = SeqAllocator::new(1);
        let long_status = vec![0xC5, 0x8F, 0x03, 3, 2, 0x2A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let sar_chunks = build_access_tx_chunks(&sender_keys, 0x0001, &long_status, &mut seqs, 7, 23).unwrap();
        assert!(sar_chunks.len() >= 2);
        let mut out = Vec::new();
        for c in &sar_chunks {
            out.extend(rx_state.ingest_proxy_chunk(c));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].src, 0x0044);
    }

    #[tokio::test]
    async fn send_sar_chunks_rejects_partial_failure() {
        let pkts = vec![vec![1, 2], vec![3, 4], vec![5, 6]];
        let mut calls = 0usize;
        let res = send_sar_chunks(&pkts, |_pkt| {
            calls += 1;
            let cur = calls;
            async move {
                if cur == 2 {
                    bail!("simulated GATT write error");
                }
                Ok(())
            }
        })
        .await;
        assert!(res.is_err());
        assert_eq!(calls, 2);

        let ok_res = send_sar_chunks(&pkts, |_pkt| async { Ok(()) }).await;
        assert_eq!(ok_res.unwrap(), 3);
    }

    #[tokio::test]
    async fn expired_mesh_command_dropped_and_non_numeric_set_rejected() {
        // Unsupported string value must return Err instead of silently encoding 0.
        assert!(encode_xiaomi_set(2, 1, &json!("fixture"), 42, true).is_err());

        // Saturated queue + caller timeout must mark envelope expired so late dequeue drops it.
        let bus = MeshCommandBus::new();
        let (tx, mut rx) = mpsc::channel(1);
        bus.attach(Some(tx));
        // Occupy channel with 1 message.
        let b1 = Arc::clone(&bus);
        tokio::spawn(async move {
            let _ = b1
                .dispatch_with_timeout(
                    MeshOp::Get { did: "d1".into(), siid: 2, piid: 1 },
                    Duration::from_millis(200),
                )
                .await;
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let res = bus
            .dispatch_with_timeout(
                MeshOp::Get { did: "d2".into(), siid: 2, piid: 1 },
                Duration::from_millis(25),
            )
            .await;
        assert!(res.is_err());

        // Drain channel; if first/second arrives after expiry, remaining queued expired command is marked expired.
        tokio::time::sleep(Duration::from_millis(220)).await;
        let first = rx.recv().await.unwrap();
        assert!(first.is_expired());
    }

    #[tokio::test]
    async fn mesh_adv_0x2a_and_0x2b_publish_state_and_advance_iv() {
        let dir = std::env::temp_dir().join(format!("xh_mesh_adv_pub_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(HubStore::open(&dir).unwrap());
        let netkey_hex = "30313233343536373839616263646566";
        let appkey_hex = "66656463626139383736353433323130";
        let okeys_json = json!({
            "mesh_netkey": netkey_hex,
            "mesh_appkey": appkey_hex,
            "mesh_iv_index": 10,
            "mesh_devices": [{
                "did": "mesh_lamp_1",
                "mac": "AA:BB:CC:DD:EE:22",
                "pri_address": 34,
                "sig": false
            }]
        });
        std::fs::create_dir_all(dir.join("local")).unwrap();
        std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();

        let bus = Arc::new(MipsBus::new());
        let mut iot_rx = bus.subscribe("local/appMsg/notify/iot/#");
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let ble_stats = BleStats::new();
        let pool = EsphomeProxyPool::new();
        let mesh_bus = MeshCommandBus::new();
        let (adv_tx, adv_rx) = mpsc::channel(16);
        let tok = CancellationToken::new();

        let mgr = tokio::spawn({
            let d = dir.clone();
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let bs = Arc::clone(&ble_stats);
            let pl = Arc::clone(&pool);
            let mb = Arc::clone(&mesh_bus);
            let t = tok.clone();
            async move {
                run_mesh_proxy_manager(
                    d,
                    b,
                    s,
                    r,
                    lh,
                    bs,
                    pl,
                    mb,
                    adv_rx,
                    "auto".into(),
                    -85,
                    30,
                    String::new(),
                    false,
                    t,
                )
                .await;
            }
        });

        let netkey = *b"0123456789abcdef";
        let appkey = *b"fedcba9876543210";
        let keys10 = MeshKeySet::new(netkey, appkey, 10, 0x0001);

        // 1. Feed AD 0x2B Secure Network Beacon advancing IV index 10 -> 12
        let mut beacon = vec![0x01u8, 0x00];
        beacon.extend_from_slice(&keys10.network_id);
        beacon.extend_from_slice(&12u32.to_be_bytes());
        let auth = aes128_cmac(&keys10.beacon_key, &beacon[1..14]);
        beacon.extend_from_slice(&auth[..8]);
        adv_tx
            .send(MeshAdvCandidate {
                mac: "AA:BB:CC:DD:EE:22".into(),
                rssi: -52,
                local_name: String::new(),
                svc_data_16: vec![(AD_UUID_MESH_BEACON, beacon)],
                seen_at: Instant::now(),
            })
            .await
            .unwrap();

        let seq_path = dir.join("local/mesh_seq.json");
        let saved_seq: Value = {
            let mut found = None;
            for _ in 0..100 {
                if let Ok(raw) = std::fs::read_to_string(&seq_path) {
                    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                        if val["iv_index"] == 12 {
                            found = Some(val);
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            found.expect("local/mesh_seq.json should advance iv_index to 12")
        };
        assert_eq!(saved_seq["iv_index"], 12);

        // 2. Feed AD 0x2A encrypted Mesh Network PDU from node 0x0022 (siid=2, piid=1, val=true)
        let node_keys12 = MeshKeySet::new(netkey, appkey, 12, 0x0022);
        let status_access = vec![0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 7, 1];
        let enc_acc = encrypt_access_payload(&appkey, 12, 55, 0x0022, 0x0001, &status_access, 0).unwrap();
        let mut lt = vec![0x40 | (node_keys12.aid & 0x3F)];
        lt.extend_from_slice(&enc_acc);
        let raw_net = encrypt_network_pdu(&node_keys12, false, 5, 55, 0x0022, 0x0001, &lt, false).unwrap();

        adv_tx
            .send(MeshAdvCandidate {
                mac: String::new(),
                rssi: -50,
                local_name: String::new(),
                svc_data_16: vec![(AD_UUID_MESH_MESSAGE, raw_net)],
                seen_at: Instant::now(),
            })
            .await
            .unwrap();

        let bus_msg = tokio::time::timeout(Duration::from_secs(2), iot_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*bus_msg.topic, "local/appMsg/notify/iot/mesh_lamp_1");
        let ev_json: Value = serde_json::from_slice(&bus_msg.payload).unwrap();
        assert_eq!(ev_json["siid"], 2);
        assert_eq!(ev_json["piid"], 1);
        assert_eq!(ev_json["value"], true);

        let snap = link_hub.snapshot_devices_json();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0]["did"], "mesh_lamp_1");
        assert_eq!(snap[0]["props"]["2.1"], true);
        assert!(ble_stats.mesh_rx_pdus.load(Ordering::Relaxed) >= 1);
        assert!(ble_stats.mesh_events_sent.load(Ordering::Relaxed) >= 1);

        tok.cancel();
        let _ = mgr.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_index_skips_zero_unicast_blt_and_wifi_overrides() {
        let dir = std::env::temp_dir().join(format!("xh_mesh_idx_filter_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("local")).unwrap();
        let okeys_json = json!({
            "mesh_devices": [
                { "did": "mesh_ok", "mac": "AA:BB:CC:00:00:01", "pri_address": 16, "model": "lemesh.light.wy0c15" },
                { "did": "mesh_zero", "mac": "AA:BB:CC:00:00:02", "pri_address": 0, "model": "lemesh.light.wy0c15" },
                { "did": "blt.3.skip", "mac": "AA:BB:CC:00:00:03", "pri_address": 17, "model": "miaomiaoce.sensor_ht.t2" },
                { "did": "wifi_1", "mac": "AA:BB:CC:00:00:04", "pri_address": 18, "model": "jdjz.light.grf2" },
                { "did": "wifi_2", "mac": "AA:BB:CC:00:00:05", "pri_address": 19, "model": "xiaomi.light.lamp34" }
            ]
        });
        std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();
        let store = HubStore::open(&dir).unwrap();
        let idx = MeshDeviceIndex::load(&store);
        assert_eq!(idx.by_did.len(), 1);
        assert!(idx.by_did.contains_key("mesh_ok"));
        assert!(!idx.by_did.contains_key("mesh_zero"));
        assert!(!idx.by_did.contains_key("blt.3.skip"));
        assert!(!idx.by_did.contains_key("wifi_1"));
        assert!(!idx.by_did.contains_key("wifi_2"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
