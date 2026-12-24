//! Pure-Rust Bluetooth Mesh 1.0/2.0 & Xiaomi `0x038F` Vendor Model GATT Proxy Engine (`0x1828`).
#![allow(unused_imports)]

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

struct EnvelopeCancelGuard {
    flag: Arc<AtomicBool>,
    armed: bool,
}

/// Shared lock-free dispatcher connecting UniHome Link, HA MQTT, REST, and BLE Mesh TX loop.
#[derive(Default)]
pub struct MeshCommandBus {
    tx: RwLock<Option<mpsc::Sender<MeshCmdEnvelope>>>,
}

#[derive(Debug, Clone)]
pub struct MeshDeviceEntry {
    pub did: String,
    pub unicast: u16,
    pub ele_num: u16,
    pub mac: String,
    pub use_sig: bool,
    pub model: String,
    pub category: String,
}

#[derive(Default)]
pub struct MeshDeviceIndex {
    pub by_did: HashMap<String, MeshDeviceEntry>,
    /// Maps primary and secondary element unicast addresses to `(did, elem_idx)`.
    pub by_unicast: HashMap<u16, (String, u16)>,
}

const MAX_MESH_CANDS: usize = 64;
const PROXY_MAX_BACKOFF_SECS: u64 = 180;
const IND_ACK_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const PROXY_WRITE_TIMEOUT: Duration = Duration::from_secs(3);

type ActiveProbe = (String, Instant, u64, Option<Instant>, (u32, u32), bool);

#[derive(Clone)]
pub struct MeshAdvCandidate {
    pub mac: String,
    pub rssi: i32,
    pub local_name: String,
    pub svc_data_16: Vec<(u16, Vec<u8>)>,
    pub seen_at: Instant,
}

impl MeshCmdEnvelope {
    pub fn is_expired(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || Instant::now() >= self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

impl Drop for EnvelopeCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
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

/// Send every SAR chunk within a total wall-clock timeout so stalled GATT writes cannot hang callers.
pub(super) async fn send_sar_chunks_timed<F, Fut>(
    chunks: &[Vec<u8>],
    timeout: Duration,
    write_fn: F,
) -> Result<usize>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    tokio::time::timeout(timeout, send_sar_chunks(chunks, write_fn))
        .await
        .map_err(|_| anyhow::anyhow!("Mesh proxy SAR write timed out after {timeout:?}"))?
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

pub fn encode_mesh_set_for_entry(
    entry: Option<&MeshDeviceEntry>,
    siid: u8,
    piid: u8,
    value: &Value,
    tid: u8,
    ack: bool,
    ct_elem_idx: u16,
) -> Result<(u16, Vec<u8>)> {
    let dst_base = entry.map(|d| d.unicast).unwrap_or(0);
    if dst_base == 0 {
        let label = entry.map(|d| d.did.as_str()).unwrap_or("unknown");
        bail!("unknown mesh unicast address for {label}");
    }
    let ele_num = entry.map(|d| d.ele_num.max(1)).unwrap_or(1);
    let use_sig = entry.is_some_and(|d| d.use_sig);
    if use_sig {
        if piid == 1 && siid >= 2 && u16::from(siid - 2) < ele_num {
            let on = match value {
                Value::Bool(b) => *b,
                Value::Number(n) if n.as_i64() == Some(0) => false,
                Value::Number(n) if n.as_i64() == Some(1) => true,
                other => bail!("unsupported SIG OnOff value: {other}"),
            };
            let elem_offset = if dst_base >= 0xC000 { 0 } else { u16::from(siid - 2) };
            return Ok((dst_base.saturating_add(elem_offset), encode_sig_onoff(on, tid, ack)));
        }
        if siid == 2 && piid == 2 {
            let raw_num = value
                .as_i64()
                .or_else(|| value.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
                .ok_or_else(|| anyhow::anyhow!("unsupported SIG Lightness value: {value}"))?;
            let pct = raw_num.clamp(0, 100) as u8;
            let pct_scale = entry.is_some_and(|d| mesh_core::is_pct_sig_lightness_model(&d.model));
            let raw_l = pct_to_sig_lightness(pct, pct_scale);
            return Ok((dst_base, encode_sig_lightness(raw_l, tid, ack)));
        }
        if siid == 2 && piid == 3 {
            let raw_k = value
                .as_i64()
                .or_else(|| value.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
                .ok_or_else(|| anyhow::anyhow!("unsupported SIG CTL temperature value: {value}"))?;
            let temp_k = raw_k.clamp(800, 20_000) as u16;
            let elem_offset = if dst_base >= 0xC000 || ct_elem_idx >= ele_num {
                0
            } else {
                ct_elem_idx
            };
            return Ok((
                dst_base.saturating_add(elem_offset),
                encode_sig_ctl_temp(temp_k, 0, tid, ack),
            ));
        }
        if siid == 2 && piid == 4 {
            let rgb = value
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("unsupported SIG RGB24 value: {value}"))?;
            let (hue16, sat16, light16) = mesh_core::rgb24_to_hsl16((rgb & 0xFF_FFFF) as u32);
            return Ok((dst_base, encode_sig_hsl(light16, hue16, sat16, tid, ack)));
        }
    }
    Ok((dst_base, encode_xiaomi_set(siid, piid, value, tid, ack)?))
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
                let ele_num = item
                    .get("ele_num")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                    })
                    .unwrap_or(1)
                    .clamp(1, 16) as u16;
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
                    let span = if uni >= 0xC000 { 1 } else { ele_num };
                    for eidx in 0..span {
                        let addr = uni.saturating_add(eidx);
                        if eidx == 0 || !idx.by_unicast.contains_key(&addr) {
                            idx.by_unicast.insert(addr, (did.clone(), eidx));
                        }
                    }
                    idx.by_did.insert(
                        did.clone(),
                        MeshDeviceEntry {
                            did,
                            unicast: uni,
                            ele_num,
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

fn should_accept_proxy_cand(
    mac: &str,
    rssi: i32,
    rssi_min: i32,
    filter: &str,
    filter_upper: &str,
    local_name: &str,
) -> bool {
    !mac.is_empty()
        && rssi >= rssi_min
        && (filter.is_empty() || mac.contains(filter_upper) || local_name.contains(filter))
}

fn select_best_proxy_candidate(
    proxy_cands: &HashMap<String, (i32, Instant)>,
    fail_backoff: &HashMap<String, (u32, Instant)>,
    now: Instant,
) -> Option<(String, i32)> {
    proxy_cands
        .iter()
        .filter(|(mac, _)| {
            !mac.is_empty()
                && fail_backoff
                    .get(*mac)
                    .is_none_or(|(_, until)| now >= *until)
        })
        .max_by_key(|(_, (rssi, _))| *rssi)
        .map(|(mac, (rssi, _))| (mac.clone(), *rssi))
}

fn next_proxy_connect_delay(
    proxy_cands: &HashMap<String, (i32, Instant)>,
    fail_backoff: &HashMap<String, (u32, Instant)>,
    last_connect_try: Option<Instant>,
    reconnect_wait: Duration,
    now: Instant,
) -> Option<Duration> {
    if proxy_cands.is_empty() {
        return None;
    }
    let global_wait = last_connect_try
        .map(|t| reconnect_wait.saturating_sub(now.saturating_duration_since(t)))
        .unwrap_or(Duration::ZERO);
    if select_best_proxy_candidate(proxy_cands, fail_backoff, now).is_some() {
        return Some(global_wait);
    }
    let next_cd = proxy_cands
        .keys()
        .filter(|mac| !mac.is_empty())
        .filter_map(|mac| fail_backoff.get(mac).map(|(_, until)| *until))
        .min()
        .map(|until| until.saturating_duration_since(now))?;
    Some(global_wait.max(next_cd))
}

fn record_proxy_connect_failure(
    fail_backoff: &mut HashMap<String, (u32, Instant)>,
    mac: &str,
    base_wait: Duration,
    now: Instant,
) -> Duration {
    if mac.is_empty() {
        return base_wait;
    }
    let entry = fail_backoff.entry(mac.to_string()).or_insert((0, now));
    entry.0 = entry.0.saturating_add(1);
    let mult = 1u32 << entry.0.saturating_sub(1).min(5);
    let base = base_wait.max(Duration::from_secs(10));
    let cooldown = base
        .saturating_mul(mult)
        .min(Duration::from_secs(PROXY_MAX_BACKOFF_SECS));
    entry.1 = now + cooldown;
    cooldown
}

fn prune_proxy_fail_backoff(
    fail_backoff: &mut HashMap<String, (u32, Instant)>,
    proxy_cands: &HashMap<String, (i32, Instant)>,
    now: Instant,
) {
    fail_backoff.retain(|mac, (_, until)| *until > now || proxy_cands.contains_key(mac));
    while fail_backoff.len() > MAX_MESH_CANDS {
        if let Some(soonest) = fail_backoff
            .iter()
            .min_by_key(|(_, (_, until))| *until)
            .map(|(m, _)| m.clone())
        {
            fail_backoff.remove(&soonest);
        } else {
            break;
        }
    }
}

async fn drop_active_conn(
    active_conn: &mut Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)>,
    ble_stats: &BleStats,
    health_tracker: &mut MeshHealthTracker,
    lifeguard: &mut LifeguardObserver,
    active_probe: &mut Option<ActiveProbe>,
) {
    if let Some((gatt, _, _)) = active_conn.take() {
        gatt.disconnect().await;
    }
    ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
    lifeguard.proxy_connected = false;
    if let Some((pd, _, gen, tr, pcmd, pver)) = active_probe.take() {
        if let Some(rec) = health_tracker.records.get_mut(&pd) {
            rec.probe_inflight = false;
        }
        let now = Instant::now();
        let _ = health_tracker.record_probe_result(
            &pd,
            ProbeOutcome::ProxyDisconnected,
            Some(gen),
            tr,
            None,
            None,
            Some(pcmd),
            pver,
            now,
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_decoded_mesh_event(
    ev: DecodedMeshEvent,
    decoder: &MeshDecoderState,
    seq_store: &mut MeshSeqStore,
    active_conn: &mut Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)>,
    dev_index: &MeshDeviceIndex,
    ct_elem_map: &mut HashMap<String, u16>,
    ble_stats: &BleStats,
    link_hub: &UniHomeLinkHub,
    bus: &MipsBus,
    health_tracker: &mut MeshHealthTracker,
    lifeguard: &mut LifeguardObserver,
    active_probe: &mut Option<ActiveProbe>,
) {
    let mut ind_ack_failed = false;
    if let Some(ref ack_params) = ev.ind_ack_params {
        let ack_pdu = encode_xiaomi_ind_ack(ack_params);
        if active_conn.is_some() {
            let _ = seq_store.ensure_headroom_async(8).await;
            ind_ack_failed = if let Some((ref gatt, h_in, _)) = *active_conn {
                if let Ok(pks) =
                    build_access_tx_chunks(&decoder.keys, ev.src, &ack_pdu, seq_store, 7, gatt.mtu as usize)
                {
                    let gatt_ref = gatt;
                    let ack_fut = send_sar_chunks(&pks, |p| async move {
                        gatt_ref.write_char(h_in, &p, false).await?;
                        tokio::time::sleep(Duration::from_millis(12)).await;
                        Ok(())
                    });
                    !matches!(tokio::time::timeout(IND_ACK_TIMEOUT, ack_fut).await, Ok(Ok(_)))
                } else {
                    false
                }
            } else {
                false
            };
        }
    }
    if let Some((did, elem_idx)) = dev_index.by_unicast.get(&ev.src).cloned() {
        let now = Instant::now();
        // When a GATT Proxy session is active, only incoming 0x2ADE chunks refresh Lifeguard RX
        // so unrelated ADV relays cannot mask a stalled GATT notification pipe.
        if active_conn.is_none() {
            lifeguard.record_rx(now);
        }
        ble_stats.mesh_events_sent.fetch_add(1, Ordering::Relaxed);
        let link_props: Vec<(u32, u32, LinkVal)> = ev
            .props
            .into_iter()
            .map(|(s, p, v)| {
                if elem_idx > 0 && s == 2 && p == 3 {
                    ct_elem_map.insert(did.clone(), elem_idx);
                }
                let eff_s = if elem_idx > 0 && s == 2 && p == 1 && matches!(v, MeshValue::Bool(_)) {
                    2 + u32::from(elem_idx)
                } else {
                    s
                };
                (eff_s, p, LinkVal::from(v))
            })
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
    if ind_ack_failed {
        drop_active_conn(active_conn, ble_stats, health_tracker, lifeguard, active_probe).await;
    }
}

mod part_1;
pub use self::part_1::run_mesh_proxy_manager;

#[cfg(test)]
mod tests;
