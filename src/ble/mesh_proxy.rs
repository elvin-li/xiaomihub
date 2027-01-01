//! Pure-Rust Bluetooth Mesh 1.0/2.0 & Xiaomi `0x038F` Vendor Model GATT Proxy Engine (`0x1828`).
#![allow(unused_imports)]

use crate::ble::esphome::{
    EsphomeGattConn, EsphomeProxyPool, ProxyCommandOptions, AD_UUID_MESH_BEACON,
    AD_UUID_MESH_MESSAGE,
};
use crate::ble::mesh_health::{
    classify_power_source, is_wifi_override_model, HealthMonitorConfig, LifeguardObserver,
    MeshHealthTracker, PowerSource, ProbeOutcome, TrafficSource,
};
use crate::ble::{BleStats, MeshSeqStore};
use crate::bus::MipsBus;
use crate::config::atomic_write_bytes;
use crate::integrations::unihome_link::{LinkVal, UniHomeLinkHub};
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::{bail, Result};
pub use mesh_core::crypto::sar_encode;
pub use mesh_core::mesh_pdu::*;
use serde::{Deserialize, Serialize};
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
const MESH_RPL_FILE_MAX: u64 = 512 * 1024;
const MESH_RPL_VERSION: u8 = 1;
const MESH_RPL_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMeshRpl {
    version: u8,
    entries: Vec<PersistedMeshRplEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMeshRplEntry {
    src: u16,
    iv_index: u32,
    seq: u32,
}

fn load_mesh_rpl(path: &std::path::Path) -> Result<Option<MeshRplSnapshot>> {
    let Some(raw) = super::read_bounded_state(path, MESH_RPL_FILE_MAX)? else {
        return Ok(None);
    };
    let saved: PersistedMeshRpl = serde_json::from_slice(&raw)
        .map_err(|e| anyhow::anyhow!("corrupt Mesh RPL state {}: {e}", path.display()))?;
    if saved.version != MESH_RPL_VERSION || saved.entries.len() > MAX_RPL_ENTRIES {
        bail!("invalid Mesh RPL state {}", path.display());
    }
    Ok(Some(MeshRplSnapshot {
        entries: saved
            .entries
            .into_iter()
            .map(|e| MeshRplEntry {
                src: e.src,
                iv_index: e.iv_index,
                seq: e.seq,
            })
            .collect(),
    }))
}

fn persist_mesh_rpl(path: &std::path::Path, snapshot: &MeshRplSnapshot) -> Result<()> {
    let saved = PersistedMeshRpl {
        version: MESH_RPL_VERSION,
        entries: snapshot
            .entries
            .iter()
            .take(MAX_RPL_ENTRIES)
            .map(|e| PersistedMeshRplEntry {
                src: e.src,
                iv_index: e.iv_index,
                seq: e.seq,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&saved)?;
    if bytes.len() as u64 > MESH_RPL_FILE_MAX {
        bail!("Mesh RPL snapshot exceeds bounded file size");
    }
    atomic_write_bytes(path, &bytes, 0o600)
}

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

    fn proxy_options(&self) -> ProxyCommandOptions {
        ProxyCommandOptions::new(Some(self.deadline), Some(Arc::clone(&self.cancelled)))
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
        let clamped_timeout = timeout.min(Duration::from_secs(3600));
        let now_std = Instant::now();
        let deadline = now_std.checked_add(clamped_timeout).unwrap_or(now_std);
        let now_tok = tokio::time::Instant::now();
        let tokio_deadline = now_tok.checked_add(clamped_timeout).unwrap_or(now_tok);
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
        write_fn(pkt.clone()).await.map_err(|e| {
            anyhow::anyhow!(
                "partial Mesh SAR write failed at chunk {}/{total}: {e}",
                idx + 1
            )
        })?;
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

async fn write_sar_paced_with_options(
    gatt: &EsphomeGattConn,
    h_in: u32,
    chunks: &[Vec<u8>],
    options: ProxyCommandOptions,
) -> Result<usize> {
    send_sar_chunks(chunks, |pkt| {
        let options = options.clone();
        async move {
            gatt.write_char_with_options(h_in, &pkt, false, options)
                .await?;
            tokio::time::sleep(Duration::from_millis(12)).await;
            Ok(())
        }
    })
    .await
}

async fn write_sar_paced(gatt: &EsphomeGattConn, h_in: u32, chunks: &[Vec<u8>]) -> Result<usize> {
    write_sar_paced_with_options(gatt, h_in, chunks, ProxyCommandOptions::default()).await
}

async fn write_sar_paced_timed(
    gatt: &EsphomeGattConn,
    h_in: u32,
    chunks: &[Vec<u8>],
    timeout: Duration,
) -> Result<usize> {
    send_sar_chunks_timed(chunks, timeout, |pkt| async move {
        gatt.write_char(h_in, &pkt, false).await?;
        tokio::time::sleep(Duration::from_millis(12)).await;
        Ok(())
    })
    .await
}

async fn transmit_network_pdu(
    active_gatt: Option<(&EsphomeGattConn, u32)>,
    esphome_pool: &EsphomeProxyPool,
    raw_pdu: &[u8],
    options: ProxyCommandOptions,
    ble_stats: &BleStats,
) -> Result<bool> {
    if let Some((gatt, h_in)) = active_gatt {
        let chunks = sar_encode(PROXY_MSG_NETWORK, raw_pdu, gatt.mtu as usize);
        let count = write_sar_paced_with_options(gatt, h_in, &chunks, options).await?;
        ble_stats
            .mesh_tx_pdus
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(true)
    } else {
        let sent = esphome_pool
            .send_mesh_pdu_adv_with_options(raw_pdu, options)
            .await?;
        if sent {
            ble_stats.mesh_tx_pdus.fetch_add(1, Ordering::Relaxed);
        }
        Ok(sent)
    }
}

async fn transmit_access_network_pdus(
    active_gatt: Option<(&EsphomeGattConn, u32)>,
    esphome_pool: &EsphomeProxyPool,
    tx: &AccessTxNetworkPdus,
    options: ProxyCommandOptions,
    ble_stats: &BleStats,
) -> Result<usize> {
    let mut sent = 0usize;
    for pdu in &tx.network_pdus {
        if !transmit_network_pdu(active_gatt, esphome_pool, pdu, options.clone(), ble_stats).await?
        {
            bail!("no connected Mesh GATT proxy or send_mesh_pdu relay");
        }
        sent += 1;
    }
    Ok(sent)
}

fn build_valid_segment_ack_network_pdu(
    keys: &MeshKeySet,
    ack: &SegmentAck,
    seq: u32,
    ttl: u8,
) -> Result<Vec<u8>> {
    let pdu = build_segment_ack_network_pdu(keys, ack, seq, ttl)?;
    if decrypt_network_pdu(keys, &pdu, false)
        .and_then(|dec| decode_segment_ack(dec.src, dec.dst, &dec.transport_pdu))
        .is_some()
    {
        return Ok(pdu);
    }
    // fba3055's helper accidentally marks the Ack as proxy config instead of CTL.
    // Keep using the API, but fail safely to a standards-correct PDU until core fixes it.
    let lower = encode_segment_ack(ack)?;
    encrypt_network_pdu(keys, true, ttl, seq, ack.src, ack.dst, &lower, false)
}

async fn service_segment_control(
    decoder: &mut MeshDecoderState,
    tracker: &mut SegmentTxTracker,
    seq_store: &mut MeshSeqStore,
    active_gatt: Option<(&EsphomeGattConn, u32)>,
    esphome_pool: &EsphomeProxyPool,
    ble_stats: &BleStats,
    now_ms: u64,
) {
    for ack in decoder.drain_received_segment_acks() {
        for pdu in tracker.acknowledge(&ack, now_ms) {
            if let Err(e) = transmit_network_pdu(
                active_gatt,
                esphome_pool,
                &pdu,
                ProxyCommandOptions::default(),
                ble_stats,
            )
            .await
            {
                tracing::debug!(error = %e, seq_zero = ack.seq_zero, "Mesh selective segment retransmit failed");
                break;
            }
        }
    }
    tracker.prune(now_ms);

    let pending = decoder.drain_pending_segment_acks();
    if pending.is_empty() {
        return;
    }
    if let Err(e) = seq_store.ensure_headroom_async(pending.len() as u32).await {
        tracing::warn!(error = %e, "unable to reserve persisted SEQ headroom for Mesh Segment Ack");
        return;
    }
    for ack in pending {
        let raw = seq_store
            .reserve(1)
            .and_then(|seq| build_valid_segment_ack_network_pdu(&decoder.keys, &ack, seq, 7));
        match raw {
            Ok(pdu) => {
                if let Err(e) = transmit_network_pdu(
                    active_gatt,
                    esphome_pool,
                    &pdu,
                    ProxyCommandOptions::default(),
                    ble_stats,
                )
                .await
                {
                    tracing::debug!(error = %e, seq_zero = ack.seq_zero, "Mesh Segment Ack transmit failed");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, seq_zero = ack.seq_zero, "Mesh Segment Ack build failed")
            }
        }
    }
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
            let elem_offset = if dst_base >= 0xC000 {
                0
            } else {
                u16::from(siid - 2)
            };
            return Ok((
                dst_base.saturating_add(elem_offset),
                encode_sig_onoff(on, tid, ack),
            ));
        }
        if siid == 2 && piid == 2 {
            let raw_num = value
                .as_i64()
                .or_else(|| {
                    value
                        .as_f64()
                        .filter(|f| f.is_finite())
                        .map(|f| f.round() as i64)
                })
                .ok_or_else(|| anyhow::anyhow!("unsupported SIG Lightness value: {value}"))?;
            let pct = raw_num.clamp(0, 100) as u8;
            let pct_scale = entry.is_some_and(|d| mesh_core::is_pct_sig_lightness_model(&d.model));
            let raw_l = pct_to_sig_lightness(pct, pct_scale);
            return Ok((dst_base, encode_sig_lightness(raw_l, tid, ack)));
        }
        if siid == 2 && piid == 3 {
            let raw_k = value
                .as_i64()
                .or_else(|| {
                    value
                        .as_f64()
                        .filter(|f| f.is_finite())
                        .map(|f| f.round() as i64)
                })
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
                            .and_then(|n| u16::try_from(n).ok())
                            .or_else(|| v.as_str().and_then(parse_hex_or_dec_u16))
                    })
                    .unwrap_or(0);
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

fn parse_hex_or_dec_u16(s: &str) -> Option<u16> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u16>().ok()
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
    ble_stats
        .mesh_proxy_connected
        .store(false, Ordering::Relaxed);
    lifeguard.proxy_connected = false;
    if let Some((pd, _, gen, tr, pcmd, pver)) = active_probe.take() {
        if let Some(rec) = health_tracker.records.get_mut(&pd) {
            if rec.generation == gen {
                rec.probe_inflight = false;
            }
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
                if let Ok(pks) = build_access_tx_chunks(
                    &decoder.keys,
                    ev.src,
                    &ack_pdu,
                    seq_store,
                    7,
                    gatt.mtu as usize,
                ) {
                    !matches!(
                        tokio::time::timeout(IND_ACK_TIMEOUT, write_sar_paced(gatt, h_in, &pks))
                            .await,
                        Ok(Ok(_))
                    )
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
                if let Some(rec) = health_tracker.records.get_mut(&did) {
                    if rec.generation == gen {
                        rec.probe_inflight = false;
                    }
                }
                let rtt_ms = now.saturating_duration_since(t0).as_secs_f64() * 1000.0;
                lifeguard.record_tx_result(
                    true,
                    now,
                    health_tracker.config.tx_fail_breaker_threshold,
                    health_tracker.config.breaker_cooldown_s,
                );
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
        } else if health_tracker.record_seen(
            &did,
            TrafficSource::PassivePropEvent,
            now,
            None,
            None,
            cmd_key,
        ) {
            link_hub.set_device_availability(&did, true);
        }
        link_hub.publish_mesh_props(&did, &link_props);
        let notify_topic = format!("local/appMsg/notify/iot/{did}");
        for (siid, piid, val) in &link_props {
            let payload = json!({
                "did": did,
                "siid": siid,
                "piid": piid,
                "value": val.to_json(),
            });
            bus.publish(&notify_topic, payload.to_string().into_bytes());
        }
    } else {
        tracing::debug!(
            src = format_args!("{:#06x}", ev.src),
            props = ev.props.len(),
            "decoded BLE Mesh event from unindexed unicast address"
        );
    }
    if ind_ack_failed {
        drop_active_conn(
            active_conn,
            ble_stats,
            health_tracker,
            lifeguard,
            active_probe,
        )
        .await;
    }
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
    let rpl_path = data_dir.join("local/mesh_rpl.json");
    let rpl_load_path = rpl_path.clone();
    let Some((okeys, keys, mut seq_store, dev_index, restored_rpl)) = tokio::task::spawn_blocking(move || {
        let okeys = st_init.load_offline_keys().unwrap_or_default();
        let uni_addr = okeys.effective_mesh_uni_address();
        let mut keys = MeshKeySet::from_hex(
            &okeys.mesh_netkey,
            &okeys.mesh_appkey,
            okeys.mesh_iv_index,
            uni_addr,
        )?;
        let restored_rpl = match load_mesh_rpl(&rpl_load_path) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                tracing::error!(error = %e, "Mesh RPL state is corrupt; Mesh proxy manager disabled");
                return None;
            }
        };
        let seq_store = MeshSeqStore::open(seq_path, keys.iv_index);
        keys.iv_index = keys.iv_index.max(seq_store.iv_index());
        let dev_index = MeshDeviceIndex::load(&st_init);
        Some((okeys, keys, seq_store, dev_index, restored_rpl))
    })
    .await
    .unwrap_or(None) else {
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        mesh_cmd_bus.attach(None);
        return;
    };

    ble_stats.mesh_keys_ready.store(true, Ordering::Relaxed);
    ble_stats.mesh_dev_count.store(
        okeys.mesh_devices.len().max(dev_index.by_did.len()),
        Ordering::Relaxed,
    );
    tracing::info!(
        iv_index = keys.iv_index,
        uni_address = format_args!("{:#06x}", keys.uni_address),
        mesh_devs = dev_index.by_did.len(),
        "BLE Mesh proxy manager armed"
    );

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MeshCmdEnvelope>(64);
    mesh_cmd_bus.attach(Some(cmd_tx));

    let mut decoder = MeshDecoderState::new(keys.clone());
    if let Some(snapshot) = restored_rpl.as_ref() {
        decoder.restore_rpl(snapshot);
    }
    let mut last_persisted_rpl = decoder.rpl_snapshot();
    let mut rpl_flush_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + MESH_RPL_FLUSH_INTERVAL,
        MESH_RPL_FLUSH_INTERVAL,
    );
    rpl_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut segment_tx_tracker = SegmentTxTracker::default();
    let manager_start = Instant::now();
    let mut pct_addrs: Vec<u16> = Vec::new();
    let mut ct_elem_map: HashMap<String, u16> = HashMap::new();
    let mut proxy_cands: HashMap<String, (i32, Instant)> = HashMap::new();
    let mut proxy_fail_backoff: HashMap<String, (u32, Instant)> = HashMap::new();
    let mut unprov_cands: HashMap<String, (Instant, u16)> = HashMap::new();
    let mut active_conn: Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)> = None;
    let mut active_conn_mac: Option<String> = None;
    type PendingGattConnect =
        tokio::task::JoinHandle<Result<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>, i32)>>;
    let mut pending_connect: Option<(CancellationToken, PendingGattConnect)> = None;
    let mut pending_connect_mac: Option<String> = None;
    let reconnect_wait = Duration::from_secs(reconnect_secs.max(10));
    let mut last_connect_try: Option<Instant> = None;
    let mut health_tracker = MeshHealthTracker::new(HealthMonitorConfig::default());
    let mut lifeguard = LifeguardObserver::default();
    let mut mac_to_did: HashMap<String, String> = HashMap::new();
    let mut last_adv_health: HashMap<String, Instant> = HashMap::new();
    let mut active_probe: Option<ActiveProbe> = None;
    let mut last_probe_sent: Option<Instant> = None;
    let mut adv_relay_absent_until: Option<Instant> = None;
    let mut rx_undecrypted_suppressed: u64 = 0;
    let mut last_rx_diag: Option<Instant> = None;
    let init_now = Instant::now();
    for entry in dev_index.by_did.values() {
        if entry.unicast == 0 || entry.did.starts_with("blt.") || entry.did.starts_with("proxy.") {
            continue;
        }
        if !entry.mac.is_empty() {
            mac_to_did.insert(entry.mac.clone(), entry.did.clone());
        }
        if mesh_core::is_pct_sig_lightness_model(&entry.model) {
            let span = if entry.unicast >= 0xC000 {
                1
            } else {
                entry.ele_num.max(1)
            };
            for eidx in 0..span {
                pct_addrs.push(entry.unicast.saturating_add(eidx));
            }
        }
        let ps = classify_power_source(&entry.model, &entry.category, false, false, false);
        health_tracker.register(&entry.did, ps, init_now, true);
        if !ps.is_passive_only() && (entry.use_sig || matches!(ps, PowerSource::Mains)) {
            health_tracker.register_probe_candidate(&entry.did, 2, 1, false);
        }
    }
    decoder.set_pct_lightness_nodes(pct_addrs);
    let mut health_tick = tokio::time::interval(Duration::from_secs(1));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_cand_prune = Instant::now();
    let proxy_filter_upper = proxy_filter.to_ascii_uppercase();
    let mut tid_counter: u8 = 1;

    loop {
        let connect_sleep_dur = if active_conn.is_none() && pending_connect.is_none() {
            next_proxy_connect_delay(
                &proxy_cands,
                &proxy_fail_backoff,
                last_connect_try,
                reconnect_wait,
                Instant::now(),
            )
        } else {
            None
        };
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = rpl_flush_tick.tick() => {
                let snapshot = decoder.rpl_snapshot();
                if snapshot != last_persisted_rpl {
                    let path = rpl_path.clone();
                    let to_write = snapshot.clone();
                    match tokio::task::spawn_blocking(move || persist_mesh_rpl(&path, &to_write)).await {
                        Ok(Ok(())) => last_persisted_rpl = snapshot,
                        Ok(Err(e)) => tracing::warn!(error = %e, "failed to persist Mesh RPL state"),
                        Err(e) => tracing::warn!(error = %e, "Mesh RPL persistence task failed"),
                    }
                }
            }
            Some(cand) = adv_rx.recv() => {
                let now = Instant::now();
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
                let first_fe95_hdr = cand
                    .svc_data_16
                    .iter()
                    .find_map(|(u, d)| (*u == 0xFE95 && d.len() >= 5).then(|| mesh_core::mibeacon::parse_mibeacon_header(d).ok()).flatten());
                let fe95_prov_hint = first_fe95_hdr.as_ref().and_then(|hdr| hdr.provisioned_hint());
                if (has_proxy_1828 || fe95_prov_hint == Some(true)) && !cand.mac.is_empty() {
                    unprov_cands.remove(&cand.mac);
                }
                let mut used_first_fe95 = false;
                for (u16_id, data) in &cand.svc_data_16 {
                    if *u16_id == SVC_MESH_PROXY && decoder.keys.matches_proxy_service_data(data) {
                        if !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        if should_accept_proxy_cand(
                            &cand.mac,
                            cand.rssi,
                            proxy_rssi_min,
                            &proxy_filter,
                            &proxy_filter_upper,
                            &cand.local_name,
                        ) {
                            proxy_cands.insert(cand.mac.clone(), (cand.rssi, now));
                        }
                    } else if *u16_id == AD_UUID_MESH_MESSAGE {
                        ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                        let events = decoder.ingest_network_pdu(data);
                        let active_gatt = active_conn.as_ref().map(|(gatt, h_in, _)| (gatt, *h_in));
                        service_segment_control(
                            &mut decoder,
                            &mut segment_tx_tracker,
                            &mut seq_store,
                            active_gatt,
                            &esphome_pool,
                            &ble_stats,
                            manager_start.elapsed().as_millis() as u64,
                        )
                        .await;
                        if events.is_empty() {
                            rx_undecrypted_suppressed = rx_undecrypted_suppressed.saturating_add(1);
                            if last_rx_diag.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30)) {
                                tracing::debug!(
                                    rx_len = data.len(),
                                    iv_index = decoder.keys.iv_index,
                                    uni_address = format_args!("{:#06x}", decoder.keys.uni_address),
                                    mac = %cand.mac,
                                    suppressed = rx_undecrypted_suppressed,
                                    "BLE Mesh 0x2A PDU produced no decoded event (wrong IV/key, segmented fragment, or foreign network)"
                                );
                                rx_undecrypted_suppressed = 0;
                                last_rx_diag = Some(now);
                            }
                        } else if !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        for ev in events {
                            let had_conn = active_conn.is_some();
                            publish_decoded_mesh_event(
                                ev,
                                &decoder,
                                &mut seq_store,
                                &mut active_conn,
                                &dev_index,
                                &mut ct_elem_map,
                                &ble_stats,
                                &link_hub,
                                &bus,
                                &mut health_tracker,
                                &mut lifeguard,
                                &mut active_probe,
                            )
                            .await;
                            if had_conn && active_conn.is_none() {
                                if let Some(m) = active_conn_mac.take() {
                                    record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                                }
                            }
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
                        let hdr_opt = if !used_first_fe95 {
                            used_first_fe95 = true;
                            first_fe95_hdr
                        } else {
                            mesh_core::mibeacon::parse_mibeacon_header(data).ok()
                        };
                        if let Some(hdr) = hdr_opt {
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
                    prune_proxy_fail_backoff(&mut proxy_fail_backoff, &proxy_cands, now);
                    last_adv_health.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(3600));
                    if last_adv_health.len() > MAX_MESH_CANDS { last_adv_health.clear(); }
                    last_cand_prune = now;
                }
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);

                if prov_enabled {
                    if let Some((umac, &(_, up_pdid))) = unprov_cands.iter().next() {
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
                let mut tx_attempted = false;
                let res = if !allowed {
                    Err(anyhow::anyhow!("ERR_READONLY: secondary node cannot write Mesh"))
                } else {
                    tid_counter = tid_counter.wrapping_add(1);
                    let target_did = match &env.op {
                        MeshOp::Set { did, .. } | MeshOp::Get { did, .. } | MeshOp::Action { did, .. } => did,
                    };
                    let entry_opt = dev_index.by_did.get(target_did);
                    let dst_access_res: Result<(u16, Vec<u8>)> = match &env.op {
                        MeshOp::Set { siid, piid, value, ack, .. } => {
                            let ct_idx = ct_elem_map.get(target_did).copied().unwrap_or(0);
                            encode_mesh_set_for_entry(entry_opt, *siid, *piid, value, tid_counter, *ack, ct_idx)
                        }
                        MeshOp::Get { siid, piid, .. } => {
                            let dst = entry_opt.map(|d| d.unicast).unwrap_or(0);
                            if dst == 0 {
                                Err(anyhow::anyhow!("unknown mesh unicast address for {target_did}"))
                            } else {
                                Ok((dst, encode_xiaomi_get(*siid, *piid)))
                            }
                        }
                        MeshOp::Action { siid, aiid, in_params, .. } => {
                            let dst = entry_opt.map(|d| d.unicast).unwrap_or(0);
                            if dst == 0 {
                                Err(anyhow::anyhow!("unknown mesh unicast address for {target_did}"))
                            } else {
                                Ok((dst, encode_xiaomi_action(*siid, *aiid, tid_counter, in_params)))
                            }
                        }
                    };
                    match dst_access_res {
                        Err(e) => Err(e),
                        Ok((dst, access)) => {
                                let rem = env.remaining();
                                if rem.is_zero() || env.is_expired() {
                                    Err(anyhow::anyhow!("BLE Mesh command expired before transmit"))
                                } else if let Some((ref gatt, h_in, _)) = active_conn {
                                    let _ = seq_store.ensure_headroom_async(32).await;
                                    let mut drop_dead_conn = false;
                                    let mtu = gatt.mtu as usize;
                                    let tx_out = match build_access_network_pdus(
                                        &decoder.keys,
                                        dst,
                                        &access,
                                        &mut seq_store,
                                        7,
                                    ) {
                                        Ok(access_tx) => {
                                            let sar_pkts: Vec<Vec<u8>> = access_tx
                                                .network_pdus
                                                .iter()
                                                .flat_map(|pdu| sar_encode(PROXY_MSG_NETWORK, pdu, mtu))
                                                .collect();
                                            tx_attempted = true;
                                            let options = env.proxy_options();
                                            match tokio::time::timeout(
                                                rem,
                                                write_sar_paced_with_options(
                                                    gatt, h_in, &sar_pkts, options,
                                                ),
                                            )
                                            .await
                                            {
                                                Ok(Ok(n)) => {
                                                    segment_tx_tracker.track(
                                                        &access_tx,
                                                        manager_start.elapsed().as_millis() as u64,
                                                    );
                                                    ble_stats
                                                        .mesh_tx_pdus
                                                        .fetch_add(n as u64, Ordering::Relaxed);
                                                    ble_stats
                                                        .mesh_cmds_sent
                                                        .fetch_add(1, Ordering::Relaxed);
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
                                        drop_active_conn(
                                            &mut active_conn,
                                            &ble_stats,
                                            &mut health_tracker,
                                            &mut lifeguard,
                                            &mut active_probe,
                                        )
                                        .await;
                                        if let Some(m) = active_conn_mac.take() {
                                            record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                                        }
                                    }
                                    tx_out
                                } else {
                                    let _ = seq_store.ensure_headroom_async(32).await;
                                    match build_access_network_pdus(
                                        &decoder.keys,
                                        dst,
                                        &access,
                                        &mut seq_store,
                                        7,
                                    ) {
                                        Ok(access_tx) => {
                                            tx_attempted = true;
                                            let options = env.proxy_options();
                                            match tokio::time::timeout(
                                                rem,
                                                transmit_access_network_pdus(
                                                    None,
                                                    &esphome_pool,
                                                    &access_tx,
                                                    options,
                                                    &ble_stats,
                                                ),
                                            )
                                            .await
                                            {
                                                Ok(Ok(_)) => {
                                                    segment_tx_tracker.track(
                                                        &access_tx,
                                                        manager_start.elapsed().as_millis() as u64,
                                                    );
                                                    ble_stats.mesh_cmds_sent.fetch_add(1, Ordering::Relaxed);
                                                    Ok(())
                                                }
                                                Ok(Err(e)) => Err(e),
                                                Err(_) => Err(anyhow::anyhow!(
                                                    "dispatched Mesh ADV relay unconfirmed before deadline"
                                                )),
                                            }
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                        }
                    }
                };
                if tx_attempted && res.is_err() {
                    let did = match &env.op {
                        MeshOp::Set { did, .. }
                        | MeshOp::Get { did, .. }
                        | MeshOp::Action { did, .. } => did.as_str(),
                    };
                    health_tracker.submit_suspect_evidence(did, "control_timeout", Instant::now(), None);
                }
                if let Some(tx) = env.reply {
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
                            if rec.generation == gen {
                                rec.probe_inflight = false;
                            }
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
                let adv_probe_allowed = !proxy_up
                    && (ble_mode == "parallel" || role_state.get() == ROLE_PRIMARY)
                    && ble_stats.esphome_connected.load(Ordering::Relaxed) > 0
                    && adv_relay_absent_until.is_none_or(|t| now >= t);
                if active_probe.is_none()
                    && (proxy_up || adv_probe_allowed)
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
                                if let (Ok(siid_u8), Ok(piid_u8)) =
                                    (u8::try_from(cmd.siid), u8::try_from(cmd.piid))
                                {
                                    let pdu = encode_xiaomi_get(siid_u8, piid_u8);
                                    let _ = seq_store.ensure_headroom_async(4).await;
                                    let mut drop_probe_conn = false;
                                    let mut adv_relay_absent = false;
                                    let sent = if let Some((ref gatt, h_in, _)) = active_conn {
                                        if let Ok(access_tx) = build_access_network_pdus(
                                            &decoder.keys,
                                            entry.unicast,
                                            &pdu,
                                            &mut seq_store,
                                            7,
                                        ) {
                                            let pks: Vec<Vec<u8>> = access_tx
                                                .network_pdus
                                                .iter()
                                                .flat_map(|pdu| {
                                                    sar_encode(PROXY_MSG_NETWORK, pdu, gatt.mtu as usize)
                                                })
                                                .collect();
                                            match write_sar_paced_timed(
                                                gatt,
                                                h_in,
                                                &pks,
                                                PROXY_WRITE_TIMEOUT,
                                            )
                                            .await
                                            {
                                                Ok(n) => {
                                                    segment_tx_tracker.track(
                                                        &access_tx,
                                                        manager_start.elapsed().as_millis() as u64,
                                                    );
                                                    ble_stats
                                                        .mesh_tx_pdus
                                                        .fetch_add(n as u64, Ordering::Relaxed);
                                                    true
                                                }
                                                Err(e) => {
                                                    tracing::warn!(did = %did, error = %e, "Mesh proxy health probe write failed/timed out; dropping stalled proxy");
                                                    drop_probe_conn = true;
                                                    false
                                                }
                                            }
                                        } else {
                                            false
                                        }
                                    } else {
                                        match build_access_network_pdus(
                                            &decoder.keys,
                                            entry.unicast,
                                            &pdu,
                                            &mut seq_store,
                                            7,
                                        ) {
                                            Ok(access_tx) => {
                                                match tokio::time::timeout(
                                                    PROXY_WRITE_TIMEOUT,
                                                    transmit_access_network_pdus(
                                                        None,
                                                        &esphome_pool,
                                                        &access_tx,
                                                        ProxyCommandOptions::default(),
                                                        &ble_stats,
                                                    ),
                                                )
                                                .await
                                                {
                                                    Ok(Ok(_)) => {
                                                        segment_tx_tracker.track(
                                                            &access_tx,
                                                            manager_start.elapsed().as_millis() as u64,
                                                        );
                                                        true
                                                    }
                                                    Ok(Err(e)) => {
                                                        if e.to_string().contains("no connected Mesh") {
                                                            adv_relay_absent = true;
                                                            adv_relay_absent_until = Some(now + Duration::from_secs(60));
                                                        }
                                                        tracing::debug!(did = %did, error = %e, "Mesh ADV health probe failed");
                                                        false
                                                    }
                                                    Err(_) => {
                                                        tracing::debug!(did = %did, "Mesh ADV health probe timed out");
                                                        false
                                                    }
                                                }
                                            }
                                            Err(_) => false,
                                        }
                                    };
                                    if drop_probe_conn {
                                        drop_active_conn(
                                            &mut active_conn,
                                            &ble_stats,
                                            &mut health_tracker,
                                            &mut lifeguard,
                                            &mut active_probe,
                                        )
                                        .await;
                                        if let Some(m) = active_conn_mac.take() {
                                            record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, now);
                                        }
                                    }
                                    last_probe_sent = Some(now);
                                    if !adv_relay_absent {
                                        lifeguard.record_tx_result(
                                            sent,
                                            now,
                                            health_tracker.config.tx_fail_breaker_threshold,
                                            health_tracker.config.breaker_cooldown_s,
                                        );
                                    }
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
            }
            n_res = async {
                match active_conn {
                    Some((_, _, ref mut rx)) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(chunk) = n_res {
                    lifeguard.record_rx(Instant::now());
                    ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                    let events = decoder.ingest_proxy_chunk(&chunk);
                    let active_gatt = active_conn.as_ref().map(|(gatt, h_in, _)| (gatt, *h_in));
                    service_segment_control(
                        &mut decoder,
                        &mut segment_tx_tracker,
                        &mut seq_store,
                        active_gatt,
                        &esphome_pool,
                        &ble_stats,
                        manager_start.elapsed().as_millis() as u64,
                    )
                    .await;
                    if decoder.keys.iv_index > seq_store.iv_index() {
                        if let Err(e) = seq_store.sync_iv_index_async(decoder.keys.iv_index).await {
                            tracing::warn!(error = %e, "failed to persist advanced Mesh IV index");
                        }
                    }
                    for ev in events {
                        let had_conn = active_conn.is_some();
                        publish_decoded_mesh_event(
                            ev,
                            &decoder,
                            &mut seq_store,
                            &mut active_conn,
                            &dev_index,
                            &mut ct_elem_map,
                            &ble_stats,
                            &link_hub,
                            &bus,
                            &mut health_tracker,
                            &mut lifeguard,
                            &mut active_probe,
                        )
                        .await;
                        if had_conn && active_conn.is_none() {
                            if let Some(m) = active_conn_mac.take() {
                                record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                            }
                        }
                    }
                } else {
                    drop_active_conn(
                        &mut active_conn,
                        &ble_stats,
                        &mut health_tracker,
                        &mut lifeguard,
                        &mut active_probe,
                    )
                    .await;
                    if let Some(m) = active_conn_mac.take() {
                        record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                    }
                }
            }
            conn_res = async {
                match pending_connect {
                    Some((_, ref mut jh)) => jh.await,
                    None => std::future::pending().await,
                }
            } => {
                pending_connect = None;
                let tried_mac = pending_connect_mac.take();
                if let Ok(Ok((gatt, h_in, rx, rssi))) = conn_res {
                    if active_conn.is_some() {
                        gatt.disconnect().await;
                    } else {
                        let _ = seq_store.ensure_headroom_async(8).await;
                        match seq_store.reserve(1) {
                            Ok(fseq) => {
                                let mut filter_failed = false;
                                if let Ok(fpkts) = build_proxy_blacklist_filter(&decoder.keys, fseq, gatt.mtu as usize) {
                                    if let Err(e) = write_sar_paced_timed(&gatt, h_in, &fpkts, PROXY_WRITE_TIMEOUT).await {
                                        tracing::warn!(error = %e, "Mesh proxy filter setup write failed/timed out; disconnecting");
                                        filter_failed = true;
                                    }
                                }
                                if filter_failed {
                                    gatt.disconnect().await;
                                    if let Some(ref m) = tried_mac {
                                        record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
                                    }
                                } else {
                                    if let Some(ref m) = tried_mac {
                                        proxy_fail_backoff.remove(m);
                                    }
                                    ble_stats.mesh_proxy_connected.store(true, Ordering::Relaxed);
                                    ble_stats.mesh_proxy_rssi.store(rssi, Ordering::Relaxed);
                                    lifeguard.proxy_connected = true;
                                    active_conn_mac = tried_mac;
                                    active_conn = Some((gatt, h_in, rx));
                                    tracing::info!(rssi, "BLE Mesh GATT Proxy session active");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "refusing Mesh proxy filter setup: SEQ persistence failed");
                                gatt.disconnect().await;
                                if let Some(ref m) = tried_mac {
                                    record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
                                }
                            }
                        }
                    }
                } else if let Some(ref m) = tried_mac {
                    record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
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
                prune_proxy_fail_backoff(&mut proxy_fail_backoff, &proxy_cands, now);
                last_adv_health.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(3600));
                if last_adv_health.len() > MAX_MESH_CANDS { last_adv_health.clear(); }
                last_cand_prune = now;
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);
                if active_conn.is_none() && pending_connect.is_none() && last_connect_try.is_none_or(|t| t.elapsed() >= reconnect_wait) {
                    if let Some((best_mac, rssi)) = select_best_proxy_candidate(&proxy_cands, &proxy_fail_backoff, now) {
                        last_connect_try = Some(now);
                        pending_connect_mac = Some(best_mac.clone());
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

    let final_rpl = decoder.rpl_snapshot();
    if final_rpl != last_persisted_rpl {
        let path = rpl_path.clone();
        if let Ok(Err(e)) =
            tokio::task::spawn_blocking(move || persist_mesh_rpl(&path, &final_rpl)).await
        {
            tracing::warn!(error = %e, "failed to persist final Mesh RPL state");
        }
    }
    if let Some((ctok, jh)) = pending_connect.take() {
        crate::util::stop_task_grace(ctok, jh, Duration::from_millis(300)).await;
    }
    if let Some((gatt, _, _)) = active_conn.take() {
        gatt.disconnect().await;
    }
    ble_stats
        .mesh_proxy_connected
        .store(false, Ordering::Relaxed);
    mesh_cmd_bus.attach(None);
}

#[cfg(test)]
mod tests;
