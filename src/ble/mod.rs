//! Native BLE (`0xFE95` MiBeacon AES-CCM/CTR), macOS CoreBluetooth scanner,
//! BLE Mesh 1.0/2.0 (`0x1828` / `0x038F`), and ESPHome Bluetooth Proxy (`:6053`) engine.
#![allow(unused_imports)]

pub use protocols_core::esphome_proxy as esphome;
pub mod linux_hci;
pub mod macos_cb;
pub mod mesh_health;
pub mod mesh_proxy;
pub mod mibeacon;
pub mod spec_map;

use crate::bus::MipsBus;
use crate::config::{atomic_write_bytes, FeatureFlags, NativeConfig};
use crate::crypto::aes128_ccm_decrypt;
use crate::integrations::unihome_link::{LinkVal, UniHomeLinkHub};
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use crate::util::stop_task_grace;
use anyhow::{bail, Result};
use esphome::{
    load_esphome_specs, run_esphome_proxy, EsphomeProxyPool, AD_UUID_MESH_BEACON,
    AD_UUID_MESH_MESSAGE,
};
use mesh_core::crypto::{Aes128Enc, AesKeyInit};
use mesh_core::{format_mac_le, u64_to_mac_le};
use mesh_proxy::{run_mesh_proxy_manager, MeshAdvCandidate, MeshCommandBus, MeshOp};
use mibeacon::{
    decode_mibeacon_eid_views, decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey,
    extract_fe95_dedup_fields, extract_mibeacon_full_counter_ref, is_mibeacon_event_eid,
    mac_le_to_u64, parse_beaconkey_hex, parse_live_mibeacon_objects_ref, parse_mac_u64,
    parse_mibeacon_ref, MiBeaconReplayEntry, MiBeaconReplaySnapshot, MiBeaconReplayWindow,
};

#[derive(Debug, Clone)]
pub struct BleAdvMsg {
    pub mac: Option<[u8; 6]>,
    pub uuid16: u16,
    pub rssi: i16,
    pub data: Vec<u8>,
}

struct EsphomeConnGuard {
    up: bool,
    stats: Arc<BleStats>,
}
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Runtime BLE, Mesh & ESPHome counters exported by `/api/status` & `/api/ble-gateway`.
pub struct BleStats {
    pub scanning: AtomicBool,
    pub frames_rx: AtomicU64,
    pub frames_decrypted: AtomicU64,
    pub authed_devices: AtomicUsize,
    pub esphome_connected: AtomicUsize,
    pub mesh_keys_ready: AtomicBool,
    pub mesh_dev_count: AtomicUsize,
    pub mesh_proxy_connected: AtomicBool,
    pub mesh_proxy_rssi: AtomicI32,
    pub mesh_proxy_count: AtomicUsize,
    pub mesh_unprov_count: AtomicUsize,
    pub mesh_cmds_sent: AtomicU64,
    pub mesh_events_sent: AtomicU64,
    pub mesh_rx_pdus: AtomicU64,
    pub mesh_tx_pdus: AtomicU64,
    pub mesh_prov_count: AtomicU64,
    pub mesh_prov_stage: RwLock<String>,
    cfg_watch: tokio::sync::watch::Sender<u64>,
}

#[derive(Clone)]
struct AuthedBle {
    did: String,
    pdid: u32,
    model: String,
    key: Vec<u8>,
    cipher: Option<Aes128Enc>,
    notify_topic: String,
}

const MIBEACON_REPLAY_FILE_MAX: u64 = 512 * 1024;
const REPLAY_STATE_VERSION: u8 = 1;
const REPLAY_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMiBeaconReplay {
    version: u8,
    entries: Vec<PersistedMiBeaconReplayEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMiBeaconReplayEntry {
    mac: u64,
    max_counter: u32,
    window_mask: u64,
    last_seen_ms: u64,
}

fn load_mibeacon_replay(path: &Path) -> Result<Option<MiBeaconReplaySnapshot>> {
    let Some(raw) = read_bounded_state(path, MIBEACON_REPLAY_FILE_MAX)? else {
        return Ok(None);
    };
    let saved: PersistedMiBeaconReplay = serde_json::from_slice(&raw)
        .map_err(|e| anyhow::anyhow!("corrupt MiBeacon replay state {}: {e}", path.display()))?;
    if saved.version != REPLAY_STATE_VERSION || saved.entries.len() > 4096 {
        bail!("invalid MiBeacon replay state {}", path.display());
    }
    Ok(Some(MiBeaconReplaySnapshot {
        entries: saved
            .entries
            .into_iter()
            .map(|e| MiBeaconReplayEntry {
                mac: e.mac,
                max_counter: e.max_counter,
                window_mask: e.window_mask,
                last_seen_ms: e.last_seen_ms,
            })
            .collect(),
    }))
}

fn persist_mibeacon_replay(path: &Path, snapshot: &MiBeaconReplaySnapshot) -> Result<()> {
    let saved = PersistedMiBeaconReplay {
        version: REPLAY_STATE_VERSION,
        entries: snapshot
            .entries
            .iter()
            .take(4096)
            .map(|e| PersistedMiBeaconReplayEntry {
                mac: e.mac,
                max_counter: e.max_counter,
                window_mask: e.window_mask,
                last_seen_ms: e.last_seen_ms,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&saved)?;
    if bytes.len() as u64 > MIBEACON_REPLAY_FILE_MAX {
        bail!("MiBeacon replay snapshot exceeds bounded file size");
    }
    atomic_write_bytes(path, &bytes, 0o600)
}

fn read_bounded_state(path: &Path, max_len: u64) -> Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.file_type().is_file() {
        bail!("state path is not a regular file: {}", path.display());
    }
    let mut raw = Vec::new();
    file.take(max_len + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > max_len {
        bail!("state file exceeds {max_len} bytes: {}", path.display());
    }
    Ok(Some(raw))
}

/// Bounded 60s duplicate filter preventing dual-advertisement flip-flop.
pub struct BoundedDedup<K: Eq + std::hash::Hash + Clone> {
    cap: usize,
    ttl: Duration,
    order: VecDeque<(K, Instant)>,
    set: HashMap<K, Instant>,
}

pub const MESH_SEQ_MAX: u32 = 0x00FF_FFFF;
pub const MESH_SEQ_BLOCK: u32 = 4096;

/// Unified trait for BLE Mesh sequence number allocation.
pub use mesh_core::mesh_pdu::SeqSource;

/// In-memory SEQ block allocator enforcing 24-bit Mesh SEQ ceiling (`0x00FF_FFFF`).
pub struct SeqAllocator {
    next_seq: u32,
    block_end: u32,
}

/// Persistent monotonic Mesh SEQ & IV index store.
///
/// Every consumer (access TX, segmented TX, proxy filter config, indication ACK, ADV fallback)
/// allocates exclusively through `reserve()`, which persists the next 4096-SEQ upper bound
/// synchronously via `atomic_write_bytes` before returning any SEQ past `persisted_end`.
/// If an existing state file cannot be parsed cleanly, the store enters a fail-closed corrupted
/// state without overwriting the on-disk file until recovered from a trusted floor.
pub struct MeshSeqStore {
    path: PathBuf,
    next_seq: u32,
    persisted_end: u32,
    iv_index: u32,
    corrupted: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct MeshGatewaySettings {
    rssi_min: i32,
    reconn_s: u64,
    filter: String,
    prov_enabled: bool,
}

struct MeshProxySlot {
    adv_tx: Option<tokio::sync::mpsc::Sender<MeshAdvCandidate>>,
    tok: Option<CancellationToken>,
    handle: Option<tokio::task::JoinHandle<()>>,
    enabled: bool,
    mode: String,
    settings: MeshGatewaySettings,
}

impl EsphomeConnGuard {
    fn mark_up(&mut self) {
        if !self.up {
            self.up = true;
            self.stats.esphome_connected.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn reset(&mut self) {
        if self.up {
            self.up = false;
            self.stats.esphome_connected.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for EsphomeConnGuard {
    fn drop(&mut self) {
        self.reset();
    }
}

impl Default for BleStats {
    fn default() -> Self {
        let (cfg_watch, _) = tokio::sync::watch::channel(0u64);
        Self {
            scanning: AtomicBool::new(false),
            frames_rx: AtomicU64::new(0),
            frames_decrypted: AtomicU64::new(0),
            authed_devices: AtomicUsize::new(0),
            esphome_connected: AtomicUsize::new(0),
            mesh_keys_ready: AtomicBool::new(false),
            mesh_dev_count: AtomicUsize::new(0),
            mesh_proxy_connected: AtomicBool::new(false),
            mesh_proxy_rssi: AtomicI32::new(0),
            mesh_proxy_count: AtomicUsize::new(0),
            mesh_unprov_count: AtomicUsize::new(0),
            mesh_cmds_sent: AtomicU64::new(0),
            mesh_events_sent: AtomicU64::new(0),
            mesh_rx_pdus: AtomicU64::new(0),
            mesh_tx_pdus: AtomicU64::new(0),
            mesh_prov_count: AtomicU64::new(0),
            mesh_prov_stage: RwLock::new("idle".to_string()),
            cfg_watch,
        }
    }
}

impl BleStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn notify_cfg_changed(&self) {
        self.cfg_watch.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn subscribe_cfg(&self) -> tokio::sync::watch::Receiver<u64> {
        self.cfg_watch.subscribe()
    }
}

impl<K: Eq + std::hash::Hash + Clone> BoundedDedup<K> {
    pub fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            cap: cap.max(16),
            ttl,
            order: VecDeque::new(),
            set: HashMap::new(),
        }
    }

    pub fn check_and_insert(&mut self, key: K, now: Instant) -> bool {
        // 1. Prune only TTL-expired entries first so full-capacity hits are not lost.
        while let Some((front_k, ts)) = self.order.front() {
            if now.duration_since(*ts) > self.ttl {
                let fk = front_k.clone();
                let fts = *ts;
                self.order.pop_front();
                if self.set.get(&fk) == Some(&fts) {
                    self.set.remove(&fk);
                }
            } else {
                break;
            }
        }
        // 2. Check for active non-expired hit before evicting anything.
        if let Some(&prev) = self.set.get(&key) {
            if now.duration_since(prev) <= self.ttl {
                return false;
            }
            self.set.remove(&key);
        }
        // 3. Evict oldest live entries based on unique `set` capacity, not stale `order` duplicates.
        while self.set.len() >= self.cap {
            if let Some((fk, fts)) = self.order.pop_front() {
                if self.set.get(&fk) == Some(&fts) {
                    self.set.remove(&fk);
                }
            } else {
                self.set.clear();
                break;
            }
        }
        if self.order.len() >= self.cap.saturating_mul(2) {
            self.order.retain(|(k, ts)| self.set.get(k) == Some(ts));
        }
        self.set.insert(key.clone(), now);
        self.order.push_back((key, now));
        true
    }
}

/// Decrypt an encrypted Xiaomi `0xFE95` MiBeacon payload with AES-128-CCM (`4`-byte MIC).
pub fn decrypt_mibeacon_payload(
    beacon_key: &[u8; 16],
    mac_le: &[u8; 6],
    product_id: u16,
    frame_cnt: u8,
    ext_cnt: &[u8; 3],
    ciphertext: &[u8],
    mic4: &[u8; 4],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[0..6].copy_from_slice(mac_le);
    nonce[6..8].copy_from_slice(&product_id.to_le_bytes());
    nonce[8] = frame_cnt;
    nonce[9..12].copy_from_slice(ext_cnt);
    aes128_ccm_decrypt(beacon_key, &nonce, &[0x11], ciphertext, mic4)
}

/// Pack an 8-byte Xiaomi `0x038F` vendor model `miot_payload_t` control frame.
pub fn encode_miot_mesh_frame(siid: u8, piid: u8, val_le: u32, tid: u8) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = siid;
    out[1] = piid;
    out[2..6].copy_from_slice(&val_le.to_le_bytes());
    out[6] = tid;
    out[7] = 0x00;
    out
}

/// Stable feature-flag bitmask used by Supervisor versioned restarts and LuCI hot-toggle.
pub fn features_bitmask(f: &FeatureFlags) -> u64 {
    (u64::from(f.ble_gateway))
        | (u64::from(f.ble_mesh) << 1)
        | (u64::from(f.esphome_proxies) << 2)
        | (u64::from(f.host_ble) << 3)
}

impl Default for SeqAllocator {
    fn default() -> Self {
        Self::new(MESH_SEQ_BLOCK)
    }
}

impl SeqAllocator {
    pub fn new(initial_seq: u32) -> Self {
        let s = initial_seq.clamp(1, MESH_SEQ_MAX + 1);
        Self {
            next_seq: s,
            block_end: s.saturating_add(MESH_SEQ_BLOCK).min(MESH_SEQ_MAX + 1),
        }
    }

    pub fn block_end(&self) -> u32 {
        self.block_end
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> (u32, Option<u32>) {
        let cur = self.next_seq;
        self.next_seq += 1;
        let persist_block = if self.next_seq >= self.block_end {
            self.block_end = self
                .block_end
                .saturating_add(MESH_SEQ_BLOCK)
                .min(MESH_SEQ_MAX + 1);
            Some(self.block_end)
        } else {
            None
        };
        (cur, persist_block)
    }
}

impl SeqSource for SeqAllocator {
    fn reserve(&mut self, count: u32) -> Result<u32> {
        if count == 0 {
            bail!("cannot reserve 0 mesh SEQs");
        }
        let end = (self.next_seq as u64) + (count as u64);
        if end > (MESH_SEQ_MAX as u64) + 1 {
            bail!("BLE Mesh 24-bit SEQ space exhausted");
        }
        let end_u32 = end as u32;
        if end_u32 > self.block_end {
            let need = end_u32 - self.block_end;
            let blocks = need.div_ceil(MESH_SEQ_BLOCK);
            self.block_end = self
                .block_end
                .saturating_add(blocks.saturating_mul(MESH_SEQ_BLOCK))
                .min(MESH_SEQ_MAX + 1);
        }
        let start = self.next_seq;
        self.next_seq = end_u32;
        Ok(start)
    }
}

impl MeshSeqStore {
    pub fn open(path: PathBuf, fallback_iv: u32) -> Self {
        match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self {
                path,
                next_seq: 1,
                persisted_end: 1,
                iv_index: fallback_iv,
                corrupted: None,
            },
            Err(e) => Self {
                path,
                next_seq: 1,
                persisted_end: 1,
                iv_index: fallback_iv,
                corrupted: Some(format!("unreadable mesh_seq file: {e}")),
            },
            Ok(s) => match serde_json::from_str::<Value>(&s) {
                Ok(Value::Object(obj)) => {
                    let seq_opt = obj
                        .get("seq")
                        .and_then(|x| x.as_u64())
                        .filter(|&sq| (1..=(MESH_SEQ_MAX as u64 + 1)).contains(&sq));
                    let iv_ok = match obj.get("iv_index") {
                        None => Some(fallback_iv),
                        Some(v) => v.as_u64().and_then(|iv| u32::try_from(iv).ok()),
                    };
                    match (seq_opt, iv_ok) {
                        (Some(sq), Some(saved_iv)) => {
                            let s32 = sq as u32;
                            Self {
                                path,
                                next_seq: s32,
                                persisted_end: s32,
                                iv_index: fallback_iv.max(saved_iv),
                                corrupted: None,
                            }
                        }
                        _ => Self {
                            path,
                            next_seq: 1,
                            persisted_end: 1,
                            iv_index: fallback_iv,
                            corrupted: Some("corrupt mesh_seq fields".to_string()),
                        },
                    }
                }
                Ok(_) => Self {
                    path,
                    next_seq: 1,
                    persisted_end: 1,
                    iv_index: fallback_iv,
                    corrupted: Some("mesh_seq root is not a JSON object".to_string()),
                },
                Err(e) => Self {
                    path,
                    next_seq: 1,
                    persisted_end: 1,
                    iv_index: fallback_iv,
                    corrupted: Some(format!("invalid mesh_seq JSON: {e}")),
                },
            },
        }
    }

    pub fn is_corrupted(&self) -> bool {
        self.corrupted.is_some()
    }

    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    pub fn persisted_end(&self) -> u32 {
        self.persisted_end
    }

    pub fn iv_index(&self) -> u32 {
        self.iv_index
    }

    /// Recover a corrupted store only after caller supplies a verified lower-bound `(seq, iv)`.
    pub fn recover_from_trusted_floor(&mut self, trusted_seq: u32, trusted_iv: u32) -> Result<()> {
        let floor = trusted_seq.clamp(1, MESH_SEQ_MAX);
        let iv = self.iv_index.max(trusted_iv);
        let next_end = floor.saturating_add(MESH_SEQ_BLOCK).min(MESH_SEQ_MAX + 1);
        let bytes = json!({"seq": next_end, "iv_index": iv}).to_string();
        atomic_write_bytes(&self.path, bytes.as_bytes(), 0o600)?;
        self.iv_index = iv;
        self.next_seq = floor;
        self.persisted_end = next_end;
        self.corrupted = None;
        Ok(())
    }

    pub fn sync_iv_index(&mut self, new_iv: u32) -> Result<()> {
        if let Some(ref reason) = self.corrupted {
            bail!("mesh_seq store corrupted ({reason}); refusing IV sync overwrite");
        }
        if new_iv <= self.iv_index {
            return Ok(());
        }
        let next_end = MESH_SEQ_BLOCK.min(MESH_SEQ_MAX + 1);
        let bytes = json!({"seq": next_end, "iv_index": new_iv}).to_string();
        atomic_write_bytes(&self.path, bytes.as_bytes(), 0o600)?;
        self.iv_index = new_iv;
        self.next_seq = 1;
        self.persisted_end = next_end;
        Ok(())
    }

    pub async fn sync_iv_index_async(&mut self, new_iv: u32) -> Result<()> {
        if let Some(ref reason) = self.corrupted {
            bail!("mesh_seq store corrupted ({reason}); refusing IV sync overwrite");
        }
        if new_iv <= self.iv_index {
            return Ok(());
        }
        let next_end = MESH_SEQ_BLOCK.min(MESH_SEQ_MAX + 1);
        let bytes = json!({"seq": next_end, "iv_index": new_iv}).to_string();
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || atomic_write_bytes(&path, bytes.as_bytes(), 0o600))
            .await
            .map_err(|e| anyhow::anyhow!("mesh_seq IV write task panicked: {e}"))??;
        self.iv_index = new_iv;
        self.next_seq = 1;
        self.persisted_end = next_end;
        Ok(())
    }

    pub async fn ensure_headroom_async(&mut self, count: u32) -> Result<()> {
        if let Some(ref reason) = self.corrupted {
            bail!(
                "mesh_seq store corrupted ({reason}); allocation paused pending trusted recovery"
            );
        }
        if count == 0 {
            return Ok(());
        }
        let end = (self.next_seq as u64) + (count as u64);
        if end > (MESH_SEQ_MAX as u64) + 1 {
            return Ok(());
        }
        let end_u32 = end as u32;
        if end_u32 > self.persisted_end {
            let need = end_u32 - self.persisted_end;
            let blocks = need.div_ceil(MESH_SEQ_BLOCK);
            let new_end = self
                .persisted_end
                .saturating_add(blocks.saturating_mul(MESH_SEQ_BLOCK))
                .min(MESH_SEQ_MAX + 1);
            let bytes = json!({"seq": new_end, "iv_index": self.iv_index}).to_string();
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || atomic_write_bytes(&path, bytes.as_bytes(), 0o600))
                .await
                .map_err(|e| anyhow::anyhow!("mesh_seq block write task panicked: {e}"))??;
            self.persisted_end = new_end;
        }
        Ok(())
    }

    pub fn reserve(&mut self, count: u32) -> Result<u32> {
        if let Some(ref reason) = self.corrupted {
            bail!(
                "mesh_seq store corrupted ({reason}); allocation paused pending trusted recovery"
            );
        }
        if count == 0 {
            bail!("cannot reserve 0 mesh SEQs");
        }
        let end = (self.next_seq as u64) + (count as u64);
        if end > (MESH_SEQ_MAX as u64) + 1 {
            bail!("BLE Mesh 24-bit SEQ space exhausted at {}", self.next_seq);
        }
        let end_u32 = end as u32;
        if end_u32 > self.persisted_end {
            let need = end_u32 - self.persisted_end;
            let blocks = need.div_ceil(MESH_SEQ_BLOCK);
            let new_end = self
                .persisted_end
                .saturating_add(blocks.saturating_mul(MESH_SEQ_BLOCK))
                .min(MESH_SEQ_MAX + 1);
            let bytes = json!({"seq": new_end, "iv_index": self.iv_index}).to_string();
            // Persist before advancing in-memory state; fail-closed if disk write fails.
            atomic_write_bytes(&self.path, bytes.as_bytes(), 0o600)?;
            self.persisted_end = new_end;
        }
        let start = self.next_seq;
        self.next_seq = end_u32;
        Ok(start)
    }
}

impl SeqSource for MeshSeqStore {
    fn reserve(&mut self, count: u32) -> Result<u32> {
        MeshSeqStore::reserve(self, count)
    }
}

/// Determine whether local BLE Mesh writes are allowed (guards against colliding with healthy Primary).
pub fn mesh_writes_allowed(ble_mode: &str, role_state: &HubRoleState) -> bool {
    ble_mode == "parallel" || role_state.get() == ROLE_PRIMARY
}

impl Default for MeshGatewaySettings {
    fn default() -> Self {
        Self {
            rssi_min: -85,
            reconn_s: 30,
            filter: String::new(),
            prov_enabled: false,
        }
    }
}

pub(crate) fn is_esphome_auth_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("noise")
        || lower.contains("psk")
        || lower.contains("handshake")
        || lower.contains("auth")
}

pub(crate) fn should_reset_esphome_backoff(saw_frame: bool, session_elapsed: Duration) -> bool {
    saw_frame || session_elapsed >= Duration::from_secs(30)
}

pub(crate) fn esphome_reconnect_delay(
    attempts: u32,
    is_auth_error: bool,
    jitter_seed: u64,
) -> Duration {
    let base_s = if is_auth_error { 30u64 } else { 5u64 };
    let cap_s = if is_auth_error { 300u64 } else { 60u64 };
    let shift = attempts.saturating_sub(1).min(5);
    let raw_ms = base_s
        .saturating_mul(1u64 << shift)
        .min(cap_s)
        .saturating_mul(1000);
    // SplitMix64 mixing for deterministic ±20% jitter without extra RNG dependencies.
    let mut z = jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let span = raw_ms / 5; // 20%
    let offset = if span > 0 { z % (span * 2 + 1) } else { 0 };
    let jittered_ms = raw_ms.saturating_sub(span).saturating_add(offset);
    Duration::from_millis(jittered_ms.max(1000))
}

fn load_ble_gateway_mesh_settings(data_dir: &std::path::Path) -> MeshGatewaySettings {
    let mut s = MeshGatewaySettings::default();
    if let Ok(raw) = std::fs::read_to_string(data_dir.join("local/ble-gateway.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(n) = v.get("mesh_proxy_rssi_min").and_then(|x| x.as_i64()) {
                s.rssi_min = n.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            }
            if let Some(n) = v.get("mesh_reconnect_s").and_then(|x| x.as_u64()) {
                s.reconn_s = n;
            }
            if let Some(f) = v.get("mesh_proxy_filter").and_then(|x| x.as_str()) {
                s.filter = f.to_string();
            }
            if let Some(b) = v.get("mesh_prov_enabled").and_then(|x| x.as_bool()) {
                s.prov_enabled = b;
            }
        }
    }
    s
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_mesh_proxy(
    slot: &mut MeshProxySlot,
    want_enabled: bool,
    want_mode: String,
    want_settings: MeshGatewaySettings,
    data_dir: &std::path::Path,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    link_hub: &Arc<UniHomeLinkHub>,
    ble_stats: &Arc<BleStats>,
    esphome_pool: &Arc<EsphomeProxyPool>,
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    engine_tok: &CancellationToken,
) {
    let task_dead = slot.handle.as_ref().is_some_and(|h| h.is_finished());
    let needs_restart = slot.enabled
        && want_enabled
        && (slot.mode != want_mode || slot.settings != want_settings || task_dead);
    if (slot.enabled && !want_enabled) || needs_restart {
        slot.adv_tx = None;
        if let (Some(t), Some(h)) = (slot.tok.take(), slot.handle.take()) {
            stop_task_grace(t, h, Duration::from_millis(500)).await;
        } else if let Some(t) = slot.tok.take() {
            t.cancel();
        }
        mesh_cmd_bus.attach(None);
        ble_stats
            .mesh_proxy_connected
            .store(false, Ordering::Relaxed);
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        slot.enabled = false;
    }

    if want_enabled && !slot.enabled {
        let (mtx, mrx) = tokio::sync::mpsc::channel::<MeshAdvCandidate>(256);
        let tok = engine_tok.child_token();
        let mh = tokio::spawn(run_mesh_proxy_manager(
            data_dir.to_path_buf(),
            Arc::clone(bus),
            Arc::clone(store),
            Arc::clone(role_state),
            Arc::clone(link_hub),
            Arc::clone(ble_stats),
            Arc::clone(esphome_pool),
            Arc::clone(mesh_cmd_bus),
            mrx,
            want_mode.clone(),
            want_settings.rssi_min,
            want_settings.reconn_s,
            want_settings.filter.clone(),
            want_settings.prov_enabled,
            tok.clone(),
        ));
        slot.adv_tx = Some(mtx);
        slot.tok = Some(tok);
        slot.handle = Some(mh);
        slot.enabled = true;
    }
    slot.mode = want_mode;
    slot.settings = want_settings;
}

fn suppress_reset_pending_actions(objs: &mut Vec<(u16, &[u8])>, reset_pending: bool) {
    if reset_pending {
        objs.retain(|(eid, _)| !is_mibeacon_event_eid(u32::from(*eid)));
    }
}

/// Publish one decrypted MiBeacon frame on the device's `notify/iot` bus topic.
///
/// Per object this emits the legacy synthetic `siid 90` properties (UniHome / HA view) and then
/// the spec-native messages (`type: "property"` / `type: "event"`, real MIoT ids) that Geek
/// `deviceInput` nodes and spec-id DAG rules consume. Nothing is built without a subscriber.
fn publish_mibeacon_notify(
    bus: &MipsBus,
    dev: &AuthedBle,
    pdid: u32,
    bus_props: &[(u32, u32, LinkVal)],
    objs: &[(u16, &[u8])],
    catalog: &spec_map::SpecCatalog,
) {
    if !bus.has_subscribers(&dev.notify_topic) {
        return;
    }
    let mut spec_msgs = Vec::new();
    for (eid, edata) in objs {
        if *eid == 0 {
            continue;
        }
        spec_msgs.extend(catalog.translate(&dev.model, pdid, *eid, edata));
    }
    for (siid, piid, val) in bus_props.iter().filter(|(siid, _, _)| *siid > 0) {
        if let Ok(ev_bytes) = serde_json::to_vec(&json!({
            "did": dev.did,
            "siid": siid,
            "piid": piid,
            "value": val.to_json(),
        })) {
            bus.publish(&dev.notify_topic, ev_bytes);
        }
    }
    spec_map::publish_spec_msgs(bus, &dev.notify_topic, &dev.did, &spec_msgs);
}

/// Unified BLE Gateway + macOS CoreBluetooth + BLE Mesh + ESPHome Proxy pool engine.
#[allow(clippy::too_many_arguments)]
pub async fn run_ble_engine(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    cancel: CancellationToken,
) -> Result<()> {
    let (
        data_dir,
        nodes,
        esphome_enabled,
        ble_mesh_enabled,
        host_ble_enabled,
        ble_gw_enabled,
        ble_mode,
    ) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.core.data_dir.clone(),
            g.ble
                .esphome_nodes
                .iter()
                .take(16)
                .cloned()
                .collect::<Vec<_>>(),
            g.features.esphome_proxies,
            g.features.ble_mesh,
            g.features.host_ble,
            g.features.ble_gateway,
            g.ble.mode.clone(),
        )
    };
    let dd_c = data_dir.clone();
    let st_c = Arc::clone(&store);
    let nodes_c = nodes.clone();
    let (mesh_settings, esphome_specs, (authed_by_mac, mut replay_window, replay_ready), spec_catalog) =
        tokio::task::spawn_blocking(move || {
            let ms = load_ble_gateway_mesh_settings(&dd_c);
            let specs = if esphome_enabled {
                load_esphome_specs(&dd_c, &nodes_c)
            } else {
                Vec::new()
            };
            let mut authed: HashMap<u64, AuthedBle> = HashMap::new();
            let mut rw = MiBeaconReplayWindow::new();
            if let Ok(okeys) = st_c.load_offline_keys() {
                for b in okeys.all_ble_devices() {
                    if let Some(key) = parse_beaconkey_hex(&b.beaconkey) {
                        if let Some(mac_u64) = parse_mac_u64(&b.mac) {
                            if !b.did.is_empty() {
                                let expanded = expand_legacy_beaconkey(&key, false)
                                    .unwrap_or_else(|_| key.clone());
                                let cipher = <[u8; 16]>::try_from(expanded.as_slice())
                                    .ok()
                                    .map(|k| Aes128Enc::new((&k).into()));
                                let notify_topic = format!("local/appMsg/notify/iot/{}", b.did);
                                authed.insert(
                                    mac_u64,
                                    AuthedBle {
                                        did: b.did.clone(),
                                        pdid: b.pdid,
                                        model: b.model.clone(),
                                        key,
                                        cipher,
                                        notify_topic,
                                    },
                                );
                                rw.pin_device(mac_u64);
                            }
                        }
                    }
                }
            }
            let replay_path = dd_c.join("local/mibeacon_replay.json");
            let replay_ready = match load_mibeacon_replay(&replay_path) {
                Ok(Some(snapshot)) => {
                    rw.restore(&snapshot);
                    true
                }
                Ok(None) => true,
                Err(e) => {
                    tracing::error!(error = %e, "MiBeacon replay state is corrupt; authenticated MiBeacon processing disabled");
                    false
                }
            };
            let models: std::collections::HashSet<String> =
                authed.values().map(|a| a.model.clone()).collect();
            let catalog = spec_map::SpecCatalog::load(&dd_c, &models);
            (ms, specs, (authed, rw, replay_ready), catalog)
        })
        .await
        .unwrap_or_else(|_| {
            (
                MeshGatewaySettings::default(),
                Vec::new(),
                (HashMap::new(), MiBeaconReplayWindow::new(), false),
                spec_map::SpecCatalog::empty(),
            )
        });
    ble_stats
        .authed_devices
        .store(authed_by_mac.len(), Ordering::Relaxed);
    tracing::info!(
        authed_ble = authed_by_mac.len(),
        esphome_nodes = nodes.len(),
        ble_mesh = ble_mesh_enabled,
        "BLE engine armed"
    );

    let engine_tok = cancel.child_token();
    let (adv_tx, mut adv_rx) = tokio::sync::mpsc::channel::<BleAdvMsg>(512);
    let esphome_pool = EsphomeProxyPool::new();

    let mut mesh_slot = MeshProxySlot {
        adv_tx: None,
        tok: None,
        handle: None,
        enabled: false,
        mode: ble_mode.clone(),
        settings: mesh_settings.clone(),
    };
    if ble_mesh_enabled {
        reconcile_mesh_proxy(
            &mut mesh_slot,
            true,
            ble_mode,
            mesh_settings,
            &data_dir,
            &bus,
            &store,
            &role_state,
            &link_hub,
            &ble_stats,
            &esphome_pool,
            &mesh_cmd_bus,
            &engine_tok,
        )
        .await;
    } else {
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        ble_stats
            .mesh_proxy_connected
            .store(false, Ordering::Relaxed);
        mesh_cmd_bus.attach(None);
    }

    // Optional macOS CoreBluetooth / Linux raw HCI host radio scanner (passive local RF)
    let want_cb = host_ble_enabled || (ble_gw_enabled && cfg!(target_os = "macos"));
    let mut hci_handle: Option<std::thread::JoinHandle<()>> = None;
    let mut host_scanning = false;
    if want_cb && cfg!(target_os = "macos") {
        host_scanning = macos_cb::start_scan(adv_tx.clone());
        if !host_scanning {
            tracing::warn!("macOS CoreBluetooth scanner failed to initialize");
        }
    } else if host_ble_enabled && cfg!(target_os = "linux") {
        hci_handle = linux_hci::spawn_linux_hci_scan_tracked(
            adv_tx.clone(),
            engine_tok.child_token(),
            Some(Arc::clone(&ble_stats)),
        );
        host_scanning = hci_handle.is_some();
    }
    ble_stats.scanning.store(host_scanning, Ordering::Relaxed);

    // Optional ESPHome :6053 Proxy Pool (up to 16 nodes, plaintext or Noise NNpsk0 + GATT proxy)
    let mut proxy_handles = Vec::new();
    if esphome_enabled {
        for spec in esphome_specs {
            let tok = engine_tok.child_token();
            let atx = adv_tx.clone();
            let pool = Arc::clone(&esphome_pool);
            let stats = Arc::clone(&ble_stats);
            let h = tokio::spawn(async move {
                let mut fail_attempts: u32 = 0;
                let node_hash = {
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for b in spec.key().bytes() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    h
                };
                while !tok.is_cancelled() {
                    let session_start = Instant::now();
                    let mut conn_guard = EsphomeConnGuard {
                        up: false,
                        stats: Arc::clone(&stats),
                    };
                    let r = run_esphome_proxy(&spec, Some(Arc::clone(&pool)), tok.clone(), |adv| {
                        conn_guard.mark_up();
                        let mac_le = Some(u64_to_mac_le(adv.address));
                        let rssi = adv.rssi.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        for (u16_id, data) in adv.svc_data_16 {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: u16_id,
                                rssi,
                                data,
                            });
                        }
                        for msg in adv.mesh_messages {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: AD_UUID_MESH_MESSAGE,
                                rssi,
                                data: msg,
                            });
                        }
                        for bcn in adv.mesh_beacons {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: AD_UUID_MESH_BEACON,
                                rssi,
                                data: bcn,
                            });
                        }
                    })
                    .await;
                    let saw_frame = conn_guard.up;
                    let session_elapsed = session_start.elapsed();
                    conn_guard.reset();
                    if should_reset_esphome_backoff(saw_frame, session_elapsed) {
                        fail_attempts = 0;
                    }
                    fail_attempts = fail_attempts.saturating_add(1);
                    let is_auth_err = r
                        .as_ref()
                        .err()
                        .is_some_and(|e| is_esphome_auth_error(&e.to_string()));
                    let time_seed = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    let delay = esphome_reconnect_delay(
                        fail_attempts,
                        is_auth_err,
                        node_hash ^ u64::from(fail_attempts) ^ time_seed,
                    );
                    if let Err(e) = r {
                        tracing::debug!(
                            node = %spec.key(),
                            error = %e,
                            attempts = fail_attempts,
                            retry_ms = delay.as_millis() as u64,
                            auth_error = is_auth_err,
                            "ESPHome node disconnected; retrying with backoff"
                        );
                    }
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            });
            proxy_handles.push(h);
        }
    }

    let mut cmd_rx = bus.register_rpc("local/ble/meshWrite");
    let role_c = Arc::clone(&role_state);
    let engine_start = Instant::now();
    let mut cfg_rx = ble_stats.subscribe_cfg();
    let replay_path = data_dir.join("local/mibeacon_replay.json");
    let mut last_persisted_replay = replay_window.snapshot();
    let mut replay_flush_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + REPLAY_FLUSH_INTERVAL,
        REPLAY_FLUSH_INTERVAL,
    );
    replay_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = replay_flush_tick.tick(), if replay_ready => {
                let snapshot = replay_window.snapshot();
                if snapshot != last_persisted_replay {
                    let path = replay_path.clone();
                    let to_write = snapshot.clone();
                    match tokio::task::spawn_blocking(move || persist_mibeacon_replay(&path, &to_write)).await {
                        Ok(Ok(())) => last_persisted_replay = snapshot,
                        Ok(Err(e)) => tracing::warn!(error = %e, "failed to persist MiBeacon replay state"),
                        Err(e) => tracing::warn!(error = %e, "MiBeacon replay persistence task failed"),
                    }
                }
            }
            Ok(()) = cfg_rx.changed() => {
                let (live_mesh, live_mode) = {
                    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
                    (g.features.ble_mesh, g.ble.mode.clone())
                };
                let dd_c = data_dir.clone();
                let live_settings = tokio::task::spawn_blocking(move || load_ble_gateway_mesh_settings(&dd_c))
                    .await
                    .unwrap_or_else(|_| mesh_slot.settings.clone());
                reconcile_mesh_proxy(
                    &mut mesh_slot,
                    live_mesh,
                    live_mode,
                    live_settings,
                    &data_dir,
                    &bus,
                    &store,
                    &role_state,
                    &link_hub,
                    &ble_stats,
                    &esphome_pool,
                    &mesh_cmd_bus,
                    &engine_tok,
                )
                .await;
            }
            Some(adv) = adv_rx.recv() => {
                ble_stats.frames_rx.fetch_add(1, Ordering::Relaxed);
                let fb_mac_le = adv.mac;
                let uuid16 = adv.uuid16;
                let rssi = adv.rssi as i32;
                let payload = adv.data;
                if let Some(ref mtx) = mesh_slot.adv_tx {
                    let is_raw_mesh = matches!(uuid16, AD_UUID_MESH_MESSAGE | AD_UUID_MESH_BEACON);
                    let is_mesh_cand = (is_raw_mesh || fb_mac_le.is_some())
                        && match uuid16 {
                            0xFE95 => {
                                payload.len() >= 5 && {
                                    let fctrl = u16::from_le_bytes([payload[0], payload[1]]);
                                    (fctrl & 0x0080) != 0 && (fctrl & 0x0008) == 0
                                }
                            }
                            0x1828 | 0x1827 | AD_UUID_MESH_MESSAGE | AD_UUID_MESH_BEACON => true,
                            _ => false,
                        };
                    if is_mesh_cand {
                        let mac_str = fb_mac_le.as_ref().map(format_mac_le).unwrap_or_default();
                        if uuid16 == 0xFE95 {
                            let _ = mtx.try_send(MeshAdvCandidate {
                                mac: mac_str,
                                rssi,
                                local_name: String::new(),
                                svc_data_16: vec![(uuid16, payload.clone())],
                                seen_at: Instant::now(),
                            });
                        } else {
                            let _ = mtx.try_send(MeshAdvCandidate {
                                mac: mac_str,
                                rssi,
                                local_name: String::new(),
                                svc_data_16: vec![(uuid16, payload)],
                                seen_at: Instant::now(),
                            });
                            continue;
                        }
                    }
                }
                if matches!(uuid16, mesh_core::QINGPING_UUID16 | mesh_core::ATC_PVVX_UUID16 | mesh_core::SWITCHBOT_UUID16) {
                    let fb_str = fb_mac_le.as_ref().map(format_mac_le).unwrap_or_default();
                    let decoded = match uuid16 {
                        mesh_core::QINGPING_UUID16 => mesh_core::decode_qingping(&payload, &fb_str),
                        mesh_core::ATC_PVVX_UUID16 => mesh_core::decode_atc_pvvx(&payload, &fb_str),
                        mesh_core::SWITCHBOT_UUID16 => mesh_core::decode_switchbot(Some(&payload), None, &fb_str),
                        _ => None,
                    };
                    if let Some(frame) = decoded {
                        let topic = format!("local/ble/passive/{}", frame.mac);
                        if bus.has_subscribers(&topic) {
                            let mut readings_map = serde_json::Map::with_capacity(frame.readings.len());
                            for r in &frame.readings {
                                let jv = match r.value {
                                    mesh_core::PassiveBleVal::Bool(b) => Value::Bool(b),
                                    mesh_core::PassiveBleVal::Int(i) => json!(i),
                                    mesh_core::PassiveBleVal::Float(fv) => json!(fv),
                                };
                                readings_map.insert(r.key.to_string(), jv);
                            }
                            if let Ok(ev_bytes) = serde_json::to_vec(&json!({
                                "mac": frame.mac,
                                "brand": frame.brand,
                                "model": frame.model,
                                "protocol": frame.protocol,
                                "frame_cnt": frame.frame_cnt,
                                "encrypted": frame.encrypted,
                                "rssi": rssi,
                                "readings": Value::Object(readings_map),
                            })) {
                                bus.publish(&topic, ev_bytes);
                            }
                        }
                    }
                    continue;
                }
                if uuid16 == 0xFE95 && replay_ready {
                    let fb_mac_u64 = fb_mac_le.as_ref().map(mac_le_to_u64).unwrap_or(0);
                    if let Some(dedup_f) = extract_fe95_dedup_fields(&payload, fb_mac_u64) {
                        if let Some(dev) = authed_by_mac.get(&dedup_f.mac_u64) {
                            if let Ok(frame) = parse_mibeacon_ref(&payload, fb_mac_le) {
                                let full_cnt = extract_mibeacon_full_counter_ref(&frame);
                                let now_ms = engine_start.elapsed().as_millis() as u64;
                                if !replay_window.should_decrypt(frame.mac_u64, full_cnt, now_ms, frame.payload) {
                                    continue;
                                }
                                if let Ok((pt, dec_cnt)) = decrypt_mibeacon_ref_with_cipher(&frame, dev.cipher.as_ref(), &dev.key) {
                                    replay_window.commit(frame.mac_u64, dec_cnt, now_ms, frame.payload);
                                    let reset_pending = replay_window.reset_pending(frame.mac_u64);
                                    let mut objs = parse_live_mibeacon_objects_ref(&pt);
                                    suppress_reset_pending_actions(&mut objs, reset_pending);
                                    let wants_notify = bus.has_subscribers(&dev.notify_topic);
                                    let mut link_props = Vec::new();
                                    let mut bus_props = Vec::new();
                                    for (eid, edata) in &objs {
                                        if *eid == 0 {
                                            continue;
                                        }
                                        let views = decode_mibeacon_eid_views(*eid, edata, wants_notify);
                                        link_props.extend(views.link);
                                        bus_props.extend(views.bus);
                                    }
                                    tracing::debug!(did = %dev.did, pdid = frame.product_id, obj_cnt = objs.len(), props = link_props.len(), reset_pending, "mibeacon decoded");
                                    ble_stats.frames_decrypted.fetch_add(1, Ordering::Relaxed);
                                    let pdid = if dev.pdid > 0 { dev.pdid } else { frame.product_id as u32 };
                                    link_hub.publish_mibeacon(&dev.did, pdid, rssi, &link_props);
                                    publish_mibeacon_notify(&bus, dev, pdid, &bus_props, &objs, &spec_catalog);
                                }
                            }
                        }
                    }
                }
            }
            Some((req, rep)) = cmd_rx.recv() => {
                let (live_mesh, mode_c) = {
                    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
                    (g.features.ble_mesh, g.ble.mode.clone())
                };
                if live_mesh != mesh_slot.enabled || mode_c != mesh_slot.mode {
                    let dd_c = data_dir.clone();
                    let live_settings = tokio::task::spawn_blocking(move || load_ble_gateway_mesh_settings(&dd_c))
                        .await
                        .unwrap_or_else(|_| mesh_slot.settings.clone());
                    reconcile_mesh_proxy(
                        &mut mesh_slot,
                        live_mesh,
                        mode_c.clone(),
                        live_settings,
                        &data_dir,
                        &bus,
                        &store,
                        &role_state,
                        &link_hub,
                        &ble_stats,
                        &esphome_pool,
                        &mesh_cmd_bus,
                        &engine_tok,
                    )
                    .await;
                }
                if mesh_slot.enabled {
                    // Yield once so a freshly spawned run_mesh_proxy_manager can attach cmd_tx.
                    tokio::task::yield_now().await;
                }
                if !mesh_slot.enabled {
                    let _ = rep.send(br#"{"code":-4004,"message":"ble_mesh disabled"}"#.to_vec());
                } else if !mesh_writes_allowed(&mode_c, &role_c) {
                    let _ = rep.send(br#"{"code":-4003,"message":"ERR_READONLY"}"#.to_vec());
                } else if let Ok(v) = serde_json::from_slice::<Value>(&req) {
                    let did = v.get("did").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let siid_opt = match v.get("siid").filter(|x| !x.is_null()) {
                        None => Some(2u8),
                        Some(x) => x.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1),
                    };
                    let Some(siid) = siid_opt else {
                        let _ = rep.send(br#"{"code":-4004,"message":"siid/piid/aiid out of u8 range"}"#.to_vec());
                        continue;
                    };
                    if let Some(raw_aiid) = v.get("aiid").filter(|x| !x.is_null()) {
                        let Some(aiid) = raw_aiid.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1) else {
                            let _ = rep.send(br#"{"code":-4004,"message":"siid/piid/aiid out of u8 range"}"#.to_vec());
                            continue;
                        };
                        let ins = v.get("in").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                        match mesh_cmd_bus.dispatch(MeshOp::Action { did, siid, aiid, in_params: ins }).await {
                            Ok(()) => { let _ = rep.send(br#"{"code":0,"message":"ok"}"#.to_vec()); }
                            Err(e) => { let _ = rep.send(json!({"code":-4001,"message":e.to_string()}).to_string().into_bytes()); }
                        }
                    } else if let Some(raw_piid) = v.get("piid").filter(|x| !x.is_null()) {
                        let Some(piid) = raw_piid.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1) else {
                            let _ = rep.send(br#"{"code":-4004,"message":"siid/piid/aiid out of u8 range"}"#.to_vec());
                            continue;
                        };
                        let val = v.get("value").cloned().unwrap_or(Value::Null);
                        let op = if val.is_null() {
                            MeshOp::Get { did, siid, piid }
                        } else {
                            MeshOp::Set { did, siid, piid, value: val, ack: true }
                        };
                        match mesh_cmd_bus.dispatch(op).await {
                            Ok(()) => { let _ = rep.send(br#"{"code":0,"message":"ok"}"#.to_vec()); }
                            Err(e) => { let _ = rep.send(json!({"code":-4001,"message":e.to_string()}).to_string().into_bytes()); }
                        }
                    } else {
                        let _ = rep.send(br#"{"code":-4004,"message":"missing piid or aiid"}"#.to_vec());
                    }
                } else {
                    let _ = rep.send(br#"{"code":-4004,"message":"invalid meshWrite JSON"}"#.to_vec());
                }
            }
        }
    }

    if replay_ready {
        let snapshot = replay_window.snapshot();
        if snapshot != last_persisted_replay {
            let path = replay_path.clone();
            if let Ok(Err(e)) =
                tokio::task::spawn_blocking(move || persist_mibeacon_replay(&path, &snapshot)).await
            {
                tracing::warn!(error = %e, "failed to persist final MiBeacon replay state");
            }
        }
    }
    engine_tok.cancel();
    if want_cb && cfg!(target_os = "macos") {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(macos_cb::stop_scan),
        )
        .await;
    }
    if let Some(jh) = hci_handle.take() {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            }),
        )
        .await;
    }
    ble_stats.scanning.store(false, Ordering::Relaxed);
    mesh_slot.adv_tx = None;
    if let (Some(t), Some(h)) = (mesh_slot.tok.take(), mesh_slot.handle.take()) {
        stop_task_grace(t, h, Duration::from_millis(500)).await;
    } else if let Some(t) = mesh_slot.tok.take() {
        t.cancel();
    }
    mesh_cmd_bus.attach(None);
    bus.unregister_rpc("local/ble/meshWrite");
    for mut h in proxy_handles {
        if tokio::time::timeout(Duration::from_millis(500), &mut h)
            .await
            .is_err()
        {
            h.abort();
            let _ = h.await;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
