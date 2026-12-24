//! One-shot Mi Home Cloud QR login & offline BLE/Mesh key sync (`POST /api/offline-qr`).
//!
//! Security & privacy invariants:
//! - Strictly allowlists Xiaomi auth/cloud hosts over HTTPS `:443`.
//! - Never persists `ssecurity`, `serviceToken`, or user account credentials to disk.
//! - Uses a persistent bounded 2-worker pool instead of spawning OS threads every 2.2s poll.

use crate::ble::BleStats;
use crate::integrations::luci_api::{
    valid_hex32, MAX_OFFLINE_BLE_DEVICES, MAX_OFFLINE_CATALOG, MAX_OFFLINE_MESH_DEVICES,
    MAX_OFFLINE_MESH_RULES,
};
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::secondary::HubRoleState;
use crate::store::{HubStore, OfflineBleKey};
use anyhow::Result;
pub use protocols_core::xiaomi_qr::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PERSISTENT_POOL_THREADS: usize = 2;
const MAX_QR_WORKERS: usize = PERSISTENT_POOL_THREADS;
const POOL_QUEUE_BOUND: usize = 16;
const MAX_CANCELLED_SESSIONS: usize = 128;
const CANCELLED_SESSION_TTL: Duration = Duration::from_secs(600);

#[derive(Debug)]
struct SyncCancelled;

impl std::fmt::Display for SyncCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QR session cancelled")
    }
}

impl std::error::Error for SyncCancelled {}

type QrJob = Box<dyn FnOnce() + Send + 'static>;

fn qr_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_QR_WORKERS)))
}

fn qr_worker_pool() -> &'static mpsc::SyncSender<QrJob> {
    static POOL: OnceLock<mpsc::SyncSender<QrJob>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<QrJob>(POOL_QUEUE_BOUND);
        let shared_rx = Arc::new(Mutex::new(rx));
        for idx in 0..PERSISTENT_POOL_THREADS {
            let rx_c = Arc::clone(&shared_rx);
            let _ = std::thread::Builder::new()
                .name(format!("xh-qr-pool-{idx}"))
                .stack_size(512 * 1024)
                .spawn(move || loop {
                    let job = {
                        let guard = rx_c.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match job {
                        Ok(task) => task(),
                        Err(_) => break,
                    }
                });
        }
        tx
    })
}

#[derive(Default)]
pub struct OfflineQrStore {
    client: Arc<XiaomiQrClient>,
    cancelled: Arc<Mutex<HashMap<String, Instant>>>,
}

fn mark_session_cancelled(map: &Mutex<HashMap<String, Instant>>, sid: &str) {
    if sid.is_empty() || sid.len() > 256 {
        return;
    }
    let now = Instant::now();
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, exp| *exp > now);
    if g.len() >= MAX_CANCELLED_SESSIONS {
        if let Some(oldest) = g
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
        {
            g.remove(&oldest);
        }
    }
    g.insert(sid.to_string(), now + CANCELLED_SESSION_TTL);
}

fn is_session_cancelled(map: &Mutex<HashMap<String, Instant>>, sid: &str) -> bool {
    if sid.is_empty() {
        return false;
    }
    let now = Instant::now();
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, exp| *exp > now);
    g.contains_key(sid)
}

async fn run_local_future<F, T>(make_fut: impl FnOnce() -> F + Send + 'static) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(qr_semaphore()).acquire_owned(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("QR HTTP worker queue busy"))??;
    let handle = tokio::runtime::Handle::current();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job: QrJob = Box::new(move || {
        let _permit = permit;
        let res = handle.block_on(make_fut());
        let _ = tx.send(res);
    });
    qr_worker_pool()
        .try_send(job)
        .map_err(|_| anyhow::anyhow!("QR HTTP worker pool queue full"))?;
    tokio::time::timeout(Duration::from_secs(60), rx)
        .await
        .map_err(|_| anyhow::anyhow!("QR HTTP worker job timed out"))?
        .map_err(|_| anyhow::anyhow!("QR HTTP worker job cancelled"))?
}

impl OfflineQrStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_api(
        &self,
        action: &str,
        region: &str,
        session_id: &str,
        store: &Arc<HubStore>,
        link_hub: &Arc<UniHomeLinkHub>,
        role_state: &Arc<HubRoleState>,
        ble_stats: &Arc<BleStats>,
        offline_barrier: bool,
    ) -> Value {
        if offline_barrier {
            return json!({"code": 403, "error": "当前处于离线模式，请先暂时关闭离线保护或改用手动导入 JSON"});
        }
        match action {
            "start" => {
                let client = Arc::clone(&self.client);
                let reg = region.to_string();
                match run_local_future(move || async move { client.start_session(&reg).await }).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "offline QR start_session failed");
                        json!({"code": 502, "error": "获取小米登录二维码失败"})
                    }
                }
            }
            "poll" => {
                if is_session_cancelled(&self.cancelled, session_id) {
                    return json!({"code": 0, "status": "cancelled"});
                }
                let client = Arc::clone(&self.client);
                let sid = session_id.to_string();
                match run_local_future(move || async move { client.poll_session(&sid).await }).await {
                    Ok(QrPollOutcome::Json(v)) => v,
                    Ok(QrPollOutcome::Synced(synced)) => {
                        let st = Arc::clone(store);
                        let lh = Arc::clone(link_hub);
                        let rs = Arc::clone(role_state);
                        let bs = Arc::clone(ble_stats);
                        let canc = Arc::clone(&self.cancelled);
                        let sid_c = session_id.to_string();
                        match tokio::task::spawn_blocking(move || {
                            merge_synced_into_store(synced, &st, &lh, &rs, &bs, &canc, &sid_c)
                        })
                        .await
                        {
                            Ok(Ok(v)) => v,
                            Ok(Err(e)) if e.downcast_ref::<SyncCancelled>().is_some() => {
                                json!({"code": 0, "status": "cancelled"})
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(error = %e, "save synced offline keys failed");
                                json!({"code": 500, "error": "保存离线密钥失败"})
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "save synced offline keys task failed");
                                json!({"code": 500, "error": "保存离线密钥任务异常"})
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "offline QR poll_session failed");
                        json!({"code": 502, "error": "扫码状态轮询失败"})
                    }
                }
            }
            "cancel" => {
                mark_session_cancelled(&self.cancelled, session_id);
                self.client.cancel_session(session_id).await;
                json!({"code": 0, "status": "cancelled"})
            }
            _ => json!({"code": 400, "error": "unknown offline-qr action"}),
        }
    }
}

fn merge_synced_into_store(
    synced: SyncedCloudAccount,
    store: &Arc<HubStore>,
    link_hub: &Arc<UniHomeLinkHub>,
    role_state: &Arc<HubRoleState>,
    ble_stats: &Arc<BleStats>,
    cancelled: &Mutex<HashMap<String, Instant>>,
    session_id: &str,
) -> Result<Value> {
    if (!synced.mesh_netkey.is_empty() && !valid_hex32(&synced.mesh_netkey))
        || (!synced.mesh_appkey.is_empty() && !valid_hex32(&synced.mesh_appkey))
    {
        anyhow::bail!("invalid mesh key format from cloud sync");
    }
    let (ble_cnt, mesh_cnt, mesh_ready) = store.update_offline_keys(|okeys| {
        if is_session_cancelled(cancelled, session_id) {
            return Err(SyncCancelled.into());
        }
        for (k, v) in synced.mesh_ctl {
            okeys.mesh_ctl.insert(k, v);
        }
        if !synced.mesh_netkey.is_empty() {
            okeys.mesh_netkey = synced.mesh_netkey;
        }
        if !synced.mesh_appkey.is_empty() {
            okeys.mesh_appkey = synced.mesh_appkey;
        }
        if synced.mesh_iv_index > 0 {
            okeys.mesh_iv_index = synced.mesh_iv_index;
        }
        okeys.catalog.extend(synced.catalog);

        for rule in synced.mesh_rules {
            if let Some(pdid) = rule.get("pdid").and_then(|v| v.as_u64()) {
                okeys
                    .mesh_rules
                    .retain(|existing| existing.get("pdid").and_then(|v| v.as_u64()) != Some(pdid));
            }
            okeys.mesh_rules.push(rule);
        }

        let mut mesh_by_did: HashMap<String, Value> = okeys
            .mesh_devices
            .drain(..)
            .filter_map(|v| Some((v.get("did")?.as_str()?.to_string(), v)))
            .collect();
        for mobj in synced.mesh_devices {
            if let Some(did) = mobj.get("did").and_then(|v| v.as_str()).map(str::to_string) {
                mesh_by_did.insert(did, mobj);
            }
        }
        okeys.mesh_devices = mesh_by_did.into_values().collect();

        let mut ble_by_did: HashMap<String, OfflineBleKey> = okeys
            .ble_devices
            .drain(..)
            .map(|b| (b.did.clone(), b))
            .collect();
        for b in synced.ble_devices {
            let did = b.did.clone();
            ble_by_did.insert(
                did,
                OfflineBleKey {
                    did: b.did,
                    mac: b.mac,
                    pdid: b.pdid,
                    name: b.name,
                    model: b.model,
                    beaconkey: b.beaconkey,
                    room: b.room,
                    spec_supported: true,
                },
            );
        }
        okeys.ble_devices = ble_by_did.into_values().collect();

        if okeys.catalog.len() > MAX_OFFLINE_CATALOG
            || okeys.mesh_devices.len() > MAX_OFFLINE_MESH_DEVICES
            || okeys.ble_devices.len() > MAX_OFFLINE_BLE_DEVICES
            || okeys.legacy_devices.len() > MAX_OFFLINE_BLE_DEVICES
            || okeys.mesh_rules.len() > MAX_OFFLINE_MESH_RULES
        {
            anyhow::bail!("synced offline keys exceed maximum collection limits");
        }

        let ble_cnt = okeys.all_ble_devices().count();
        let mesh_cnt = okeys.mesh_devices.len();
        let mesh_ready = !okeys.mesh_netkey.is_empty() && !okeys.mesh_appkey.is_empty();
        Ok((ble_cnt, mesh_cnt, mesh_ready))
    })?;

    link_hub.seed_from_store(store, role_state);
    ble_stats.authed_devices.store(ble_cnt, Ordering::Relaxed);
    ble_stats.mesh_dev_count.store(mesh_cnt, Ordering::Relaxed);
    ble_stats.mesh_keys_ready.store(mesh_ready, Ordering::Relaxed);

    Ok(json!({
        "code": 0,
        "status": "synced",
        "ble_key_count": ble_cnt,
        "mesh_dev_count": mesh_cnt,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn offline_barrier_blocks_qr_actions() {
        let qr = OfflineQrStore::new();
        let tmp = std::env::temp_dir().join("xiaomihub_qr_barrier_test.sqlite");
        let _ = std::fs::remove_dir_all(&tmp);
        let store = Arc::new(HubStore::open(&tmp).unwrap());
        let link = crate::integrations::unihome_link::UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(0));
        let stats = BleStats::new();
        let out = qr
            .handle_api("start", "cn", "", &store, &link, &role, &stats, true)
            .await;
        assert_eq!(out["code"], 403);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
