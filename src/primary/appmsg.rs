//! Native `appMsg` device RPC service: `local/appMsg/rpcReq` and `local/appMsg/get`.
//!
//! The official `appmsg_service` picks a gateway by the device's `connect_type` and forwards the
//! RPC (`rpcReq`), or reads a property (`get`). This module is that one routing place. The geek
//! engine ([`super::geek::device::NativeDeviceIo`]), the old DAG daemon (it publishes
//! `local/appMsg/rpcReq`) and any in-process `call_rpc` client all end up in [`AppMsgRouter`].
//!
//! | `connect_type` | official gateway | here |
//! |---|---|---|
//! | 6 bleOnly, 16 bleMesh | `btService` | BLE Mesh command bus ([`MeshCommandBus`]) |
//! | 0 wifiOnly, 8 bleWifi, 12 wireline, 23 wireline2 | `lan` (miIO) | local miIO over UDP, needs `ip` + `token` ([`miio`]) |
//! | 5 virtual, 17 virtualNew | `lightGroup` | not implemented (`-206001`) |
//! | other (zigbee, bridged, matter, ...) | parent gateway bridge | not implemented (`-206001`) |
//! | no device record | `-206003` | falls back to BLE Mesh (devices known only from `offline-keys.json`) |
//!
//! Not routed on purpose:
//! * UniHome Link clients: the link protocol is client-to-hub only (`GET`/`SET`/`ACTION`); the
//!   hub never sends a command to a client and clients cannot register devices, so no device is
//!   owned by a link client.
//! * Cloud: the official `appmsg_service` has no cloud control path (`/miotspec/prop/set` needs
//!   a user token). `local/ot/*` goes up to the cloud as the hub DID and only carries hub
//!   methods. Its only cloud use is `batchGet` (`local/http/post /device/properties`), which the
//!   native hub has no signed HTTP client for, so `skipCloudGet` makes no difference here:
//!   reads never go to the cloud.
//!
//! Device state of LAN (miIO) devices: the official central is pushed `properties_changed` by
//! devices it subscribed with `miIO.sub`. The native hub subscribes only when no other central
//! holds the device ([`lansub`]) and polls the listened properties otherwise ([`poll`],
//! `appmsg/WIFI_REPORTS.md`).
//!
//! Replies follow the official shapes. `rpcReq`: `{"result":[{did,siid,piid,code}]}` for
//! `set_properties`, `{"result":[{did,siid,piid,code,value}]}` for `get_properties` and
//! `{"result":{"code":0,"out":[]}}` for `action`. A device failure (offline `-704002023`, property
//! unknown `-704002000`, a device `code`) is a per-property `code` and never an error object. A
//! routing or request failure (`-206001` no path, `-206003` no device info, `-10001`
//! unavailable, `-10002` invalid params) is `{"error":{"code","message"}}`. `get` replies
//! `{"value","ts"}` or the error object.

use self::miio::{parse_target, LanIo, LanTarget, MiioLan, CODE_OFFLINE};
use super::geek::device::{DeviceOp, RPC_TIMEOUT};
use super::geek::node::NodeError;
use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub mod miio;
pub mod lansub;
pub mod poll;
#[cfg(test)]
mod tests;

/// Bus topic of the RPC.
pub const TOPIC_RPC_REQ: &str = "local/appMsg/rpcReq";
/// Bus topic of the property read.
pub const TOPIC_GET: &str = "local/appMsg/get";

/// Device property not available (official value for a missing property).
pub const CODE_PROP_UNAVAILABLE: i64 = -704_002_000;
/// `AppMsgError.CODE.INVALID_PATH`.
pub const CODE_INVALID_PATH: i64 = -206_001;
/// `AppMsgError.CODE.DEVICE_INFO_MISSING`.
pub const CODE_DEVICE_INFO_MISSING: i64 = -206_003;
/// `MipsError.CODE.unavailable`.
pub const CODE_UNAVAILABLE: i64 = -10_001;
/// `MipsError.CODE.invalidParams`.
pub const CODE_INVALID_PARAMS: i64 = -10_002;
/// `MipsError.CODE.resourceError`.
pub const CODE_BUSY: i64 = -10_003;
/// `MipsError.CODE.internalError`.
pub const CODE_INTERNAL: i64 = -10_004;

/// Largest `set_properties` / `get_properties` batch (same limit as the link protocol).
const MAX_BATCH: usize = 64;
/// Requests handled at the same time by the bus service.
const MAX_INFLIGHT: usize = 32;
/// Age up to which a LAN read is answered from the last read of the same property.
const LAN_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_LAN_CACHE: usize = 1024;
/// Age of the device table snapshot used for routing.
const DIR_TTL: Duration = Duration::from_secs(10);
/// A miss re-reads the table after this long (a device added a moment ago).
const DIR_MISS_TTL: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------- device directory

/// What routing needs to know about one device.
#[derive(Clone, PartialEq, Eq)]
pub struct DevInfo {
    /// Official `connect_type` number as text (`"16"`).
    pub connect_type: String,
    /// LAN IP (empty when unknown).
    pub ip: String,
    /// miIO token as 32 hex digits (empty when unknown).
    pub token: String,
}

impl std::fmt::Debug for DevInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevInfo")
            .field("connect_type", &self.connect_type)
            .field("ip", &self.ip)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Lookup of device routing data by `did`. May block briefly (the router calls it off the async
/// workers).
pub trait DeviceDirectory: Send + Sync {
    /// Routing data of `did`, `None` when the hub has no record.
    fn lookup(&self, did: &str) -> Option<DevInfo>;
}

/// [`DeviceDirectory`] over the `devInfo.db` device table, re-read at most every [`DIR_TTL`].
pub struct StoreDirectory {
    store: Arc<HubStore>,
    snap: Mutex<(Option<Instant>, HashMap<String, DevInfo>)>,
}

impl StoreDirectory {
    /// Directory over `store`.
    pub fn new(store: Arc<HubStore>) -> Arc<Self> {
        Arc::new(Self { store, snap: Mutex::new((None, HashMap::new())) })
    }
}

impl DeviceDirectory for StoreDirectory {
    fn lookup(&self, did: &str) -> Option<DevInfo> {
        let mut g = self.snap.lock().unwrap_or_else(|e| e.into_inner());
        let age = g.0.map(|t| t.elapsed());
        let stale = match age {
            None => true,
            Some(a) => a > DIR_TTL || (a > DIR_MISS_TTL && !g.1.contains_key(did)),
        };
        if stale {
            if let Ok(devs) = self.store.list_devices() {
                g.1 = devs
                    .into_iter()
                    .filter(|d| !d.did.is_empty())
                    .map(|d| (d.did, DevInfo { connect_type: d.connect_type, ip: d.ip, token: d.token }))
                    .collect();
                g.0 = Some(Instant::now());
            }
        }
        g.1.get(did).cloned()
    }
}

// ---------------------------------------------------------------------- routing

enum Route {
    Mesh,
    Lan(LanTarget),
}

/// Failure of one routed op. `thrown` marks a request/routing error (an error object); the
/// others are device failures (a per-property `code`).
struct RouteErr {
    err: NodeError,
    thrown: bool,
}

impl RouteErr {
    fn thrown(code: i64, msg: impl Into<String>) -> Self {
        Self { err: NodeError::with_code(code, msg), thrown: true }
    }

    fn device(err: NodeError) -> Self {
        Self { err, thrown: false }
    }
}

fn u8_of(v: u32, what: &str) -> Result<u8, RouteErr> {
    u8::try_from(v).map_err(|_| RouteErr::thrown(CODE_INVALID_PARAMS, format!("{what} out of range")))
}

/// `(did, siid, piid)`.
pub type PropKey = (String, u32, u32);

/// The routing table: one place that knows how each kind of device is reached.
pub struct AppMsgRouter {
    mesh: Arc<MeshCommandBus>,
    link: Arc<UniHomeLinkHub>,
    dir: Option<Arc<dyn DeviceDirectory>>,
    lan: Arc<dyn LanIo>,
    lan_cache: Mutex<HashMap<PropKey, (Value, Instant)>>,
}

impl AppMsgRouter {
    /// Router with an explicit directory and LAN client.
    pub fn new(
        mesh: Arc<MeshCommandBus>,
        link: Arc<UniHomeLinkHub>,
        dir: Option<Arc<dyn DeviceDirectory>>,
        lan: Arc<dyn LanIo>,
    ) -> Arc<Self> {
        Arc::new(Self { mesh, link, dir, lan, lan_cache: Mutex::new(HashMap::new()) })
    }

    /// Production router: device table from `store`, miIO on UDP 54321.
    pub fn for_store(store: Arc<HubStore>, mesh: Arc<MeshCommandBus>, link: Arc<UniHomeLinkHub>) -> Arc<Self> {
        Self::new(mesh, link, Some(StoreDirectory::new(store)), MiioLan::new())
    }

    /// Router without a device table: every device goes to BLE Mesh.
    pub fn mesh_only(mesh: Arc<MeshCommandBus>, link: Arc<UniHomeLinkHub>) -> Arc<Self> {
        Self::new(mesh, link, None, MiioLan::new())
    }

    async fn route_of(&self, did: &str) -> Result<Route, RouteErr> {
        let info = match &self.dir {
            Some(dir) => {
                let (dir, d) = (Arc::clone(dir), did.to_string());
                tokio::task::spawn_blocking(move || dir.lookup(&d)).await.ok().flatten()
            }
            None => None,
        };
        let Some(info) = info else { return Ok(Route::Mesh) };
        match info.connect_type.trim().parse::<u32>() {
            Ok(6 | 16) | Err(_) => Ok(Route::Mesh),
            Ok(0 | 8 | 12 | 23) => parse_target(&info.ip, &info.token).map(Route::Lan).ok_or_else(|| {
                RouteErr::thrown(CODE_DEVICE_INFO_MISSING, format!("{did} has no usable LAN ip/token"))
            }),
            Ok(5 | 17) => Err(RouteErr::thrown(CODE_INVALID_PATH, "light group devices are not supported")),
            Ok(_) => Err(RouteErr::thrown(CODE_INVALID_PATH, "No valid path for this device")),
        }
    }

    /// Run one device operation on the route of its device. Replies are shaped like the official
    /// ones (see the module docs); device failures are `Err` with their `code`.
    pub async fn exec(&self, op: DeviceOp) -> Result<Value, NodeError> {
        self.route_exec(op).await.map_err(|e| e.err)
    }

    async fn route_exec(&self, op: DeviceOp) -> Result<Value, RouteErr> {
        match self.route_of(op.did()).await? {
            Route::Mesh => self.mesh_exec(op).await,
            Route::Lan(t) => self.lan_exec(&t, op).await,
        }
    }

    // ------------------------------------------------------------------ BLE Mesh

    async fn mesh_exec(&self, op: DeviceOp) -> Result<Value, RouteErr> {
        let offline = |e: anyhow::Error| RouteErr::device(NodeError::with_code(CODE_OFFLINE, e.to_string()));
        match op {
            DeviceOp::SetProperty { did, siid, piid, value } => {
                let (s, p) = (u8_of(siid, "siid")?, u8_of(piid, "piid")?);
                self.mesh
                    .dispatch_with_timeout(MeshOp::Set { did: did.clone(), siid: s, piid: p, value, ack: true }, RPC_TIMEOUT)
                    .await
                    .map_err(offline)?;
                Ok(json!({"result":[{"did": did, "siid": siid, "piid": piid, "code": 0}]}))
            }
            DeviceOp::Action { did, siid, aiid, ins } => {
                let (s, a) = (u8_of(siid, "siid")?, u8_of(aiid, "aiid")?);
                let in_params = ins.iter().map(|i| i.get("value").cloned().unwrap_or(Value::Null)).collect();
                self.mesh
                    .dispatch_with_timeout(MeshOp::Action { did, siid: s, aiid: a, in_params }, RPC_TIMEOUT)
                    .await
                    .map_err(offline)?;
                Ok(json!({"result":{"code":0}}))
            }
            DeviceOp::GetProperty { did, siid, piid, .. } => {
                // The link table is filled by mesh/BLE reports; ask the mesh only on a miss.
                if let Some(v) = self.link.prop_json(&did, siid, piid) {
                    return Ok(v);
                }
                let (s, p) = (u8_of(siid, "siid")?, u8_of(piid, "piid")?);
                let _ = self
                    .mesh
                    .dispatch_with_timeout(MeshOp::Get { did: did.clone(), siid: s, piid: p }, Duration::from_secs(3))
                    .await;
                self.link
                    .prop_json(&did, siid, piid)
                    .ok_or_else(|| RouteErr::device(NodeError::with_code(CODE_PROP_UNAVAILABLE, "property not available")))
            }
        }
    }

    // ------------------------------------------------------------------ LAN miIO

    async fn lan_exec(&self, t: &LanTarget, op: DeviceOp) -> Result<Value, RouteErr> {
        match op {
            DeviceOp::SetProperty { did, siid, piid, value } => {
                let params = json!([{"did": did, "siid": siid, "piid": piid, "value": value}]);
                let res = self.lan.call(t.clone(), "set_properties", params, RPC_TIMEOUT).await.map_err(RouteErr::device)?;
                let item = res
                    .get(0)
                    .cloned()
                    .unwrap_or_else(|| json!({"did": did, "siid": siid, "piid": piid, "code": 0}));
                Ok(json!({"result": [item]}))
            }
            DeviceOp::Action { did, siid, aiid, ins } => {
                let params = json!({"did": did, "siid": siid, "aiid": aiid, "in": ins});
                let res = self.lan.call(t.clone(), "action", params, RPC_TIMEOUT).await.map_err(RouteErr::device)?;
                let result = if res.is_null() { json!({"code": 0}) } else { res };
                Ok(json!({"result": result}))
            }
            DeviceOp::GetProperty { did, siid, piid, .. } => {
                let key = (did.clone(), siid, piid);
                if let Some(v) = self.lan_cached(&key) {
                    return Ok(v);
                }
                let params = json!([{"did": did, "siid": siid, "piid": piid}]);
                let res = self.lan.call(t.clone(), "get_properties", params, RPC_TIMEOUT).await.map_err(RouteErr::device)?;
                let item = res.get(0).cloned().unwrap_or(Value::Null);
                let code = item.get("code").and_then(Value::as_i64).unwrap_or(0);
                match item.get("value") {
                    Some(v) if code == 0 => {
                        self.lan_store(key, v.clone());
                        Ok(v.clone())
                    }
                    _ => Err(RouteErr::device(NodeError::with_code(
                        if code == 0 { CODE_PROP_UNAVAILABLE } else { code },
                        "property not available",
                    ))),
                }
            }
        }
    }

    /// miIO target of `did` when the device table routes it over the LAN (`None` otherwise).
    pub(crate) async fn lan_target(&self, did: &str) -> Option<LanTarget> {
        match self.route_of(did).await {
            Ok(Route::Lan(t)) => Some(t),
            _ => None,
        }
    }

    /// One batched `get_properties` of `props` on `did` (the LAN poller). Returns the device's
    /// result items; the values that read fine also refresh the short read cache.
    pub(crate) async fn lan_read(
        &self,
        t: &LanTarget,
        did: &str,
        props: &[(u32, u32)],
        timeout: Duration,
    ) -> Result<Vec<Value>, NodeError> {
        let params: Vec<Value> = props.iter().map(|(s, p)| json!({"did": did, "siid": s, "piid": p})).collect();
        let res = self.lan.call(t.clone(), "get_properties", Value::Array(params), timeout).await?;
        let items = match res {
            Value::Array(a) => a,
            other => {
                return Err(NodeError::with_code(CODE_PROP_UNAVAILABLE, format!("unexpected get_properties result {other}")))
            }
        };
        for it in &items {
            let ok = it.get("code").and_then(Value::as_i64).unwrap_or(0) == 0;
            if let (true, Some(v), Some(s), Some(p)) = (ok, it.get("value"), uint(it, "siid").ok(), uint(it, "piid").ok()) {
                self.lan_store((did.to_string(), s, p), v.clone());
            }
        }
        Ok(items)
    }

    fn lan_cached(&self, key: &PropKey) -> Option<Value> {
        let g = self.lan_cache.lock().unwrap_or_else(|e| e.into_inner());
        g.get(key).filter(|(_, at)| at.elapsed() < LAN_CACHE_TTL).map(|(v, _)| v.clone())
    }

    fn lan_store(&self, key: PropKey, v: Value) {
        let mut g = self.lan_cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= MAX_LAN_CACHE {
            g.retain(|_, (_, at)| at.elapsed() < LAN_CACHE_TTL);
            if g.len() >= MAX_LAN_CACHE {
                g.clear();
            }
        }
        g.insert(key, (v, Instant::now()));
    }

    // ------------------------------------------------------------------ official payloads

    /// Handle one `local/appMsg/rpcReq` payload; the reply is the JSON the official service
    /// returns (a result, or `{"error":{"code","message"}}`).
    pub async fn handle_rpc_req(self: &Arc<Self>, payload: &[u8]) -> Value {
        match serde_json::from_slice::<Value>(payload) {
            Ok(v) => self.rpc_req(v).await.unwrap_or_else(|e| error_json(&e)),
            Err(e) => error_json(&NodeError::with_code(CODE_INVALID_PARAMS, format!("invalid JSON: {e}"))),
        }
    }

    /// Handle one `local/appMsg/get` payload.
    pub async fn handle_get(&self, payload: &[u8]) -> Value {
        match serde_json::from_slice::<Value>(payload) {
            Ok(v) => self.get(&v).await.unwrap_or_else(|e| error_json(&e)),
            Err(e) => error_json(&NodeError::with_code(CODE_INVALID_PARAMS, format!("invalid JSON: {e}"))),
        }
    }

    async fn rpc_req(self: &Arc<Self>, v: Value) -> Result<Value, NodeError> {
        let v = normalize_legacy(v);
        let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
        if ty != "iot" {
            return Err(NodeError::with_code(CODE_INVALID_PARAMS, format!("{ty} not supported")));
        }
        let params = v.get("params").unwrap_or(&Value::Null);
        let did = params
            .get("did")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .ok_or_else(|| NodeError::with_code(CODE_INVALID_PARAMS, "missing did"))?;
        let rpc = params.get("RPC").unwrap_or(&Value::Null);
        let method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
        let rp = rpc.get("params").unwrap_or(&Value::Null);
        let mut reply = match method {
            "set_properties" | "get_properties" => {
                let items = rp
                    .as_array()
                    .filter(|a| !a.is_empty() && a.len() <= MAX_BATCH)
                    .ok_or_else(|| NodeError::with_code(CODE_INVALID_PARAMS, "params must be a non-empty array"))?;
                if items.len() == 1 {
                    let item = self.item(method, did, &items[0]).await.map_err(|e| e.err)?;
                    json!({"result": [item]})
                } else {
                    let handles: Vec<_> = items
                        .iter()
                        .map(|it| {
                            let (me, m, d, it) = (Arc::clone(self), method.to_string(), did.to_string(), it.clone());
                            tokio::spawn(async move { me.item(&m, &d, &it).await })
                        })
                        .collect();
                    let mut out = Vec::with_capacity(handles.len());
                    for (h, it) in handles.into_iter().zip(items) {
                        out.push(match h.await {
                            Ok(Ok(item)) => item,
                            Ok(Err(e)) => with_code(it, e.err.code),
                            Err(_) => with_code(it, CODE_INTERNAL),
                        });
                    }
                    json!({"result": out})
                }
            }
            "action" => {
                let siid = uint(rp, "siid")?;
                let aiid = uint(rp, "aiid")?;
                let ins = rp.get("in").and_then(Value::as_array).cloned().unwrap_or_default();
                let op = DeviceOp::Action { did: did.to_string(), siid, aiid, ins };
                match self.route_exec(op).await {
                    Ok(r) => r,
                    Err(e) if e.thrown => return Err(e.err),
                    Err(e) => json!({"result": {"code": e.err.code}}),
                }
            }
            other => {
                return Err(NodeError::with_code(CODE_UNAVAILABLE, format!("method {other:?} not supported")));
            }
        };
        if let (Some(id), Some(obj)) = (rpc.get("id"), reply.as_object_mut()) {
            obj.insert("id".into(), id.clone());
        }
        Ok(reply)
    }

    /// One `{did?,siid,piid[,value]}` item of `set_properties` / `get_properties` as the result
    /// item the device would return. Device failures become the item's `code`.
    async fn item(&self, method: &str, did: &str, it: &Value) -> Result<Value, RouteErr> {
        let invalid = |e: NodeError| RouteErr { err: e, thrown: true };
        let did = it.get("did").and_then(Value::as_str).filter(|d| !d.is_empty()).unwrap_or(did).to_string();
        let (siid, piid) = (uint(it, "siid").map_err(invalid)?, uint(it, "piid").map_err(invalid)?);
        let base = json!({"did": did, "siid": siid, "piid": piid});
        if method == "get_properties" {
            let op = DeviceOp::GetProperty { did, siid, piid, skip_cloud: true };
            return match self.route_exec(op).await {
                Ok(value) => Ok(json!({"did": base["did"], "siid": siid, "piid": piid, "code": 0, "value": value})),
                Err(e) if e.thrown => Err(e),
                Err(e) => Ok(with_code(&base, e.err.code)),
            };
        }
        let value = it
            .get("value")
            .cloned()
            .ok_or_else(|| RouteErr::thrown(CODE_INVALID_PARAMS, "missing value"))?;
        match self.route_exec(DeviceOp::SetProperty { did, siid, piid, value }).await {
            Ok(r) => Ok(r.get("result").and_then(|a| a.get(0)).cloned().unwrap_or_else(|| with_code(&base, 0))),
            Err(e) if e.thrown => Err(e),
            Err(e) => Ok(with_code(&base, e.err.code)),
        }
    }

    async fn get(&self, v: &Value) -> Result<Value, NodeError> {
        let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
        if ty != "iot" {
            return Err(NodeError::with_code(CODE_INVALID_PARAMS, format!("{ty} not supported")));
        }
        let p = v.get("params").unwrap_or(&Value::Null);
        let did = p
            .get("did")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .ok_or_else(|| NodeError::with_code(CODE_INVALID_PARAMS, "missing did"))?;
        let (siid, piid) = (uint(p, "siid")?, uint(p, "piid")?);
        // `options.skipCloudGet`: the native hub never reads the cloud (module docs), so both
        // settings take the device route.
        let skip_cloud = v.pointer("/options/skipCloudGet").and_then(Value::as_bool).unwrap_or(false);
        let op = DeviceOp::GetProperty { did: did.to_string(), siid, piid, skip_cloud };
        match self.route_exec(op).await {
            Ok(value) => Ok(json!({"value": value, "ts": crate::util::unix_now_millis()})),
            Err(e) if e.thrown => Err(e.err),
            Err(e) => Err(NodeError::with_code(CODE_UNAVAILABLE, e.err.message.unwrap_or_else(|| "Device get failed".into()))),
        }
    }
}

fn uint(v: &Value, key: &str) -> Result<u32, NodeError> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| NodeError::with_code(CODE_INVALID_PARAMS, format!("invalid {key}")))
}

fn with_code(item: &Value, code: i64) -> Value {
    let mut o = item.as_object().cloned().unwrap_or_default();
    o.insert("code".into(), json!(code));
    Value::Object(o)
}

fn error_json(e: &NodeError) -> Value {
    json!({"error": {"code": e.code, "message": e.message.clone().unwrap_or_else(|| "error".into())}})
}

/// The DAG daemon publishes the `legacyRPC` node props (`{method, did, params}`) instead of the
/// official `{type:"iot", params:{did, RPC}}` envelope; wrap that form.
fn normalize_legacy(v: Value) -> Value {
    if v.get("type").is_some() || !v.get("method").is_some_and(Value::is_string) {
        return v;
    }
    let did = v.get("did").cloned().unwrap_or(Value::Null);
    json!({"type": "iot", "params": {"did": did, "RPC": {"method": v["method"], "params": v.get("params").cloned().unwrap_or(Value::Null)}, "from": "automation"}})
}

// ---------------------------------------------------------------------- process-wide slot

static ROUTER: RwLock<Option<Arc<AppMsgRouter>>> = RwLock::new(None);

/// Install the router the primary-role service serves (called once from `main`).
pub fn install_router(r: Arc<AppMsgRouter>) {
    *ROUTER.write().unwrap_or_else(|e| e.into_inner()) = Some(r);
}

/// The installed router.
static SELF_DID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Record this hub's device id (the `did` it subscribes LAN devices with). `0` is ignored. Called
/// at start and again when the identity is imported or changed at run time.
pub fn set_self_did(did: u64) {
    if did != 0 {
        SELF_DID.store(did, std::sync::atomic::Ordering::Relaxed);
    }
}

/// This hub's device id, once known.
pub fn self_did() -> Option<u64> {
    Some(SELF_DID.load(std::sync::atomic::Ordering::Relaxed)).filter(|d| *d != 0)
}

pub fn router() -> Option<Arc<AppMsgRouter>> {
    ROUTER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

// ---------------------------------------------------------------------- bus service

struct RpcUnregGuard(Arc<MipsBus>);

impl Drop for RpcUnregGuard {
    fn drop(&mut self) {
        self.0.unregister_rpc(TOPIC_RPC_REQ);
        self.0.unregister_rpc(TOPIC_GET);
    }
}

fn is_fenced_primary(fence: &Option<(Arc<HubRoleState>, u64)>) -> bool {
    match fence {
        Some((rs, ep)) => rs.get() == ROLE_PRIMARY && rs.epoch() == *ep,
        None => true,
    }
}

type Reply = tokio::sync::oneshot::Sender<Vec<u8>>;

/// Serve `local/appMsg/rpcReq` and `local/appMsg/get` on `bus` until `cancel`, primary role only
/// (requests outside the fence are answered with an error).
///
/// `rpcReq` is served in two forms: as an RPC (`call_rpc`, with a reply) and as a plain publish
/// (the old DAG daemon, no reply; the outcome is logged).
pub async fn run_appmsg_service_fenced(
    bus: Arc<MipsBus>,
    router: Arc<AppMsgRouter>,
    fence: Option<(Arc<HubRoleState>, u64)>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut rpc_req = bus.register_rpc(TOPIC_RPC_REQ);
    let mut rpc_get = bus.register_rpc(TOPIC_GET);
    let (mut published, _drops) = bus.subscribe_tracked(TOPIC_RPC_REQ, 256);
    let _guard = RpcUnregGuard(Arc::clone(&bus));
    let gate = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let mut tasks: JoinSet<()> = JoinSet::new();
    tracing::info!("appMsg device RPC service armed");
    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some((req, rep)) = rpc_req.recv() => {
                spawn_request(&mut tasks, &gate, &router, &fence, req, Some(rep), false);
            }
            Some((req, rep)) = rpc_get.recv() => {
                spawn_request(&mut tasks, &gate, &router, &fence, req, Some(rep), true);
            }
            Some(msg) = published.recv() => {
                spawn_request(&mut tasks, &gate, &router, &fence, msg.payload.to_vec(), None, false);
            }
        }
    }
    Ok(())
}

fn spawn_request(
    tasks: &mut JoinSet<()>,
    gate: &Arc<Semaphore>,
    router: &Arc<AppMsgRouter>,
    fence: &Option<(Arc<HubRoleState>, u64)>,
    req: Vec<u8>,
    rep: Option<Reply>,
    is_get: bool,
) {
    let send = |rep: Option<Reply>, v: Value| {
        if let Some(r) = rep {
            let _ = r.send(v.to_string().into_bytes());
        }
    };
    if !is_fenced_primary(fence) {
        send(rep, error_json(&NodeError::with_code(CODE_UNAVAILABLE, "stale primary role")));
        return;
    }
    let router = Arc::clone(router);
    if rep.is_none() {
        // Plain publishes are rule actions. The tracked bus queue already bounds them, so wait
        // for a worker instead of silently dropping every action beyond MAX_INFLIGHT.
        let (gate, fence) = (Arc::clone(gate), fence.clone());
        tasks.spawn(async move {
            let Ok(_permit) = gate.acquire_owned().await else { return };
            if !is_fenced_primary(&fence) {
                return;
            }
            let out = if is_get { router.handle_get(&req).await } else { router.handle_rpc_req(&req).await };
            if let Some(e) = out.get("error") {
                tracing::debug!(error = %e, "published appMsg rpcReq failed");
            }
        });
        return;
    }
    let Ok(permit) = Arc::clone(gate).try_acquire_owned() else {
        tracing::warn!("appMsg service saturated; request refused");
        send(rep, error_json(&NodeError::with_code(CODE_BUSY, "appMsg busy")));
        return;
    };
    tasks.spawn(async move {
        let _permit = permit;
        let out = if is_get { router.handle_get(&req).await } else { router.handle_rpc_req(&req).await };
        if let Some(r) = rep {
            let _ = r.send(out.to_string().into_bytes());
        }
    });
}
