//! Device operations requested by nodes and the pluggable executor behind them.
//!
//! Official autoLocal sends `local/appMsg/rpcReq` (`set_properties` / `action`) and
//! `local/appMsg/get`. Nothing consumes those topics on native, so the real executor
//! ([`NativeDeviceIo`]) drives BLE Mesh through `MeshCommandBus` and answers reads from the
//! UniHome Link cache. Replies are shaped like the official ones so node code can read
//! `result[0].code` / `result.code` the same way.

use super::node::NodeError;
use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::integrations::unihome_link::UniHomeLinkHub;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Timeout of `rpcReq` in the official engine.
pub const RPC_TIMEOUT: Duration = Duration::from_millis(5000);

/// One async device operation.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceOp {
    /// `set_properties [{did,siid,piid,value}]` → reply `{"result":[{did,siid,piid,code}]}`.
    SetProperty { did: String, siid: u32, piid: u32, value: Value },
    /// `action {did,siid,aiid,in:[{piid,value}]}` → reply `{"result":{"code":0}}`.
    /// `ins` holds the `in` array (objects with `piid` and `value`).
    Action { did: String, siid: u32, aiid: u32, ins: Vec<Value> },
    /// `appMsg/get {did,siid,piid}` (`skip_cloud` = `options.skipCloudGet`) → the value.
    GetProperty { did: String, siid: u32, piid: u32, skip_cloud: bool },
}

impl DeviceOp {
    /// Device id the op targets.
    pub fn did(&self) -> &str {
        match self {
            DeviceOp::SetProperty { did, .. } | DeviceOp::Action { did, .. } | DeviceOp::GetProperty { did, .. } => did,
        }
    }
}

/// Boxed future returned by [`DeviceIo::call`].
pub type DeviceFuture = Pin<Box<dyn Future<Output = Result<Value, NodeError>> + Send>>;

/// Executor for device operations.
pub trait DeviceIo: Send + Sync {
    /// Run `op`; resolve to the official-shaped reply or an error (`code`, `message`).
    fn call(&self, op: DeviceOp) -> DeviceFuture;
}

/// Executor used when no device backend is installed.
pub struct UnavailableDeviceIo;

impl DeviceIo for UnavailableDeviceIo {
    fn call(&self, _op: DeviceOp) -> DeviceFuture {
        Box::pin(async { Err(NodeError::with_code(-10001, "Device IO unavailable")) })
    }
}

/// In-memory executor for tests: property table, scripted failures and a call log.
#[derive(Default)]
pub struct MockDeviceIo {
    props: Mutex<HashMap<(String, u32, u32), Value>>,
    failures: Mutex<HashMap<String, NodeError>>,
    calls: Mutex<Vec<DeviceOp>>,
}

impl MockDeviceIo {
    /// Shared empty mock.
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Set the value `GetProperty` returns.
    pub fn set_prop(&self, did: &str, siid: u32, piid: u32, v: Value) {
        self.props.lock().unwrap_or_else(|e| e.into_inner()).insert((did.into(), siid, piid), v);
    }

    /// Make every op on `did` fail with `err` (`None` clears).
    pub fn fail_device(&self, did: &str, err: Option<NodeError>) {
        let mut g = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        match err {
            Some(e) => {
                g.insert(did.into(), e);
            }
            None => {
                g.remove(did);
            }
        }
    }

    /// Ops executed so far (drained).
    pub fn take_calls(&self) -> Vec<DeviceOp> {
        std::mem::take(&mut *self.calls.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Synchronous execution (the harness resolves ops without a runtime).
    pub fn resolve(&self, op: &DeviceOp) -> Result<Value, NodeError> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push(op.clone());
        if let Some(e) = self.failures.lock().unwrap_or_else(|e| e.into_inner()).get(op.did()) {
            return Err(e.clone());
        }
        match op {
            DeviceOp::SetProperty { did, siid, piid, value } => {
                self.set_prop(did, *siid, *piid, value.clone());
                Ok(json!({"result":[{"did": did, "siid": siid, "piid": piid, "code": 0}]}))
            }
            DeviceOp::Action { .. } => Ok(json!({"result":{"code":0}})),
            DeviceOp::GetProperty { did, siid, piid, .. } => self
                .props
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(did.clone(), *siid, *piid))
                .cloned()
                .ok_or_else(|| NodeError::with_code(-704_002_000, "property not found")),
        }
    }
}

impl DeviceIo for MockDeviceIo {
    fn call(&self, op: DeviceOp) -> DeviceFuture {
        let r = self.resolve(&op);
        Box::pin(async move { r })
    }
}

/// Real executor: BLE Mesh commands plus the UniHome Link property cache.
pub struct NativeDeviceIo {
    mesh: Arc<MeshCommandBus>,
    link: Arc<UniHomeLinkHub>,
}

impl NativeDeviceIo {
    /// Executor over the process-wide mesh bus and link hub.
    pub fn new(mesh: Arc<MeshCommandBus>, link: Arc<UniHomeLinkHub>) -> Arc<Self> {
        Arc::new(Self { mesh, link })
    }
}

fn u8_of(v: u32, what: &str) -> Result<u8, NodeError> {
    u8::try_from(v).map_err(|_| NodeError::with_code(-10002, format!("{what} out of range")))
}

impl DeviceIo for NativeDeviceIo {
    fn call(&self, op: DeviceOp) -> DeviceFuture {
        let mesh = Arc::clone(&self.mesh);
        let link = Arc::clone(&self.link);
        Box::pin(async move {
            let mesh_err = |e: anyhow::Error| NodeError::with_code(-704_002_023, e.to_string());
            match op {
                DeviceOp::SetProperty { did, siid, piid, value } => {
                    let (s, p) = (u8_of(siid, "siid")?, u8_of(piid, "piid")?);
                    mesh.dispatch_with_timeout(MeshOp::Set { did: did.clone(), siid: s, piid: p, value, ack: true }, RPC_TIMEOUT)
                        .await
                        .map_err(mesh_err)?;
                    Ok(json!({"result":[{"did": did, "siid": siid, "piid": piid, "code": 0}]}))
                }
                DeviceOp::Action { did, siid, aiid, ins } => {
                    let (s, a) = (u8_of(siid, "siid")?, u8_of(aiid, "aiid")?);
                    let in_params = ins.iter().map(|i| i.get("value").cloned().unwrap_or(Value::Null)).collect();
                    mesh.dispatch_with_timeout(MeshOp::Action { did, siid: s, aiid: a, in_params }, RPC_TIMEOUT)
                        .await
                        .map_err(mesh_err)?;
                    Ok(json!({"result":{"code":0}}))
                }
                DeviceOp::GetProperty { did, siid, piid, .. } => {
                    if let Some(v) = link.prop_json(&did, siid, piid) {
                        return Ok(v);
                    }
                    let (s, p) = (u8_of(siid, "siid")?, u8_of(piid, "piid")?);
                    let _ = mesh
                        .dispatch_with_timeout(MeshOp::Get { did: did.clone(), siid: s, piid: p }, Duration::from_secs(3))
                        .await;
                    link.prop_json(&did, siid, piid)
                        .ok_or_else(|| NodeError::with_code(-704_002_000, "property not available"))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_set_then_get() {
        let m = MockDeviceIo::default();
        let r = m.resolve(&DeviceOp::SetProperty { did: "d".into(), siid: 2, piid: 1, value: json!(true) }).unwrap();
        assert_eq!(r["result"][0]["code"], 0);
        let v = m.resolve(&DeviceOp::GetProperty { did: "d".into(), siid: 2, piid: 1, skip_cloud: true }).unwrap();
        assert_eq!(v, json!(true));
        m.fail_device("d", Some(NodeError::with_code(-5, "off")));
        assert_eq!(m.resolve(&DeviceOp::Action { did: "d".into(), siid: 1, aiid: 1, ins: vec![] }).unwrap_err().code, -5);
        assert_eq!(m.take_calls().len(), 3);
    }
}
