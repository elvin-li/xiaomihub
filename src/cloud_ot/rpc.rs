//! Request/response helper over the Cloud OT bus topics.
//!
//! The native OT client forwards every payload published on `local/ot/<x>` (except
//! `cloudStatus`, `rpcDown` and `rpcAck`) to Xiaomi cloud as the hub's own DID and publishes the
//! cloud's replies on `local/ot/rpcAck`. This helper turns that into an awaitable call: it
//! stamps a fresh numeric `id` on the request, publishes it on `local/ot/rpcReq` and waits for
//! the `rpcAck` carrying the same `id` (official `OTClient`: 31-bit counter, 5 s timeout).
//!
//! Nothing here talks to the network by itself; without a connected OT session the request is
//! dropped by the OT client and the call ends with [`CloudRpcError::Timeout`].

use crate::bus::MipsBus;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Topic the request is published on.
pub const RPC_REQ_TOPIC: &str = "local/ot/rpcReq";
/// Topic the cloud's replies arrive on.
pub const RPC_ACK_TOPIC: &str = "local/ot/rpcAck";
/// Topic of connection state changes (`{"status":"cloud_connected"|"cloud_disconnected"}`).
pub const CLOUD_STATUS_TOPIC: &str = "local/ot/cloudStatus";
/// Default call timeout (official `OTClient.apiTimeoutMs`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Request ids start well above small ids other code may use on the same topic.
static NEXT_ID: AtomicU32 = AtomicU32::new(0x1000_0000);

fn next_id() -> u32 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff
}

/// Why a cloud call failed.
#[derive(Debug, Clone, PartialEq)]
pub enum CloudRpcError {
    /// No matching reply within the timeout (also what a disconnected hub sees).
    Timeout,
    /// The cloud answered with an `error` object.
    Remote(Value),
    /// The reply carried neither `result` nor `error`.
    Malformed(Value),
}

impl std::fmt::Display for CloudRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("cloud rpc timed out"),
            Self::Remote(e) => write!(f, "cloud rpc error: {e}"),
            Self::Malformed(v) => write!(f, "cloud rpc reply without result: {v}"),
        }
    }
}

impl std::error::Error for CloudRpcError {}

/// `true` when a `cloudStatus` payload reports a connected session.
pub fn status_is_connected(payload: &[u8]) -> Option<bool> {
    let v: Value = serde_json::from_slice(payload).ok()?;
    Some(v.get("status").and_then(Value::as_str)? == "cloud_connected")
}

/// Awaitable cloud RPC over the in-process bus.
#[derive(Clone)]
pub struct CloudRpc {
    bus: Arc<MipsBus>,
}

impl CloudRpc {
    /// Helper over `bus`.
    pub fn new(bus: Arc<MipsBus>) -> Self {
        Self { bus }
    }

    /// Call `method` with `params` and return the reply's `result`.
    ///
    /// The reply subscription is created before the request is published, so a reply can never
    /// be missed. Replies with other ids are ignored.
    pub async fn call(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, CloudRpcError> {
        let id = next_id();
        let (mut rx, _drops) = self.bus.subscribe_tracked(RPC_ACK_TOPIC, 64);
        let req = json!({"id": id, "method": method, "params": params});
        self.bus.publish(RPC_REQ_TOPIC, serde_json::to_vec(&req).unwrap_or_default());
        let wait = async {
            while let Some(m) = rx.recv().await {
                let Ok(v) = serde_json::from_slice::<Value>(&m.payload) else { continue };
                if v.get("id").and_then(Value::as_u64) != Some(u64::from(id)) {
                    continue;
                }
                return match (v.get("result"), v.get("error")) {
                    (Some(r), _) => Ok(r.clone()),
                    (None, Some(e)) => Err(CloudRpcError::Remote(e.clone())),
                    (None, None) => Err(CloudRpcError::Malformed(v)),
                };
            }
            Err(CloudRpcError::Timeout)
        };
        tokio::time::timeout(timeout, wait).await.unwrap_or(Err(CloudRpcError::Timeout))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Fake cloud: answers every `rpcReq` through `reply(request) -> Option<ack payload>`.
    pub(crate) fn fake_cloud(
        bus: &Arc<MipsBus>,
        reply: impl Fn(&Value) -> Option<Value> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let mut rx = bus.subscribe(RPC_REQ_TOPIC);
        let bus = Arc::clone(bus);
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let Ok(req) = serde_json::from_slice::<Value>(&m.payload) else { continue };
                if let Some(ack) = reply(&req) {
                    bus.publish(RPC_ACK_TOPIC, serde_json::to_vec(&ack).unwrap());
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::fake_cloud;
    use super::*;

    #[tokio::test]
    async fn matches_the_reply_by_id_and_returns_result_or_error() {
        let bus = Arc::new(MipsBus::new());
        let cloud = fake_cloud(&bus, |req| {
            let id = req["id"].clone();
            match req["method"].as_str()? {
                "m.ok" => Some(json!({"id": id, "result": {"echo": req["params"]}})),
                "m.err" => Some(json!({"id": id, "error": {"code": -1, "message": "no"}})),
                "m.odd" => Some(json!({"id": id})),
                // A stray reply for another id must be ignored, then the real one arrives.
                "m.stray" => {
                    Some(json!({"id": 1, "result": "wrong"}))
                }
                _ => None,
            }
        });
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let t = Duration::from_millis(300);
        assert_eq!(rpc.call("m.ok", json!({"a": 1}), t).await, Ok(json!({"echo": {"a": 1}})));
        assert_eq!(rpc.call("m.err", json!({}), t).await, Err(CloudRpcError::Remote(json!({"code": -1, "message": "no"}))));
        assert!(matches!(rpc.call("m.odd", json!({}), t).await, Err(CloudRpcError::Malformed(_))));
        assert_eq!(rpc.call("m.stray", json!({}), t).await, Err(CloudRpcError::Timeout));
        assert_eq!(rpc.call("m.silent", json!({}), Duration::from_millis(50)).await, Err(CloudRpcError::Timeout));
        cloud.abort();
    }

    #[tokio::test]
    async fn parallel_calls_get_their_own_replies() {
        let bus = Arc::new(MipsBus::new());
        let cloud = fake_cloud(&bus, |req| Some(json!({"id": req["id"], "result": req["params"]["n"]})));
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let calls: Vec<_> = (0..8)
            .map(|n| {
                let rpc = rpc.clone();
                tokio::spawn(async move { rpc.call("m", json!({"n": n}), Duration::from_millis(500)).await })
            })
            .collect();
        for (n, c) in calls.into_iter().enumerate() {
            assert_eq!(c.await.unwrap(), Ok(json!(n)));
        }
        cloud.abort();
    }

    #[test]
    fn status_payloads() {
        assert_eq!(status_is_connected(br#"{"status":"cloud_connected"}"#), Some(true));
        assert_eq!(status_is_connected(br#"{"status":"cloud_disconnected","transport":"otu"}"#), Some(false));
        assert_eq!(status_is_connected(b"x"), None);
    }
}
