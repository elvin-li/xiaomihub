//! Local miIO client for Wi-Fi / Ethernet devices (official "lan" gateway service).
//!
//! The official central sends `local/lan/rpcReq` for connection types 0, 8, 12 and 23; that
//! service speaks miIO over UDP `:54321` with the device token. This module does the same from
//! the device record (`ip`, `token`): a HELLO probe returns the device id and its clock stamp, then
//! one encrypted JSON-RPC (`set_properties`, `get_properties`, `action`) is sent and the reply with
//! the matching `id` is returned. Frame crypto and the HELLO / JSON-quirk helpers come from
//! `protocols_core::{miio, miio_session}`.
//!
//! One socket per call, so there is no shared session state. Only private, loopback and
//! link-local IPv4 targets are accepted, so a bad `ip` in the device table cannot make the hub
//! send to a public address.

use crate::primary::geek::node::NodeError;
use protocols_core::miio::MiioCrypto;
use protocols_core::miio_session::{build_miio_probe, parse_miio_hello_reply, sanitize_miio_json_bytes};
use serde_json::{json, Value};
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

/// Official miIO UDP port.
pub const MIIO_PORT: u16 = 54321;
/// Code for a device that does not answer (the official `device offline`).
pub const CODE_OFFLINE: i64 = -704_002_023;
/// Code for a method the device does not implement: the JSON-RPC / miIO `Method not found`
/// error that current miIO firmware returns. Legacy firmware answers the same case with the
/// *result* `"unknown_method"` (or `["unknown_method"]`), which is mapped to this code.
pub const CODE_METHOD_NOT_FOUND: i64 = -32_601;
const HELLO_ATTEMPTS: u32 = 3;
const HELLO_WAIT: Duration = Duration::from_millis(900);
const MAX_PARALLEL_CALLS: usize = 8;
const MAX_REPLY_BYTES: usize = 8192;

/// Where and how to reach one LAN device.
#[derive(Clone, PartialEq, Eq)]
pub struct LanTarget {
    /// Device IPv4 address.
    pub ip: Ipv4Addr,
    /// 16-byte miIO token.
    pub token: [u8; 16],
}

impl std::fmt::Debug for LanTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanTarget").field("ip", &self.ip).field("token", &"[REDACTED]").finish()
    }
}

/// Build a target from device-table strings; `None` when the IP is not a LAN address or the token
/// is not 32 hex digits.
pub fn parse_target(ip: &str, token: &str) -> Option<LanTarget> {
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    if !(ip.is_private() || ip.is_loopback() || ip.is_link_local()) {
        return None;
    }
    let raw = hex::decode(token.trim()).ok()?;
    let token: [u8; 16] = raw.try_into().ok()?;
    Some(LanTarget { ip, token })
}

/// Boxed future of one LAN call.
pub type LanFuture = Pin<Box<dyn Future<Output = Result<Value, NodeError>> + Send>>;

/// Executor of one miIO RPC. Resolves to the reply's `result`, or an error (`code`, `message`)
/// when the device answered with `error` or did not answer.
pub trait LanIo: Send + Sync {
    /// Send `{method, params}` to `target` and wait at most `timeout` in total.
    fn call(&self, target: LanTarget, method: &'static str, params: Value, timeout: Duration) -> LanFuture;
}

/// Real miIO-over-UDP client.
pub struct MiioLan {
    port: u16,
    gate: Arc<Semaphore>,
}

impl MiioLan {
    /// Client for the standard port.
    pub fn new() -> Arc<Self> {
        Self::with_port(MIIO_PORT)
    }

    /// Client for another UDP port (tests).
    pub fn with_port(port: u16) -> Arc<Self> {
        Arc::new(Self { port, gate: Arc::new(Semaphore::new(MAX_PARALLEL_CALLS)) })
    }
}

impl LanIo for MiioLan {
    fn call(&self, target: LanTarget, method: &'static str, params: Value, timeout: Duration) -> LanFuture {
        let (port, gate) = (self.port, Arc::clone(&self.gate));
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let _permit = tokio::time::timeout_at(deadline, gate.acquire_owned())
                .await
                .map_err(|_| offline("lan queue busy"))?
                .map_err(|_| offline("lan client closed"))?;
            miio_call(&target, port, method, params, deadline).await
        })
    }
}

fn offline(msg: &str) -> NodeError {
    NodeError::with_code(CODE_OFFLINE, msg)
}

static NEXT_ID: OnceLock<AtomicU32> = OnceLock::new();
/// Ids stay in `1..=MAX_ID` (the range python-miio and the vendor apps use).
const MAX_ID: u32 = 9999;

/// Request id. Devices drop a request whose id they answered a short while ago (seen on a real
/// `roborock.vacuum.s5`: right after a restart the ids 1, 2, ... went unanswered), so the counter
/// starts at a clock-derived point instead of 1 and a restarted process does not reuse the ids
/// it sent just before.
pub(super) fn next_id() -> u32 {
    let ctr = NEXT_ID.get_or_init(|| {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        AtomicU32::new((secs.wrapping_mul(8) % u64::from(MAX_ID)) as u32)
    });
    ctr.fetch_add(1, Ordering::Relaxed) % MAX_ID + 1
}

async fn recv_until(sock: &UdpSocket, buf: &mut [u8], until: tokio::time::Instant) -> Option<usize> {
    tokio::time::timeout_at(until, sock.recv(buf)).await.ok()?.ok()
}

/// HELLO exchange: the device id and the stamp the device reported.
async fn hello(sock: &UdpSocket, deadline: tokio::time::Instant) -> Result<(u64, u32), NodeError> {
    let probe = build_miio_probe(None);
    let mut buf = [0u8; 64];
    for _ in 0..HELLO_ATTEMPTS {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        sock.send(&probe).await.map_err(|e| offline(&format!("miio send failed: {e}")))?;
        let until = (tokio::time::Instant::now() + HELLO_WAIT).min(deadline);
        while let Some(n) = recv_until(sock, &mut buf, until).await {
            if let Some(r) = parse_miio_hello_reply(&buf[..n]).filter(|_| n == 32) {
                return Ok((r.did, r.stamp));
            }
        }
    }
    Err(offline("device offline (no miio hello reply)"))
}

async fn miio_call(
    target: &LanTarget,
    port: u16,
    method: &'static str,
    params: Value,
    deadline: tokio::time::Instant,
) -> Result<Value, NodeError> {
    let crypto = MiioCrypto::new(&target.token).map_err(|e| NodeError::with_code(-10002, e.to_string()))?;
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.map_err(|e| offline(&format!("miio socket: {e}")))?;
    sock.connect((target.ip, port)).await.map_err(|e| offline(&format!("miio connect: {e}")))?;
    let (dev_did, stamp) = hello(&sock, deadline).await?;
    let t_hello = Instant::now();
    let id = next_id();
    let plain = serde_json::to_vec(&json!({"id": id, "method": method, "params": params}))
        .map_err(|e| NodeError::with_code(-10002, e.to_string()))?;
    // Only set/get may be sent twice (UDP loss); an `action` could run twice.
    let idempotent = matches!(method, "set_properties" | "get_properties");
    let attempts: u32 = if idempotent { 2 } else { 1 };
    let mut buf = vec![0u8; MAX_REPLY_BYTES];
    for left in (1..=attempts).rev() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let elapsed = u32::try_from(t_hello.elapsed().as_secs()).unwrap_or(u32::MAX);
        let packet = crypto
            .pack(dev_did, stamp.saturating_add(elapsed), &plain)
            .map_err(|e| NodeError::with_code(-10002, e.to_string()))?;
        sock.send(&packet).await.map_err(|e| offline(&format!("miio send failed: {e}")))?;
        let until = now + (deadline - now) / left;
        while let Some(n) = recv_until(&sock, &mut buf, until).await {
            let Ok((_, _, reply)) = crypto.unpack(&buf[..n]) else { continue };
            let clean = sanitize_miio_json_bytes(&reply);
            let Ok(v) = serde_json::from_slice::<Value>(&clean) else { continue };
            if v.get("id").and_then(Value::as_u64) != Some(u64::from(id)) {
                continue;
            }
            if let Some(err) = v.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let msg = err.get("message").and_then(Value::as_str).unwrap_or("device error");
                return Err(NodeError::with_code(code, msg));
            }
            let result = v.get("result").cloned().unwrap_or(Value::Null);
            if is_unknown_method(&result) {
                return Err(NodeError::with_code(CODE_METHOD_NOT_FOUND, "unknown_method"));
            }
            return Ok(result);
        }
    }
    Err(offline("device offline (no miio reply)"))
}

/// Legacy miIO firmware reports an unsupported method as a successful `"unknown_method"` result.
pub fn is_unknown_method(result: &Value) -> bool {
    match result {
        Value::String(s) => s == "unknown_method",
        Value::Array(a) => a.len() == 1 && a[0].as_str() == Some("unknown_method"),
        _ => false,
    }
}

#[cfg(test)]
mod id_tests {
    #[test]
    fn request_ids_stay_in_range_and_advance() {
        let a = super::next_id();
        let b = super::next_id();
        assert!((1..=super::MAX_ID).contains(&a) && (1..=super::MAX_ID).contains(&b));
        assert_ne!(a, b);
    }
}
