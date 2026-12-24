//! UDP replay protection (wrap-safe timestamp skew check + bounded `(stamp, id)` deduplication)
//! and address-family-aware UDP socket binding for Xiaomi Cloud OT / LAN miIO.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;

pub(super) const MAX_UDP_STAMP_SKEW_SECS: u32 = 120;
pub(super) const MAX_REPLAY_ENTRIES: usize = 256;

/// Wrap-safe check that `pkt_stamp` is within `±max_skew_secs` of `expected_stamp`.
#[inline]
pub(super) fn stamp_within_window(pkt_stamp: u32, expected_stamp: u32, max_skew_secs: u32) -> bool {
    let diff = pkt_stamp.wrapping_sub(expected_stamp) as i32;
    diff.unsigned_abs() <= max_skew_secs
}

/// Derive a bounded deduplication key from a decoded miIO JSON payload.
/// Uses canonicalized `id` when present (bounded to 64 bytes via SHA-256), or full payload SHA-256 otherwise.
pub(super) fn replay_key_for_payload(req: &Value, raw_pt: &[u8]) -> String {
    if let Some(id_val) = req.get("id") {
        let s = id_val.to_string();
        if s.len() <= 64 {
            return format!("id:{s}");
        }
        return format!("idh:{}", hex::encode(&Sha256::digest(s.as_bytes())[..8]));
    }
    format!("pt:{}", hex::encode(&Sha256::digest(raw_pt)[..8]))
}

/// Bounded FIFO deduplication guard rejecting stale or replayed `(stamp, replay_key)` UDP packets.
pub(super) struct UdpReplayGuard {
    max_skew_secs: u32,
    cap: usize,
    order: VecDeque<(u32, String)>,
    seen: HashSet<(u32, String)>,
}

impl UdpReplayGuard {
    pub(super) fn new(max_skew_secs: u32, cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            max_skew_secs,
            cap,
            order: VecDeque::with_capacity(cap.min(64)),
            seen: HashSet::with_capacity(cap.min(64)),
        }
    }

    /// Returns `true` if the packet is fresh and unseen (and records it); `false` if stale or replayed.
    pub(super) fn check_and_record(&mut self, pkt_stamp: u32, expected_stamp: u32, key: String) -> bool {
        if !stamp_within_window(pkt_stamp, expected_stamp, self.max_skew_secs) {
            return false;
        }
        let entry = (pkt_stamp, key);
        if self.seen.contains(&entry) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(entry.clone());
        self.order.push_back(entry);
        true
    }
}

/// Bind an ephemeral UDP socket matching the peer's IP address family (`0.0.0.0:0` or `[::]:0`).
pub(super) async fn bind_udp_for_peer(peer: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind_addr = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    UdpSocket::bind(bind_addr).await
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_miio_rpc_response(
    req: &Value,
    method: &str,
    fallback_id: Value,
    did: u64,
    model: &str,
    token: &str,
    mac: &str,
    hw: &str,
    lan_ip: Ipv4Addr,
    role_name: Option<&str>,
    lan_mode: bool,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(fallback_id);
    let result_val = match method {
        "miIO.info" | "_otc.info" => {
            let mut info = json!({
                "life": 600,
                "cfg_time": 0,
                "fw_ver": env!("CARGO_PKG_VERSION"),
                "model": model,
                "netif": { "localIp": lan_ip.to_string(), "mask": "255.255.255.0" }
            });
            if !token.is_empty() {
                info["token"] = json!(token);
            }
            if !mac.is_empty() {
                info["mac"] = json!(mac);
            }
            if !hw.is_empty() {
                info["hw_ver"] = json!(hw);
            }
            info
        }
        "local.status" => json!([{
            "role": role_name.unwrap_or("secondary"),
            "model": model,
            "did": did.to_string()
        }]),
        "get_properties" | "set_properties" => {
            let did_s = did.to_string();
            let items: Vec<Value> = req
                .get("params")
                .and_then(|p| p.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|item| {
                            json!({
                                "did": item.get("did").cloned().unwrap_or_else(|| json!(did_s)),
                                "siid": item.get("siid").cloned().unwrap_or(json!(0)),
                                "piid": item.get("piid").cloned().unwrap_or(json!(0)),
                                "code": -4001
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Value::Array(items)
        }
        "action" => {
            let params = req.get("params");
            json!({
                "did": params.and_then(|p| p.get("did")).cloned().unwrap_or_else(|| json!(did.to_string())),
                "siid": params.and_then(|p| p.get("siid")).cloned().unwrap_or(json!(0)),
                "aiid": params.and_then(|p| p.get("aiid")).cloned().unwrap_or(json!(0)),
                "code": -4001,
                "out": []
            })
        }
        _ if lan_mode => {
            return json!({
                "id": id,
                "error": { "code": -32601, "message": "Method not found" }
            });
        }
        _ => json!(["ok"]),
    };
    json!({
        "id": id,
        "result": result_val
    })
}
