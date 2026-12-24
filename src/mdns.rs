//! Byte-exact Xiaomi 23-byte `CentralProfile`, UDP `:53535` OT beacon,
//! Bonjour/mDNS `_miot-central._tcp` discovery & arbitration, and tri-state failover tracking.
#![allow(unused_imports)]

use crate::bus::MipsBus;
use crate::certs::compute_mid;
use crate::config::NativeConfig;
use crate::secondary::HubRoleState;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

pub const ROLE_UNKNOWN: u8 = 0;
pub const ROLE_PRIMARY: u8 = 1;
pub const ROLE_SECONDARY: u8 = 2;

pub const MDNS_MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const OT_BEACON_PORT: u16 = 53535;
pub const DEFAULT_MQTT_PORT: u16 = 18883;

/// Byte-exact 23-byte Xiaomi central hub election & mDNS `profile=` struct (`lib/wire/central_profile.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CentralProfile {
    pub ver: u8,
    pub online: u8,
    pub bit0: u8,
    pub did: u64,
    pub mid: [u8; 8],
    pub priority: [u8; 3],
    pub role: u8,
    pub link_type: u8,
    pub signed_b21: i8,
    pub flags_b22: u8,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub instance: String,
    pub host: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub profile: CentralProfile,
    pub last_seen: Instant,
}

pub const PEER_TTL: Duration = Duration::from_secs(180);
pub const MAX_PEERS: usize = 256;
pub const MAX_BEACON_PEERS: usize = 64;

#[derive(Default)]
struct PeerMaps {
    mdns: HashMap<String, DiscoveredPeer>,
    beacon: HashMap<String, DiscoveredPeer>,
}

#[derive(Default)]
pub struct PeerDiscoveryStore {
    peers: RwLock<PeerMaps>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeState {
    Pending,
    Healthy,
    Failed,
}

/// Tri-state health tracker preventing slow/pending checks from clearing failure counts.
pub struct FailoverTracker {
    failure_streak: u32,
    threshold: u32,
    pub primary_offline: bool,
}

const SERVICE_MIOT_CENTRAL: &str = "_miot-central._tcp.local.";

#[derive(Debug, Clone, Default)]
pub struct MdnsServiceRecord {
    pub instance: String,
    pub host: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub profile_b64: Option<String>,
    pub ttl: u32,
}

#[derive(Debug, Default)]
pub struct ParsedMdns {
    pub is_response: bool,
    pub has_miot_query: bool,
    pub services: Vec<MdnsServiceRecord>,
}

#[cfg(target_os = "macos")]
mod macos_dnssd_ffi {
    use super::*;
    use std::ffi::{c_char, CStr, CString};
    use std::sync::OnceLock;

    type PeerCb = extern "C" fn(i32, *const c_char, *const c_char, u32, u16, *const u8, u16);

    extern "C" {
        fn xh_dnssd_start(
            reg_instance: *const c_char,
            reg_port: u16,
            txt: *const u8,
            txt_len: u16,
            on_peer: PeerCb,
        ) -> i32;
        fn xh_dnssd_update_txt(txt: *const u8, txt_len: u16);
        fn xh_dnssd_stop();
    }

    type PeerCtx = (Arc<PeerDiscoveryStore>, Arc<MipsBus>);
    static PEER_CTX: OnceLock<RwLock<Option<PeerCtx>>> = OnceLock::new();

    extern "C" fn on_dnssd_peer(
        added: i32,
        instance: *const c_char,
        host: *const c_char,
        ip_be: u32,
        port: u16,
        txt: *const u8,
        txt_len: u16,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(lock) = PEER_CTX.get() else {
                return;
            };
            let guard = lock.read().unwrap_or_else(|e| e.into_inner());
            let Some((ref store, ref bus)) = *guard else {
                return;
            };
            let inst = if instance.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(instance) }.to_string_lossy().into_owned()
            };
            if added == 0 {
                store.remove_instance(&inst);
                return;
            }
            let host_s = if host.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(host) }.to_string_lossy().into_owned()
            };
            let ip = Ipv4Addr::from(u32::from_be(ip_be));
            let txt_slice = if txt.is_null() || txt_len == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(txt, txt_len as usize) }
            };
            let kv = parse_txt_records(txt_slice);
            let prof = kv
                .get("profile")
                .and_then(|s| CentralProfile::from_b64(s))
                .unwrap_or_default();
            store.upsert(
                format!("{inst}@{ip}"),
                DiscoveredPeer {
                    instance: inst.clone(),
                    host: host_s,
                    ip,
                    port: if port == 0 { DEFAULT_MQTT_PORT } else { port },
                    profile: prof.clone(),
                    last_seen: Instant::now(),
                },
            );
            let payload = serde_json::json!({
                "instance": inst,
                "ip": ip.to_string(),
                "port": port,
                "did": prof.did,
                "role": prof.role,
            });
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                bus.publish("local/mdns/peer", bytes);
            }
        }));
    }

    pub fn start(
        reg_instance: &str,
        mqtt_port: u16,
        txt: &[u8],
        store: Arc<PeerDiscoveryStore>,
        bus: Arc<MipsBus>,
    ) {
        let cell = PEER_CTX.get_or_init(|| RwLock::new(None));
        *cell.write().unwrap_or_else(|e| e.into_inner()) = Some((store, bus));
        let c_inst = CString::new(reg_instance).unwrap_or_default();
        let len = txt.len().min(512) as u16;
        let ptr = if len == 0 { std::ptr::null() } else { txt.as_ptr() };
        unsafe {
            xh_dnssd_start(
                c_inst.as_ptr(),
                mqtt_port,
                ptr,
                len,
                on_dnssd_peer,
            );
        }
    }

    pub fn update_txt(txt: &[u8]) {
        let len = txt.len().min(512) as u16;
        let ptr = if len == 0 { std::ptr::null() } else { txt.as_ptr() };
        unsafe {
            xh_dnssd_update_txt(ptr, len);
        }
    }

    pub fn stop() {
        unsafe {
            xh_dnssd_stop();
        }
        if let Some(cell) = PEER_CTX.get() {
            *cell.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}

impl Default for CentralProfile {
    fn default() -> Self {
        Self {
            ver: 1,
            online: 1,
            bit0: 0,
            did: 0,
            mid: [0u8; 8],
            priority: [160, 0, 0],
            role: ROLE_UNKNOWN,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        }
    }
}

impl CentralProfile {
    pub fn pack(&self) -> [u8; 23] {
        let mut out = [0u8; 23];
        out[0] = (self.bit0 & 0x01) | ((self.online & 0x01) << 2) | ((self.ver & 0x0F) << 4);
        out[1..9].copy_from_slice(&self.did.to_be_bytes());
        out[9..17].copy_from_slice(&self.mid);
        out[17..20].copy_from_slice(&self.priority);
        out[20] = (self.link_type & 0x0F) | ((self.role & 0x0F) << 4);
        out[21] = self.signed_b21 as u8;
        out[22] = self.flags_b22 & 0x03;
        out
    }

    pub fn unpack(blob: &[u8]) -> Option<Self> {
        if blob.len() < 23 {
            return None;
        }
        let b0 = blob[0];
        let did = u64::from_be_bytes(blob[1..9].try_into().ok()?);
        let mid: [u8; 8] = blob[9..17].try_into().ok()?;
        let priority = [blob[17], blob[18], blob[19]];
        let b20 = blob[20];
        let signed_b21 = blob[21] as i8;
        Some(Self {
            ver: (b0 >> 4) & 0x0F,
            online: (b0 >> 2) & 0x01,
            bit0: b0 & 0x01,
            did,
            mid,
            priority,
            role: (b20 >> 4) & 0x0F,
            link_type: b20 & 0x0F,
            signed_b21,
            flags_b22: blob[22] & 0x03,
        })
    }

    pub fn to_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.pack())
    }

    pub fn from_b64(profile_b64: &str) -> Option<Self> {
        let text = profile_b64.trim();
        if text.is_empty() || text.len() > 128 {
            return None;
        }
        let raw = base64::engine::general_purpose::STANDARD.decode(text).ok()?;
        Self::unpack(&raw)
    }
}

/// Compare two profiles (`Ordering::Greater` when `a` outranks `b`).
pub fn compare_profiles(a: &CentralProfile, b: &CentralProfile) -> std::cmp::Ordering {
    a.priority
        .cmp(&b.priority)
        .then_with(|| a.online.cmp(&b.online))
        .then_with(|| b.link_type.cmp(&a.link_type))
        .then_with(|| a.did.cmp(&b.did))
}

/// Parse dotted `"<a>.<b>.<c>"` priority string into `[u8; 3]`.
pub fn parse_priority(raw: &str) -> [u8; 3] {
    let mut nums = [160u8, 0, 0];
    let parts: Vec<&str> = raw.trim().split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.len() == 3 {
        for (i, p) in parts.iter().enumerate() {
            if let Ok(v) = p.parse::<u8>() {
                nums[i] = v;
            }
        }
    }
    nums
}

/// Encode 32-byte UDP `53535` central OT election beacon.
pub fn pack_ot_beacon(profile: &CentralProfile, mqtt_port: u16) -> Vec<u8> {
    let prof = profile.pack();
    let mut body = Vec::with_capacity(29);
    body.extend_from_slice(&[0x10, 0x17]);
    body.extend_from_slice(&prof);
    body.extend_from_slice(&[0x11, 0x02]);
    body.extend_from_slice(&mqtt_port.to_be_bytes());
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(1);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode UDP `53535` central OT election beacon into `(CentralProfile, mqtt_port)`.
pub fn parse_ot_beacon(pkt: &[u8]) -> Option<(CentralProfile, u16)> {
    if pkt.len() < 5 || pkt[0] != 1 {
        return None;
    }
    let body_len = u16::from_be_bytes([pkt[1], pkt[2]]) as usize;
    let end = 3 + body_len;
    if end > pkt.len() {
        return None;
    }
    let mut pos = 3usize;
    let mut prof = None;
    let mut port = DEFAULT_MQTT_PORT;
    while pos + 2 <= end {
        let tag = pkt[pos];
        let tlen = pkt[pos + 1] as usize;
        let vstart = pos + 2;
        let vend = vstart + tlen;
        if vend > end {
            return None;
        }
        let val = &pkt[vstart..vend];
        if tag == 0x10 && tlen >= 23 {
            prof = CentralProfile::unpack(val);
        } else if tag == 0x11 && tlen == 2 {
            port = u16::from_be_bytes([val[0], val[1]]);
        }
        pos = vend;
    }
    prof.map(|p| (p, port))
}

impl PeerDiscoveryStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn prune_and_cap_map(g: &mut HashMap<String, DiscoveredPeer>, cap: usize, now: Instant) {
        g.retain(|_, p| now.saturating_duration_since(p.last_seen) <= PEER_TTL);
        while g.len() > cap {
            if let Some(oldest_k) = g
                .iter()
                .min_by_key(|(_, p)| p.last_seen)
                .map(|(k, _)| k.clone())
            {
                g.remove(&oldest_k);
            } else {
                break;
            }
        }
    }

    fn prune_and_cap_locked(g: &mut PeerMaps, now: Instant) {
        Self::prune_and_cap_map(&mut g.mdns, MAX_PEERS, now);
        Self::prune_and_cap_map(&mut g.beacon, MAX_BEACON_PEERS, now);
    }

    pub fn upsert(&self, key: String, peer: DiscoveredPeer) {
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        if now.saturating_duration_since(peer.last_seen) <= PEER_TTL {
            g.mdns.insert(key, peer);
        }
        Self::prune_and_cap_locked(&mut g, now);
    }

    /// Insert an unauthenticated UDP `:53535` OT beacon peer into its own bounded quota
    /// so forged beacons can never evict legitimate mDNS peers.
    pub fn upsert_beacon(&self, key: String, peer: DiscoveredPeer) {
        if peer.port == 0 {
            return;
        }
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        if now.saturating_duration_since(peer.last_seen) <= PEER_TTL {
            g.beacon.insert(key, peer);
        }
        Self::prune_and_cap_locked(&mut g, now);
    }

    /// Merge an mDNS `MdnsServiceRecord` non-destructively into existing peer metadata:
    /// missing SRV/TXT/A fields preserve known peer attributes instead of overwriting them.
    pub fn merge_mdns_service(&self, svc: &MdnsServiceRecord, fallback_ip: Ipv4Addr) -> Option<DiscoveredPeer> {
        if svc.ttl == 0 {
            self.remove_instance(&svc.instance);
            return None;
        }
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        Self::prune_and_cap_locked(&mut g, now);

        let existing_key = g
            .mdns
            .iter()
            .find(|(_, p)| p.instance.eq_ignore_ascii_case(&svc.instance))
            .map(|(k, _)| k.clone());

        let new_ip = svc.ip;
        let new_host = svc.host.clone();
        let new_port = svc.port.filter(|&p| p > 0);
        let new_prof = svc.profile_b64.as_deref().and_then(CentralProfile::from_b64);

        let result = if let Some(mut merged) = existing_key.and_then(|old_k| g.mdns.remove(&old_k)) {
            if let Some(ip) = new_ip {
                merged.ip = ip;
            }
            if let Some(h) = new_host {
                merged.host = h;
            }
            if let Some(p) = new_port {
                merged.port = p;
            }
            if merged.port == 0 {
                merged.port = DEFAULT_MQTT_PORT;
            }
            if let Some(prof) = new_prof {
                merged.profile = prof;
            }
            merged.last_seen = now;
            let k = format!("{}@{}", merged.instance, merged.ip);
            g.mdns.insert(k, merged.clone());
            merged
        } else {
            let ip = new_ip.unwrap_or(fallback_ip);
            let peer = DiscoveredPeer {
                instance: svc.instance.clone(),
                host: new_host.unwrap_or_default(),
                ip,
                port: new_port.unwrap_or(DEFAULT_MQTT_PORT),
                profile: new_prof.unwrap_or_default(),
                last_seen: now,
            };
            g.mdns.insert(format!("{}@{}", peer.instance, peer.ip), peer.clone());
            peer
        };
        Self::prune_and_cap_locked(&mut g, now);
        Some(result)
    }

    pub fn remove_instance(&self, instance: &str) {
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        g.mdns.retain(|_, v| !v.instance.eq_ignore_ascii_case(instance));
    }

    pub fn list(&self) -> Vec<DiscoveredPeer> {
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        Self::prune_and_cap_locked(&mut g, now);
        g.mdns.values().chain(g.beacon.values()).cloned().collect()
    }

    /// Find best Primary candidate in the same home (`mid`), excluding self.
    /// Rejects offline peers, port 0, and returns `None` when `self_mid` is all-zero.
    pub fn best_primary_for_home(
        &self,
        self_mid: &[u8; 8],
        self_did: u64,
        self_ip: Ipv4Addr,
    ) -> Option<DiscoveredPeer> {
        if *self_mid == [0u8; 8] {
            return None;
        }
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        Self::prune_and_cap_locked(&mut g, now);
        g.mdns
            .values()
            .chain(g.beacon.values())
            .filter(|p| p.ip != self_ip && !p.ip.is_loopback() && !p.ip.is_unspecified())
            .filter(|p| p.port > 0 && p.profile.online == 1)
            .filter(|p| self_did == 0 || p.profile.did != self_did)
            .filter(|p| p.profile.mid == *self_mid)
            .filter(|p| p.profile.role == ROLE_PRIMARY)
            .max_by(|a, b| compare_profiles(&a.profile, &b.profile))
            .cloned()
    }
}

impl FailoverTracker {
    pub fn new(threshold: u32) -> Self {
        Self {
            failure_streak: 0,
            threshold: threshold.max(1),
            primary_offline: false,
        }
    }

    pub fn record(&mut self, state: ProbeState) -> bool {
        match state {
            ProbeState::Pending => {}
            ProbeState::Healthy => {
                self.failure_streak = 0;
                self.primary_offline = false;
            }
            ProbeState::Failed => {
                self.failure_streak = self.failure_streak.saturating_add(1);
                if self.failure_streak >= self.threshold {
                    self.primary_offline = true;
                }
            }
        }
        self.primary_offline
    }
}

/// Parse DNS TXT key=value pairs from RFC 6763 wire slices (`[len, bytes...]`).
pub fn parse_txt_records(raw: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut idx = 0;
    while idx < raw.len() {
        let l = raw[idx] as usize;
        idx += 1;
        if l == 0 || idx + l > raw.len() {
            break;
        }
        if let Ok(s) = std::str::from_utf8(&raw[idx..idx + l]) {
            if let Some((k, v)) = s.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        idx += l;
    }
    map
}

/// Encode DNS TXT record `profile=<b64>` into RFC 6763 wire format.
pub fn encode_profile_txt(profile: &CentralProfile) -> Vec<u8> {
    let kv = format!("profile={}", profile.to_b64());
    let mut out = Vec::with_capacity(1 + kv.len());
    out.push(kv.len() as u8);
    out.extend_from_slice(kv.as_bytes());
    out
}

/// Build an mDNS PTR query packet for `_miot-central._tcp.local.`.
pub fn build_ptr_query(service_name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    encode_dns_name(service_name, &mut pkt);
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn push_rr_header(out: &mut Vec<u8>, owner: &str, rtype: u16, class: u16, ttl: u32, rdata: &[u8]) {
    let capped = &rdata[..rdata.len().min(u16::MAX as usize)];
    encode_dns_name(owner, out);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(capped.len() as u16).to_be_bytes());
    out.extend_from_slice(capped);
}

/// Build an RFC 6762 unsolicited/response mDNS packet advertising `_miot-central._tcp.local.` (PTR+SRV+TXT+A).
pub fn build_mdns_announce(
    instance: &str,
    host_local: &str,
    ip: Ipv4Addr,
    port: u16,
    txt: &[u8],
    ttl: u32,
) -> Vec<u8> {
    let full_inst = format!("{instance}.{SERVICE_MIOT_CENTRAL}");
    let host_fqdn = if host_local.ends_with(".local.") || host_local.ends_with(".local") {
        host_local.to_string()
    } else {
        format!("{host_local}.local.")
    };

    let mut pkt = Vec::with_capacity(256);
    pkt.extend_from_slice(&[0x00, 0x00, 0x84, 0x00]); // ID=0, QR=1 AA=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // qdcount
    pkt.extend_from_slice(&4u16.to_be_bytes()); // ancount = 4
    pkt.extend_from_slice(&0u16.to_be_bytes()); // nscount
    pkt.extend_from_slice(&0u16.to_be_bytes()); // arcount

    // 1. PTR _miot-central._tcp.local -> instance._miot-central._tcp.local
    let mut ptr_rdata = Vec::new();
    encode_dns_name(&full_inst, &mut ptr_rdata);
    push_rr_header(&mut pkt, SERVICE_MIOT_CENTRAL, 12, 0x0001, ttl, &ptr_rdata);

    // 2. SRV instance._miot-central._tcp.local -> port host.local
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&host_fqdn, &mut srv_rdata);
    push_rr_header(&mut pkt, &full_inst, 33, 0x8001, ttl, &srv_rdata);

    // 3. TXT instance._miot-central._tcp.local
    let txt_rdata = if txt.is_empty() { &[0u8][..] } else { txt };
    push_rr_header(&mut pkt, &full_inst, 16, 0x8001, ttl, txt_rdata);

    // 4. A host.local -> ip
    push_rr_header(&mut pkt, &host_fqdn, 1, 0x8001, ttl, &ip.octets());

    pkt
}

mod part_1;
#[allow(unused_imports)]
use self::part_1::read_dns_name;
pub use self::part_1::parse_mdns_packet;
#[allow(unused_imports)]
use self::part_1::last_n_chars;
pub use self::part_1::run_mdns_discovery;
#[cfg(not(target_os = "macos"))]
#[allow(unused_imports)]
use self::part_1::bind_mdns_multicast_socket;
#[allow(unused_imports)]
use self::part_1::bind_ot_beacon_socket;
pub use self::part_1::probe_loop;

#[cfg(test)]
mod tests;
