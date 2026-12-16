//! Byte-exact Xiaomi 23-byte `CentralProfile`, UDP `:53535` OT beacon,
//! Bonjour/mDNS `_miot-central._tcp` discovery & arbitration, and tri-state failover tracking.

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

#[derive(Default)]
pub struct PeerDiscoveryStore {
    peers: RwLock<HashMap<String, DiscoveredPeer>>,
}

impl PeerDiscoveryStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn prune_and_cap_locked(g: &mut HashMap<String, DiscoveredPeer>, now: Instant) {
        g.retain(|_, p| now.saturating_duration_since(p.last_seen) <= PEER_TTL);
        while g.len() > MAX_PEERS {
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

    pub fn upsert(&self, key: String, peer: DiscoveredPeer) {
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        if now.saturating_duration_since(peer.last_seen) <= PEER_TTL {
            g.insert(key, peer);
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
            .iter()
            .find(|(_, p)| p.instance.eq_ignore_ascii_case(&svc.instance))
            .map(|(k, _)| k.clone());

        let new_ip = svc.ip;
        let new_host = svc.host.clone();
        let new_port = svc.port;
        let new_prof = svc.profile_b64.as_deref().and_then(CentralProfile::from_b64);

        let result = if let Some(old_k) = existing_key {
            let mut merged = g.remove(&old_k).unwrap();
            if let Some(ip) = new_ip {
                merged.ip = ip;
            }
            if let Some(h) = new_host {
                merged.host = h;
            }
            if let Some(p) = new_port {
                merged.port = p;
            }
            if let Some(prof) = new_prof {
                merged.profile = prof;
            }
            merged.last_seen = now;
            let k = format!("{}@{}", merged.instance, merged.ip);
            g.insert(k, merged.clone());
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
            g.insert(format!("{}@{}", peer.instance, peer.ip), peer.clone());
            peer
        };
        Self::prune_and_cap_locked(&mut g, now);
        Some(result)
    }

    pub fn remove_instance(&self, instance: &str) {
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| !v.instance.eq_ignore_ascii_case(instance));
    }

    pub fn list(&self) -> Vec<DiscoveredPeer> {
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        Self::prune_and_cap_locked(&mut g, now);
        g.values().cloned().collect()
    }

    /// Find best Primary candidate in the same home (`mid`), excluding self.
    pub fn best_primary_for_home(
        &self,
        self_mid: &[u8; 8],
        self_did: u64,
        self_ip: Ipv4Addr,
    ) -> Option<DiscoveredPeer> {
        let now = Instant::now();
        let mut g = self.peers.write().unwrap_or_else(|e| e.into_inner());
        Self::prune_and_cap_locked(&mut g, now);
        g.values()
            .filter(|p| p.ip != self_ip && !p.ip.is_loopback() && !p.ip.is_unspecified())
            .filter(|p| self_did == 0 || p.profile.did != self_did)
            .filter(|p| *self_mid == [0u8; 8] || p.profile.mid == *self_mid)
            .filter(|p| p.profile.role == ROLE_PRIMARY)
            .max_by(|a, b| compare_profiles(&a.profile, &b.profile))
            .cloned()
    }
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

const SERVICE_MIOT_CENTRAL: &str = "_miot-central._tcp.local.";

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
    encode_dns_name(owner, out);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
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

fn read_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::with_capacity(48);
    let mut end_off: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if off >= pkt.len() || jumps > 16 {
            return None;
        }
        let b = pkt[off];
        if b == 0 {
            if end_off.is_none() {
                end_off = Some(off + 1);
            }
            break;
        }
        if (b & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if end_off.is_none() {
                end_off = Some(off + 2);
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        let l = (b & 0x3F) as usize;
        off += 1;
        if off + l > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        match std::str::from_utf8(&pkt[off..off + l]) {
            Ok(s) => out.push_str(s),
            Err(_) => out.push_str(&String::from_utf8_lossy(&pkt[off..off + l])),
        }
        off += l;
    }
    out.make_ascii_lowercase();
    Some((out, end_off.unwrap_or(off)))
}

/// Decode RFC 6762 DNS-SD mDNS packet (Questions + Response PTR/SRV/TXT/A records).
pub fn parse_mdns_packet(pkt: &[u8]) -> ParsedMdns {
    let mut res = ParsedMdns::default();
    if pkt.len() < 12 {
        return res;
    }
    res.is_response = (pkt[2] & 0x80) != 0;
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let mut off = 12usize;

    for _ in 0..qd {
        let Some((qname, next)) = read_dns_name(pkt, off) else {
            return res;
        };
        if next + 4 > pkt.len() {
            return res;
        }
        off = next + 4;
        if qname.contains("_miot-central._tcp") {
            res.has_miot_query = true;
        }
    }

    // RFC 6762 Section 7: Answer records on queries are Known-Answers from the querier's cache,
    // NOT authoritative service announcements. Ignore RRs when QR=0.
    if !res.is_response {
        return res;
    }

    let mut ptr_insts: Vec<(String, u32)> = Vec::new();
    let mut srvs: HashMap<String, (String, u16, u32)> = HashMap::new();
    let mut txts: HashMap<String, (String, u32)> = HashMap::new();
    let mut a_recs: HashMap<String, Ipv4Addr> = HashMap::new();

    for _ in 0..(an + ns + ar) {
        let Some((name, next)) = read_dns_name(pkt, off) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rstart = next + 10;
        let rend = rstart + rlen;
        if rend > pkt.len() {
            break;
        }
        let rdata = &pkt[rstart..rend];
        off = rend;

        match rtype {
            12 if name.contains("_miot-central._tcp") => {
                if let Some((target, _)) = read_dns_name(pkt, rstart) {
                    ptr_insts.push((target, ttl));
                }
            }
            33 if rdata.len() >= 6 && name.contains("_miot-central._tcp") => {
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                if let Some((target, _)) = read_dns_name(pkt, rstart + 6) {
                    srvs.insert(name, (target, port, ttl));
                }
            }
            16 if name.contains("_miot-central._tcp") => {
                let kv = parse_txt_records(rdata);
                if let Some(prof) = kv.get("profile") {
                    txts.insert(name, (prof.clone(), ttl));
                }
            }
            1 if rdata.len() == 4 => {
                a_recs.insert(name, Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            }
            _ => {}
        }
    }

    let mut inst_keys: Vec<String> = ptr_insts.iter().map(|(s, _)| s.clone()).collect();
    for k in srvs.keys().chain(txts.keys()) {
        if !inst_keys.contains(k) {
            inst_keys.push(k.clone());
        }
    }
    for full in inst_keys {
        let short_inst = full
            .strip_suffix("._miot-central._tcp.local")
            .unwrap_or(&full)
            .to_string();
        let (host, port, srv_ttl) = match srvs.get(&full) {
            Some((h, p, t)) => (Some(h.clone()), Some(*p), Some(*t)),
            None => (None, None, None),
        };
        let (prof_b64, txt_ttl) = match txts.get(&full) {
            Some((b, t)) => (Some(b.clone()), Some(*t)),
            None => (None, None),
        };
        let ptr_ttl = ptr_insts.iter().find(|(k, _)| k == &full).map(|(_, t)| *t);
        let ttl = [ptr_ttl, srv_ttl, txt_ttl]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(120);
        let ip = host.as_deref().and_then(|h| a_recs.get(h).copied());
        res.services.push(MdnsServiceRecord {
            instance: short_inst,
            host,
            ip,
            port,
            profile_b64: prof_b64,
            ttl,
        });
    }
    res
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
        unsafe {
            xh_dnssd_start(
                c_inst.as_ptr(),
                mqtt_port,
                txt.as_ptr(),
                txt.len() as u16,
                on_dnssd_peer,
            );
        }
    }

    pub fn update_txt(txt: &[u8]) {
        unsafe {
            xh_dnssd_update_txt(txt.as_ptr(), txt.len() as u16);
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

fn last_n_chars(s: &str, n: usize) -> Option<&str> {
    if n == 0 {
        return Some("");
    }
    let (start, _) = s.char_indices().rev().nth(n - 1)?;
    Some(&s[start..])
}

/// Supervised mDNS / Bonjour discovery + UDP `53535` OT beacon task.
pub async fn run_mdns_discovery(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    role_state: Arc<HubRoleState>,
    peers: Arc<PeerDiscoveryStore>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let (offline, lan_ip, did_str, prod_did, uid, homeid, prio_str, mqtt_port, mdns_inst, host_name) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        let did = g.identity.did.clone();
        let prod_did = g.core.production_did.trim().to_string();
        let inst = if !g.core.mdns_instance.trim().is_empty() {
            g.core.mdns_instance.trim().to_string()
        } else if let Some(suf) = last_n_chars(did.trim(), 4) {
            format!("xiaomi-gateway-hub1-{suf}")
        } else {
            "xiaomihub-native".to_string()
        };
        (
            g.offline_barrier(),
            g.effective_lan_ip(),
            did,
            prod_did,
            g.identity.uid.clone(),
            g.identity.homeid.clone(),
            g.identity.priority.clone(),
            g.ports.central_mqtt_tls,
            inst,
            g.core.miwifi_hostname.clone(),
        )
    };
    let prod_inst = last_n_chars(&prod_did, 4).map(|suf| format!("xiaomi-gateway-hub1-{suf}"));
    if offline {
        cancel.cancelled().await;
        return Ok(());
    }

    let did: u64 = did_str.trim().parse().unwrap_or(0);
    let mid = compute_mid(&uid, &homeid);
    let priority = parse_priority(&prio_str);

    let build_profile = |role: u8| -> CentralProfile {
        CentralProfile {
            ver: if role == ROLE_PRIMARY { 1 } else { 0 },
            online: 1,
            bit0: 0,
            did,
            mid,
            priority,
            role,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        }
    };

    let init_role = role_state.get();
    let init_txt = encode_profile_txt(&build_profile(init_role));

    #[cfg(target_os = "macos")]
    {
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            macos_dnssd_ffi::start(
                &mdns_inst,
                mqtt_port,
                &init_txt,
                Arc::clone(&peers),
                Arc::clone(&bus),
            );
            tracing::info!(instance = %mdns_inst, port = mqtt_port, "Bonjour _miot-central._tcp active");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let mdns_udp = bind_mdns_multicast_socket(lan_ip).await.ok();
    #[cfg(target_os = "macos")]
    let mdns_udp: Option<UdpSocket> = None;

    #[cfg(not(target_os = "macos"))]
    if let Some(ref ms) = mdns_udp {
        let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
        let query = build_ptr_query(SERVICE_MIOT_CENTRAL);
        let _ = ms.send_to(&query, target).await;
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &init_txt, 120);
            let _ = ms.send_to(&ann, target).await;
        }
        tracing::info!(instance = %mdns_inst, port = mqtt_port, "Linux native mDNS _miot-central._tcp active");
    }
    #[cfg(target_os = "macos")]
    let _ = (&host_name, &init_txt);

    // UDP :53535 OT election beacon listener/sender (best-effort)
    let udp_sock = bind_ot_beacon_socket(lan_ip).await.ok();
    let mut role_rx = bus.subscribe("local/central/selfRoleChange");
    let mut buf = [0u8; 1024];
    let mut mdns_buf = [0u8; 2048];
    let mut last_role = init_role;
    let mut beacon_tick = tokio::time::interval(Duration::from_secs(15));
    let mut mdns_tick = tokio::time::interval(Duration::from_secs(30));

    loop {
        let send_ot_beacon = udp_sock.is_some() && (last_role == ROLE_PRIMARY || last_role == ROLE_UNKNOWN);
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = role_rx.recv() => {
                let cur_role = role_state.get();
                if cur_role != last_role {
                    last_role = cur_role;
                    let prof = build_profile(cur_role);
                    let txt = encode_profile_txt(&prof);
                    #[cfg(target_os = "macos")]
                    macos_dnssd_ffi::update_txt(&txt);
                    #[cfg(not(target_os = "macos"))]
                    if let Some(ref ms) = mdns_udp {
                        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 120);
                            let _ = ms.send_to(&ann, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
                        }
                    }
                    if cur_role == ROLE_PRIMARY || cur_role == ROLE_UNKNOWN {
                        beacon_tick.reset();
                        if let Some(ref s) = udp_sock {
                            let pkt = pack_ot_beacon(&prof, mqtt_port);
                            let _ = s.send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, OT_BEACON_PORT))).await;
                        }
                    }
                }
            }
            _ = beacon_tick.tick(), if send_ot_beacon => {
                let cur_role = role_state.get();
                let prof = build_profile(cur_role);
                if cur_role != last_role {
                    last_role = cur_role;
                    #[cfg(target_os = "macos")]
                    macos_dnssd_ffi::update_txt(&encode_profile_txt(&prof));
                    #[cfg(not(target_os = "macos"))]
                    if let Some(ref ms) = mdns_udp {
                        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &encode_profile_txt(&prof), 120);
                            let _ = ms.send_to(&ann, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
                        }
                    }
                }
                if let Some(ref s) = udp_sock {
                    if cur_role == ROLE_PRIMARY || cur_role == ROLE_UNKNOWN {
                        let pkt = pack_ot_beacon(&prof, mqtt_port);
                        let _ = s.send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, OT_BEACON_PORT))).await;
                    }
                }
            }
            _ = mdns_tick.tick(), if mdns_udp.is_some() => {
                #[cfg(not(target_os = "macos"))]
                if let Some(ref ms) = mdns_udp {
                    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
                    let _ = ms.send_to(&build_ptr_query(SERVICE_MIOT_CENTRAL), target).await;
                    if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                        let txt = encode_profile_txt(&build_profile(role_state.get()));
                        let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 120);
                        let _ = ms.send_to(&ann, target).await;
                    }
                }
            }
            mres = async {
                match mdns_udp {
                    Some(ref ms) => ms.recv_from(&mut mdns_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                #[cfg(not(target_os = "macos"))]
                if let Ok((n, SocketAddr::V4(v4))) = mres {
                    let parsed = parse_mdns_packet(&mdns_buf[..n]);
                    if parsed.has_miot_query && !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                        if let Some(ref ms) = mdns_udp {
                            let txt = encode_profile_txt(&build_profile(role_state.get()));
                            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 120);
                            let _ = ms.send_to(&ann, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
                        }
                    }
                    for svc in parsed.services {
                        if svc.instance.eq_ignore_ascii_case(&mdns_inst) {
                            continue;
                        }
                        if let Some(peer) = peers.merge_mdns_service(&svc, *v4.ip()) {
                            let payload = serde_json::json!({
                                "instance": peer.instance,
                                "ip": peer.ip.to_string(),
                                "port": peer.port,
                                "did": peer.profile.did,
                                "role": peer.profile.role,
                            });
                            if let Ok(bytes) = serde_json::to_vec(&payload) {
                                bus.publish("local/mdns/peer", bytes);
                            }
                        }
                    }
                }
                #[cfg(target_os = "macos")]
                let _ = mres;
            }
            res = async {
                match udp_sock {
                    Some(ref s) => s.recv_from(&mut buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, peer_addr)) = res {
                    if let (Some((prof, port)), SocketAddr::V4(v4)) = (parse_ot_beacon(&buf[..n]), peer_addr) {
                        peers.upsert(
                            format!("udp:{}@{}", prof.did, v4.ip()),
                            DiscoveredPeer {
                                instance: format!("beacon-{}", prof.did),
                                host: v4.ip().to_string(),
                                ip: *v4.ip(),
                                port,
                                profile: prof,
                                last_seen: Instant::now(),
                            },
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    macos_dnssd_ffi::stop();
    #[cfg(not(target_os = "macos"))]
    if let Some(ref ms) = mdns_udp {
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            let txt = encode_profile_txt(&build_profile(role_state.get()));
            let bye = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 0);
            let _ = ms.send_to(&bye, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
async fn bind_mdns_multicast_socket(lan_ip: Ipv4Addr) -> anyhow::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)).into())?;
    let _ = sock.join_multicast_v4(&MDNS_MULTICAST, &lan_ip);
    Ok(UdpSocket::from_std(sock.into())?)
}

async fn bind_ot_beacon_socket(_lan_ip: Ipv4Addr) -> anyhow::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    let _ = sock.set_broadcast(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, OT_BEACON_PORT)).into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

/// Bind UDP `:5353` multicast socket best-effort for Linux environments without Avahi.
pub async fn probe_loop(
    lan_ip: Ipv4Addr,
    cancel: CancellationToken,
    mut on_query: impl FnMut(&[u8], SocketAddr) + Send,
) -> anyhow::Result<()> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)).into())?;
    let _ = sock.join_multicast_v4(&MDNS_MULTICAST, &lan_ip);

    let udp = UdpSocket::from_std(sock.into())?;
    let query = build_ptr_query("_miot-central._tcp.local.");
    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
    let mut buf = [0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                let _ = udp.send_to(&query, target).await;
            }
            res = udp.recv_from(&mut buf) => {
                if let Ok((n, peer)) = res {
                    on_query(&buf[..n], peer);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_tracker_ignores_pending_and_promotes_after_threshold() {
        let mut tr = FailoverTracker::new(2);
        assert!(!tr.record(ProbeState::Failed));
        assert!(!tr.record(ProbeState::Pending));
        assert!(tr.record(ProbeState::Failed));
        assert!(!tr.record(ProbeState::Healthy));
    }

    #[test]
    fn live_23byte_profile_and_udp_beacon_match_xiaomi_wire() {
        let mid = compute_mid("1000000001", "200000000001");
        let pri = CentralProfile {
            ver: 1,
            online: 1,
            bit0: 0,
            did: 200000001,
            mid,
            priority: [192, 0, 0],
            role: ROLE_PRIMARY,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        };
        let b64 = pri.to_b64();
        let raw = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
        assert_eq!(raw.len(), 23);
        assert_eq!(raw[0], 0x14);
        let p = CentralProfile::from_b64(&b64).unwrap();
        assert_eq!(p.ver, 1);
        assert_eq!(p.online, 1);
        assert_eq!(p.did, 200000001);
        assert_eq!(hex::encode(p.mid), "98884de7ec5a902e");
        assert_eq!(p.priority, [192, 0, 0]);
        assert_eq!(p.role, ROLE_PRIMARY);
        assert_eq!(p.to_b64(), b64);

        let pkt = pack_ot_beacon(&p, 18883);
        assert_eq!(pkt.len(), 32);
        let (p2, port) = parse_ot_beacon(&pkt).unwrap();
        assert_eq!(p2, p);
        assert_eq!(port, 18883);

        let sec = CentralProfile {
            did: 200000002,
            mid: p.mid,
            priority: [160, 0, 0],
            role: ROLE_SECONDARY,
            ..Default::default()
        };
        assert_eq!(compare_profiles(&p, &sec), std::cmp::Ordering::Greater);
    }

    #[test]
    fn linux_mdns_announce_parse_and_goodbye_roundtrip() {
        let prof = CentralProfile {
            ver: 1,
            online: 1,
            bit0: 0,
            did: 200000001,
            mid: [1, 2, 3, 4, 5, 6, 7, 8],
            priority: [192, 0, 0],
            role: ROLE_PRIMARY,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        };
        let txt = encode_profile_txt(&prof);
        let pkt = build_mdns_announce("xiaomi-gateway-hub1-0001", "MiWiFi-RD08-0000", Ipv4Addr::new(10, 0, 0, 2), 18883, &txt, 120);
        let parsed = parse_mdns_packet(&pkt);
        assert_eq!(parsed.services.len(), 1);
        let svc = &parsed.services[0];
        assert_eq!(svc.instance, "xiaomi-gateway-hub1-0001");
        assert_eq!(svc.ip, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(svc.port, Some(18883));
        assert_eq!(svc.ttl, 120);
        assert_eq!(svc.profile_b64.as_deref().and_then(CentralProfile::from_b64), Some(prof));

        let q = build_ptr_query(SERVICE_MIOT_CENTRAL);
        assert!(parse_mdns_packet(&q).has_miot_query);

        let bye = build_mdns_announce("xiaomi-gateway-hub1-0001", "MiWiFi-RD08-0000", Ipv4Addr::new(10, 0, 0, 2), 18883, &txt, 0);
        assert_eq!(parse_mdns_packet(&bye).services[0].ttl, 0);
    }

    #[test]
    fn mdns_ptr_only_preserves_peer_query_known_answers_ignored_and_expired_pruned() {
        let p = CentralProfile {
            did: 42,
            role: ROLE_PRIMARY,
            mid: [1; 8],
            ..Default::default()
        };
        let ip = Ipv4Addr::new(192, 0, 2, 3);
        let pkt = build_mdns_announce("demo", "test", ip, 20001, &encode_profile_txt(&p), 120);

        // Construct PTR-only response referencing the same instance.
        let mut ptr_only = pkt.clone();
        ptr_only[6..8].copy_from_slice(&1u16.to_be_bytes());
        let (_, pos) = read_dns_name(&ptr_only, 12).unwrap();
        let end = pos + 10 + u16::from_be_bytes([ptr_only[pos + 8], ptr_only[pos + 9]]) as usize;
        ptr_only.truncate(end);

        // Also test Query (QR=0) carrying a known-answer section: must be ignored.
        let mut query_ka = pkt.clone();
        query_ka[2] = 0x00;

        let db = PeerDiscoveryStore::new();
        for svc in parse_mdns_packet(&pkt).services {
            db.merge_mdns_service(&svc, ip);
        }
        assert_eq!(db.best_primary_for_home(&p.mid, 99, Ipv4Addr::LOCALHOST).map(|d| d.profile.did), Some(42));
        assert_eq!(db.list()[0].port, 20001);

        for svc in parse_mdns_packet(&ptr_only).services {
            db.merge_mdns_service(&svc, ip);
        }
        assert_eq!(db.best_primary_for_home(&p.mid, 99, Ipv4Addr::LOCALHOST).map(|d| d.profile.did), Some(42));
        assert_eq!(db.list()[0].port, 20001);

        assert!(parse_mdns_packet(&query_ka).services.is_empty());

        // Expired peers pruned & active peers capped at MAX_PEERS.
        let stale_db = PeerDiscoveryStore::new();
        for i in 0..1000u32 {
            stale_db.upsert(
                i.to_string(),
                DiscoveredPeer {
                    instance: i.to_string(),
                    host: "demo".into(),
                    ip,
                    port: 20001,
                    profile: p.clone(),
                    last_seen: Instant::now() - Duration::from_secs(200),
                },
            );
        }
        assert_eq!(stale_db.list().len(), 0);
        for i in 0..300u32 {
            stale_db.upsert(
                format!("live-{i}"),
                DiscoveredPeer {
                    instance: format!("live-{i}"),
                    host: "demo".into(),
                    ip,
                    port: 20001,
                    profile: p.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
        assert_eq!(stale_db.list().len(), MAX_PEERS);
    }

    #[test]
    fn utf8_safe_last_n_chars() {
        assert_eq!(last_n_chars("123456", 4), Some("3456"));
        assert_eq!(last_n_chars("123", 4), None);
        assert_eq!(last_n_chars("a中b", 4), None);
        assert_eq!(last_n_chars("ab中cd", 4), Some("b中cd"));
        assert_eq!(last_n_chars("中", 1), Some("中"));
    }
}
