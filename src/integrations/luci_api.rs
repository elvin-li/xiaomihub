//! 1:1 LuCI `/identity` console backend parity (`xqsystem/login`, `;stok=` sessions,
//! `/api/bootstrap`, `/api/state`, `/api/save`, `/api/mesh-reset`, `/api/ble-gateway`,
//! `/api/ha-bridge`, `/api/unihome-link`, `/api/offline-keys`, `/api/geek-passcode`).

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::ble::BleStats;
use crate::config::{atomic_write_bytes, NativeConfig};
use crate::crypto::{random_bytes, sha256_bytes};
use crate::integrations::geek_ui::GeekUiState;
use crate::integrations::ha_mqtt::HaMqttStats;
use crate::integrations::offline_qr::OfflineQrStore;
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::integrations::LoginThrottle;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::{HubStore, OfflineKeys};
use crate::supervisor::Supervisor;
use crate::util::http_response;
pub use crate::util::json_resp as json_resp_val;
use hyper::header::{HeaderMap, ORIGIN, REFERER};
use hyper::{body::Bytes, Response, StatusCode};
use http_body_util::Full;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub const XQ_KEY: &str = "a2ffa5c9be07488bbb04a3a47d3c5f6a";
pub const MAX_LUCI_BODY: usize = 600 * 1024;
const MAX_STOK_ENTRIES: usize = 64;
const STOK_TTL: Duration = Duration::from_secs(24 * 3600);

/// Original landing shell served at `/`, `/web`, `/web/home`.
pub const HOME_HTML: &str = concat!(
    "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    "<title>小米路由器</title><style>",
    ":root{color-scheme:light dark;--bg:#f3f5f9;--card:#fff;--text:#18202c;--muted:#556070;--line:#c9d1dc;--accent:#1457c8;--ink:#fff;--soft:#eef1f6}",
    "@media(prefers-color-scheme:dark){:root{--bg:#0e1319;--card:#161c25;--text:#e8edf4;--muted:#9ba8ba;--line:#364152;--accent:#7db0ff;--ink:#0a1626;--soft:#1d2530}}",
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;font:15px/1.5 -apple-system,BlinkMacSystemFont,\"PingFang SC\",sans-serif;background:var(--bg);color:var(--text)}",
    ".c{width:100%;max-width:28rem;padding:22px;border-radius:14px;border:1px solid var(--line);background:var(--card)}",
    "h1{margin:0 0 6px;font-size:1.2rem}p{margin:0 0 14px;color:var(--muted);font-size:13px}",
    ".a{display:grid;gap:10px}.b{display:flex;align-items:center;justify-content:center;min-height:44px;padding:9px 14px;border-radius:10px;border:1px solid var(--line);background:var(--soft);color:var(--text);text-decoration:none;font-weight:600;font-size:14px}",
    ".b.p{background:var(--accent);border-color:var(--accent);color:var(--ink)}.b:hover{filter:brightness(1.06)}",
    "footer{margin-top:14px;padding-top:10px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;text-align:center}",
    "</style></head><body><main class=\"c\"><h1>Xiaomi Hub 中枢网关</h1>",
    "<p>本地蓝牙 / BLE Mesh 2.0 / Home Assistant 与主备容灾接入节点。</p>",
    "<div class=\"a\"><a class=\"b p\" href=\"/identity\">进入中枢管理台 (/identity)</a>",
    "<a class=\"b\" id=\"gp\" href=\"/identity#sec-offline\">极客版自动化面板 (:18086)</a></div>",
    "<footer>&copy; 2026 elvin-li &middot; 源码公开・仅限个人非商用原样自用，未经书面许可严禁任何商业用途与代码修改（详见 LICENSE）</footer>",
    "</main><script>(function(){var a=document.getElementById(\"gp\");if(a){a.href=location.protocol+\"//\"+location.hostname+\":18086/\";a.target=\"_blank\";a.rel=\"noopener\";}})();</script>",
    "</body></html>"
);

/// Bounded `;stok=` web session table.
#[derive(Default)]
pub struct StokStore {
    tokens: HashMap<String, Instant>,
}

impl StokStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now: Instant) {
        self.tokens.retain(|_, exp| *exp > now);
    }

    pub fn issue(&mut self) -> String {
        let now = Instant::now();
        self.prune(now);
        if self.tokens.len() >= MAX_STOK_ENTRIES {
            if let Some(oldest) = self
                .tokens
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.tokens.remove(&oldest);
            }
        }
        let mut raw = [0u8; 16];
        random_bytes(&mut raw);
        let tok = hex::encode(raw);
        self.tokens.insert(tok.clone(), now + STOK_TTL);
        tok
    }

    pub fn is_valid(&mut self, tok: &str) -> bool {
        if tok.is_empty() || tok.len() > 64 {
            return false;
        }
        let now = Instant::now();
        self.prune(now);
        self.tokens.get(tok).is_some_and(|exp| *exp > now)
    }
}

/// Normalize LuCI URL paths (`/cgi-bin/luci/...`, `/;stok=<tok>/...`), returning `(tok, api, via_luci)`.
pub fn split_luci_path(raw_path: &str) -> Option<(String, String, bool)> {
    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let decoded = percent_decode_utf8(raw_path);
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    let mut joined = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    };

    let mut via_luci = false;
    for prefix in ["/cgi-bin/luci.ubus", "/cgi-bin/luci"] {
        if joined == prefix {
            joined = "/".to_string();
            via_luci = true;
            break;
        } else if let Some(rest) = joined.strip_prefix(&format!("{prefix}/")) {
            joined = format!("/{rest}");
            via_luci = true;
            break;
        }
    }

    let mut tok = String::new();
    if let Some(rest) = joined.strip_prefix("/;stok=") {
        if let Some((t, tail)) = rest.split_once('/') {
            tok = t.to_string();
            joined = format!("/{tail}");
        } else {
            tok = rest.to_string();
            joined = "/".to_string();
        }
    }

    Some((tok, joined.trim_matches('/').to_string(), via_luci))
}

fn percent_decode_utf8(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn verify_xq_password(nonce: &str, supplied: &str, admin_pwd: &str) -> bool {
    if nonce.is_empty() || supplied.is_empty() || admin_pwd.is_empty() {
        return false;
    }
    let inner_sha256 = hex::encode(sha256_bytes(format!("{admin_pwd}{XQ_KEY}").as_bytes()));
    let expect_sha256 = hex::encode(sha256_bytes(format!("{nonce}{inner_sha256}").as_bytes()));
    if mesh_core::crypto::ct_eq(supplied.as_bytes(), expect_sha256.as_bytes()) {
        return true;
    }
    let mut h1 = Sha1::new();
    h1.update(format!("{admin_pwd}{XQ_KEY}").as_bytes());
    let inner_sha1 = hex::encode(h1.finalize());
    let mut h2 = Sha1::new();
    h2.update(format!("{nonce}{inner_sha1}").as_bytes());
    let expect_sha1 = hex::encode(h2.finalize());
    mesh_core::crypto::ct_eq(supplied.as_bytes(), expect_sha1.as_bytes())
}

fn csrf_ok(headers: &HeaderMap, listen_port: u16) -> bool {
    let raw = headers
        .get(ORIGIN)
        .or_else(|| headers.get(REFERER))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return true;
    }
    if raw.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    else {
        return false;
    };
    let is_https = raw.starts_with("https://");
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port_opt) = if let Some(after) = authority.strip_prefix('[') {
        let Some((h, tail)) = after.split_once(']') else {
            return false;
        };
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok());
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let Ok(p) = p_str.parse::<u16>() else {
            return false;
        };
        (h, Some(p))
    } else {
        (authority, None)
    };
    let hl = host.to_ascii_lowercase();
    if !matches!(hl.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return false;
    }
    let effective = port_opt.unwrap_or(if is_https { 443 } else { 80 });
    effective == listen_port
}

pub fn html_resp_bytes(status: StatusCode, body: &'static [u8]) -> Response<Full<Bytes>> {
    http_response(
        status,
        "text/html; charset=utf-8",
        Bytes::from_static(body),
        &[
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ],
    )
}

/// Returns `Some(ingress_path)` ONLY when the request comes from the verified HA Supervisor
/// ingress proxy (`172.30.32.2` or loopback) with a valid `/api/hassio_ingress/<token>` header.
/// Spoofed `X-Ingress-Path` headers from arbitrary LAN peers always return `None`.
pub(crate) fn verified_ingress_path(peer: SocketAddr, headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("x-ingress-path")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)?;
    if !raw.starts_with("/api/hassio_ingress/") || raw.contains("..") || raw.len() > 256 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    {
        return None;
    }
    let ip = peer.ip().to_canonical();
    let supervisor_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 30, 32, 2));
    if ip == supervisor_ip || ip.is_loopback() {
        Some(raw.trim_end_matches('/').to_string())
    } else {
        None
    }
}

pub(crate) fn is_verified_ingress(peer: SocketAddr, headers: &HeaderMap) -> bool {
    verified_ingress_path(peer, headers).is_some()
}

async fn deny_identity_write(
    peer: SocketAddr,
    tok: &str,
    headers: &HeaderMap,
    listen_port: u16,
    stoks: &Arc<tokio::sync::Mutex<StokStore>>,
) -> Option<Response<Full<Bytes>>> {
    if is_verified_ingress(peer, headers) {
        return None;
    }
    let is_loop = peer.ip().to_canonical().is_loopback();
    // LAN-09: Enforce Origin/Referer CSRF check on loopback writes even when a valid stok is present.
    if is_loop && !csrf_ok(headers, listen_port) {
        return Some(json_resp_val(
            StatusCode::FORBIDDEN,
            &json!({"code": 403, "error": "cross-origin request rejected", "msg": "cross-origin request rejected"}),
        ));
    }
    if stoks.lock().await.is_valid(tok) {
        return None;
    }
    if !is_loop {
        return Some(json_resp_val(
            StatusCode::OK,
            &json!({"code": 401, "msg": "Invalid token"}),
        ));
    }
    None
}

pub fn parse_json_or_form(headers: &HeaderMap, raw: &[u8]) -> Result<Map<String, Value>, String> {
    let ctype = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ctype == "application/json" || raw.first().is_some_and(|b| *b == b'{') {
        let v: Value = if raw.is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_slice(raw).map_err(|_| "invalid JSON body".to_string())?
        };
        return v
            .as_object()
            .cloned()
            .ok_or_else(|| "JSON body must be an object".to_string());
    }
    let text = String::from_utf8_lossy(raw);
    let mut map = Map::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode_utf8(&k_raw.replace('+', " "));
        let v = percent_decode_utf8(&v_raw.replace('+', " "));
        map.insert(k, Value::String(v));
    }
    Ok(map)
}

fn read_json_object(path: &Path) -> Map<String, Value> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn opt_str(m: &Map<String, Value>, key: &str) -> String {
    m.get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn opt_bool(m: &Map<String, Value>, key: &str, default: bool) -> bool {
    let Some(v) = m.get(key) else {
        return default;
    };
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        _ => default,
    }
}

fn opt_i64(m: &Map<String, Value>, key: &str, default: i64) -> i64 {
    let Some(v) = m.get(key) else {
        return default;
    };
    match v {
        Value::Number(n) => n.as_i64().unwrap_or(default),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

pub fn build_public_state(cfg: &Arc<RwLock<NativeConfig>>) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let cur = g.core.identity_dir.join("current");
    let dinfo = read_json_object(&cur.join("dinfo.json"));
    let secrets = read_json_object(&cur.join("secrets.json"));
    let mesh = read_json_object(&g.core.data_dir.join("local/mesh_role.json"));

    let has_pw_file = fs::read_to_string(cur.join("luci_password"))
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let did = if !g.identity.did.is_empty() {
        g.identity.did.clone()
    } else {
        opt_str(&dinfo, "did")
    };
    let model = if !g.identity.model.is_empty() {
        g.identity.model.clone()
    } else {
        let m = opt_str(&dinfo, "model");
        if m.is_empty() { "xiaomi.router.rd08".to_string() } else { m }
    };
    let vendor = {
        let v = opt_str(&dinfo, "vendor");
        if v.is_empty() { "xiaomi".to_string() } else { v }
    };
    let mac = if !g.identity.mac.is_empty() {
        g.identity.mac.clone()
    } else {
        opt_str(&dinfo, "mac")
    };
    let mesh_role = {
        let r = opt_str(&mesh, "role");
        if r.is_empty() { "alone".to_string() } else { r }
    };

    json!({
        "did": did,
        "model": model,
        "vendor": vendor,
        "mac": mac,
        "source_host": opt_str(&dinfo, "source_host"),
        "bound": opt_bool(&dinfo, "bound", false) || !g.identity.token.is_empty(),
        "has_key": !g.identity.miot_key.is_empty() || !opt_str(&secrets, "miot_key").is_empty(),
        "has_token": !g.identity.token.is_empty() || !opt_str(&secrets, "token").is_empty(),
        "has_luci_password": has_pw_file || !g.identity.admin_password.is_empty(),
        "production_host": g.core.production_host,
        "production_did": g.core.production_did,
        "mesh_role": mesh_role,
        "mesh_reason": opt_str(&mesh, "reason"),
        "cap_detected": opt_bool(&mesh, "cap_detected", false),
        "join_gate": opt_bool(&mesh, "join_gate", false),
    })
}

fn esphome_proxies_text_from_file_and_cfg(
    raw_file: &Map<String, Value>,
    cfg_nodes: &[String],
) -> String {
    if let Some(arr) = raw_file.get("esphome_proxies").and_then(|v| v.as_array()) {
        let mut lines = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.trim().is_empty() {
                    lines.push(s.trim().to_string());
                }
            } else if let Some(obj) = item.as_object() {
                let host = opt_str(obj, "host");
                if host.is_empty() {
                    continue;
                }
                let port = opt_i64(obj, "port", 6053);
                let psk = opt_str(obj, "psk");
                let name = opt_str(obj, "name");
                let mut line = if port == 6053 { host } else { format!("{host}:{port}") };
                if !psk.is_empty() || !name.is_empty() {
                    let psk_disp = if psk.is_empty() { "" } else { "***" };
                    line.push(',');
                    line.push_str(psk_disp);
                    if !name.is_empty() {
                        line.push(',');
                        line.push_str(&name);
                    }
                }
                lines.push(line);
            }
        }
        return lines.join("\n");
    }
    let t = opt_str(raw_file, "esphome_proxies_text");
    if !t.is_empty() {
        return t;
    }
    cfg_nodes.join("\n")
}

pub fn build_ble_gateway_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    role_state: &Arc<HubRoleState>,
    ble_stats: &Arc<BleStats>,
) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let file_obj = read_json_object(&g.core.data_dir.join("local/ble-gateway.json"));

    let enabled = if g.features.ble_gateway {
        opt_bool(&file_obj, "enabled", true)
    } else {
        false
    };
    let gw_mode = {
        let m = opt_str(&file_obj, "gateway_mode");
        if matches!(m.as_str(), "auto" | "central_slave" | "parallel") {
            m
        } else {
            g.ble.mode.clone()
        }
    };
    let sec_conn = role_state.connected_to_primary.load(Ordering::Relaxed);
    let mode_eff = if gw_mode == "parallel" || !sec_conn {
        "parallel"
    } else {
        "central_slave"
    };
    let esphome_text = esphome_proxies_text_from_file_and_cfg(&file_obj, &g.ble.esphome_nodes);
    let esp_cfg_cnt = esphome_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count()
        .max(g.ble.esphome_nodes.len());

    json!({
        "enabled": enabled,
        "gateway_mode": gw_mode,
        "local_ble_enabled": g.features.host_ble || opt_bool(&file_obj, "local_ble_enabled", g.features.host_ble),
        "esphome_enabled": g.features.esphome_proxies,
        "esphome_proxies_text": esphome_text,
        "rssi_min": opt_i64(&file_obj, "rssi_min", g.ble.rssi_threshold as i64),
        "keepalive_s": opt_i64(&file_obj, "keepalive_s", 60),
        "offline_s": opt_i64(&file_obj, "offline_s", g.ble.offline_timeout_secs as i64),
        "mesh_enabled": g.features.ble_mesh,
        "mesh_prov_enabled": opt_bool(&file_obj, "mesh_prov_enabled", false),
        "mesh_proxy_rssi_min": opt_i64(&file_obj, "mesh_proxy_rssi_min", -85),
        "mesh_reconnect_s": opt_i64(&file_obj, "mesh_reconnect_s", 30),
        "mesh_proxy_filter": opt_str(&file_obj, "mesh_proxy_filter"),
        "status": {
            "running": enabled,
            "connected": role_state.cloud_connected.load(Ordering::Relaxed),
            "offline_mode": g.offline_barrier(),
            "gateway_mode_effective": mode_eff,
            "central_bt_connected": sec_conn,
            "authed_count": ble_stats.authed_devices.load(Ordering::Relaxed),
            "events_sent": ble_stats.frames_decrypted.load(Ordering::Relaxed),
            "keepalives_sent": 0,
            "scanner_active": ble_stats.scanning.load(Ordering::Relaxed),
            "scanner_frames_tx": ble_stats.frames_rx.load(Ordering::Relaxed),
            "bleak_available": true,
            "esphome_configured": esp_cfg_cnt,
            "esphome_connected": ble_stats.esphome_connected.load(Ordering::Relaxed),
            "mesh_keys_ready": ble_stats.mesh_keys_ready.load(Ordering::Relaxed),
            "mesh_dev_count": ble_stats.mesh_dev_count.load(Ordering::Relaxed),
            "mesh_proxy_connected": ble_stats.mesh_proxy_connected.load(Ordering::Relaxed),
            "mesh_proxy_rssi": ble_stats.mesh_proxy_rssi.load(Ordering::Relaxed),
            "mesh_proxy_count": ble_stats.mesh_proxy_count.load(Ordering::Relaxed),
            "mesh_unprov_count": ble_stats.mesh_unprov_count.load(Ordering::Relaxed),
            "mesh_cmds_sent": ble_stats.mesh_cmds_sent.load(Ordering::Relaxed),
            "mesh_events_sent": ble_stats.mesh_events_sent.load(Ordering::Relaxed),
            "mesh_rx_pdus": ble_stats.mesh_rx_pdus.load(Ordering::Relaxed),
            "mesh_tx_pdus": ble_stats.mesh_tx_pdus.load(Ordering::Relaxed),
            "mesh_prov_count": ble_stats.mesh_prov_count.load(Ordering::Relaxed),
            "mesh_prov_stage": ble_stats.mesh_prov_stage.read().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    })
}

pub fn build_ha_bridge_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    ha_stats: &Arc<HaMqttStats>,
) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let file_obj = read_json_object(&g.core.data_dir.join("local/ha-bridge.json"));
    let host = {
        let h = opt_str(&file_obj, "host");
        if h.is_empty() { g.ha_mqtt.broker_host.clone() } else { h }
    };
    let port = opt_i64(&file_obj, "port", g.ha_mqtt.broker_port as i64);
    let username = {
        let u = opt_str(&file_obj, "username");
        if u.is_empty() { g.ha_mqtt.username.clone() } else { u }
    };
    let has_pw = !opt_str(&file_obj, "password").is_empty() || !g.ha_mqtt.password.is_empty();
    let disc = {
        let d = opt_str(&file_obj, "discovery_prefix");
        if d.is_empty() { g.ha_mqtt.discovery_prefix.clone() } else { d }
    };
    let topic = {
        let t = opt_str(&file_obj, "topic_prefix");
        if t.is_empty() { "xiaomihub".to_string() } else { t }
    };
    let err_s = ha_stats
        .last_error
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    json!({
        "enabled": g.features.ha_mqtt,
        "host": host,
        "port": port,
        "username": username,
        "has_password": has_pw,
        "tls": opt_bool(&file_obj, "tls", false),
        "discovery_prefix": disc,
        "topic_prefix": topic,
        "status": {
            "connected": ha_stats.connected.load(Ordering::Relaxed),
            "entities_discovered": ha_stats.entities_discovered.load(Ordering::Relaxed),
            "published": ha_stats.published.load(Ordering::Relaxed),
            "commands_rx": ha_stats.commands_rx.load(Ordering::Relaxed),
            "commands_ok": ha_stats.commands_ok.load(Ordering::Relaxed),
            "commands_failed": ha_stats.commands_failed.load(Ordering::Relaxed),
            "error": err_s,
        }
    })
}

pub fn build_unihome_link_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    link_hub: &Arc<UniHomeLinkHub>,
) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let file_obj = read_json_object(&g.core.data_dir.join("local/unihome-link.json"));
    let host = {
        let h = opt_str(&file_obj, "host");
        if h.is_empty() { g.unihome_link.host.clone() } else { h }
    };
    let tcp_port = opt_i64(&file_obj, "tcp_port", g.ports.unihome_link_tcp as i64);
    let sock = g.ports.unihome_link_sock.to_string_lossy().into_owned();
    json!({
        "enabled": g.features.unihome_link,
        "host": host,
        "tcp_port": tcp_port,
        "socket_path": sock,
        "require_auth_on_unix": g.unihome_link.require_auth_on_unix,
        "has_key": !g.unihome_link.key.is_empty(),
        "status": {
            "running": g.features.unihome_link,
            "clients": link_hub.clients_count.load(Ordering::Relaxed),
            "subscribed": link_hub.subscribed_count.load(Ordering::Relaxed),
            "devices": link_hub.device_count(),
            "commands_rx": link_hub.rx_cmds.load(Ordering::Relaxed),
            "frames_tx": link_hub.tx_frames.load(Ordering::Relaxed),
        }
    })
}

pub fn build_offline_keys_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    store: &Arc<HubStore>,
    geek_state: &Arc<GeekUiState>,
) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let file_obj = read_json_object(&g.core.data_dir.join("local/ble-gateway.json"));
    let okeys = store.load_offline_keys().unwrap_or_default();
    let has_mesh = !okeys.mesh_netkey.is_empty() && !okeys.mesh_appkey.is_empty();
    let ble_cnt = okeys.all_ble_devices().count();
    let cat_cnt = okeys.catalog.len().max(store.device_count().unwrap_or(0));
    let db_present = g.core.data_dir.join("share/custom/devInfo/devInfo.db").is_file();

    json!({
        "code": 0,
        "offline_mode": g.core.offline_floor || opt_bool(&file_obj, "offline_mode", false),
        "offline_standalone_primary": opt_bool(&file_obj, "offline_standalone_primary", false),
        "geek_auto_login": opt_bool(&file_obj, "geek_auto_login", false),
        "has_mesh_keys": has_mesh,
        "mesh_keys_source": if has_mesh { "local" } else { "" },
        "ble_key_count": ble_cnt,
        "mesh_dev_count": okeys.mesh_devices.len(),
        "mesh_rule_count": okeys.mesh_rules.len(),
        "catalog_count": cat_cnt,
        "db_present": db_present,
        "geek_cached_count": geek_state.cached_count.load(Ordering::Relaxed),
        "pack_version": env!("CARGO_PKG_VERSION"),
        "ota_staged": false,
    })
}

pub fn build_hub_lan_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    role_state: &Arc<HubRoleState>,
    identity_pub: &Value,
) -> Value {
    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
    let gw_role = if role_state.get() == ROLE_PRIMARY {
        "primary"
    } else {
        "secondary"
    };
    let master_ip = role_state
        .master_ip
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let live_pri = if !master_ip.is_empty() {
        master_ip
    } else {
        g.core.production_host.clone()
    };

    json!({
        "lan_ip": g.effective_lan_ip().to_string(),
        "production_host": g.core.production_host,
        "luci_port": g.ports.luci_http,
        "geek_ui_port": g.ports.geek_ui,
        "gw_role": gw_role,
        "live_primary_ip": live_pri,
        "mesh_role": identity_pub.get("mesh_role").and_then(|v| v.as_str()).unwrap_or("alone"),
        "mesh_reason": identity_pub.get("mesh_reason").and_then(|v| v.as_str()).unwrap_or(""),
        "cap_detected": identity_pub.get("cap_detected").and_then(|v| v.as_bool()).unwrap_or(false),
        "join_gate": identity_pub.get("join_gate").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn build_bootstrap_state(
    cfg: &Arc<RwLock<NativeConfig>>,
    role_state: &Arc<HubRoleState>,
    store: &Arc<HubStore>,
    link_hub: &Arc<UniHomeLinkHub>,
    ble_stats: &Arc<BleStats>,
    ha_stats: &Arc<HaMqttStats>,
    geek_state: &Arc<GeekUiState>,
) -> Value {
    let id = build_public_state(cfg);
    let hub_lan = build_hub_lan_state(cfg, role_state, &id);
    json!({
        "ok": true,
        "identity": id,
        "state": id,
        "ble": build_ble_gateway_state(cfg, role_state, ble_stats),
        "ha": build_ha_bridge_state(cfg, ha_stats),
        "link": build_unihome_link_state(cfg, link_hub),
        "offline": build_offline_keys_state(cfg, store, geek_state),
        "hub_lan": hub_lan,
    })
}

/// Dispatch LuCI API routes (`/cgi-bin/luci/...` & `/api/...`). Returns `Some(Response)` when handled.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_luci_route(
    method: &hyper::Method,
    api: &str,
    tok: &str,
    via_luci: bool,
    peer: SocketAddr,
    headers: &HeaderMap,
    raw_body: &[u8],
    listen_port: u16,
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    role_state: &Arc<HubRoleState>,
    store: &Arc<HubStore>,
    link_hub: &Arc<UniHomeLinkHub>,
    ble_stats: &Arc<BleStats>,
    ha_stats: &Arc<HaMqttStats>,
    geek_state: &Arc<GeekUiState>,
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    qr_store: &Arc<OfflineQrStore>,
    throttle: &Arc<tokio::sync::Mutex<LoginThrottle>>,
    stoks: &Arc<tokio::sync::Mutex<StokStore>>,
) -> Option<Response<Full<Bytes>>> {
    if method == hyper::Method::GET {
        match api {
            "" | "web" | "web/home" => return Some(html_resp_bytes(StatusCode::OK, HOME_HTML.as_bytes())),
            "api/bootstrap" if !via_luci => {
                let (c, r, s, l, b, h, g) = (
                    Arc::clone(cfg),
                    Arc::clone(role_state),
                    Arc::clone(store),
                    Arc::clone(link_hub),
                    Arc::clone(ble_stats),
                    Arc::clone(ha_stats),
                    Arc::clone(geek_state),
                );
                let body = tokio::task::spawn_blocking(move || {
                    build_bootstrap_state(&c, &r, &s, &l, &b, &h, &g)
                })
                .await
                .unwrap_or_else(|_| json!({"ok": false}));
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            "api/state" if !via_luci => {
                let c = Arc::clone(cfg);
                let body = tokio::task::spawn_blocking(move || build_public_state(&c))
                    .await
                    .unwrap_or_default();
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            "api/ble-gateway" if !via_luci => {
                let (c, r, b) = (Arc::clone(cfg), Arc::clone(role_state), Arc::clone(ble_stats));
                let body = tokio::task::spawn_blocking(move || build_ble_gateway_state(&c, &r, &b))
                    .await
                    .unwrap_or_default();
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            "api/ha-bridge" if !via_luci => {
                let (c, h) = (Arc::clone(cfg), Arc::clone(ha_stats));
                let body = tokio::task::spawn_blocking(move || build_ha_bridge_state(&c, &h))
                    .await
                    .unwrap_or_default();
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            "api/unihome-link" if !via_luci => {
                let (c, l) = (Arc::clone(cfg), Arc::clone(link_hub));
                let body = tokio::task::spawn_blocking(move || build_unihome_link_state(&c, &l))
                    .await
                    .unwrap_or_default();
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            "api/offline-keys" if !via_luci => {
                let (c, s, g) = (Arc::clone(cfg), Arc::clone(store), Arc::clone(geek_state));
                let body = tokio::task::spawn_blocking(move || build_offline_keys_state(&c, &s, &g))
                    .await
                    .unwrap_or_default();
                return Some(json_resp_val(StatusCode::OK, &body));
            }
            _ => return None,
        }
    }

    if method != hyper::Method::POST {
        return None;
    }

    if api == "api/xqsystem/login" {
        if !is_verified_ingress(peer, headers) && peer.ip().to_canonical().is_loopback() && !csrf_ok(headers, listen_port) {
            let msg = "cross-origin request rejected";
            return Some(json_resp_val(
                StatusCode::FORBIDDEN,
                &json!({"code": 403, "error": msg, "msg": msg}),
            ));
        }
        let Ok(body) = parse_json_or_form(headers, raw_body) else {
            return Some(json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "msg": "invalid body"}),
            ));
        };
        let user = opt_str(&body, "username");
        let user_eff = if user.is_empty() { "admin" } else { user.as_str() };
        let nonce = opt_str(&body, "nonce");
        let given = opt_str(&body, "password");
        let admin_pw = cfg
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .identity
            .admin_password
            .clone();

        let peer_ip = peer.ip();
        let mut thr = throttle.lock().await;
        if thr.check(peer_ip) {
            return Some(json_resp_val(
                StatusCode::OK,
                &json!({"code": 401, "msg": "Too many failed logins; please wait"}),
            ));
        }
        if user_eff != "admin" || !verify_xq_password(&nonce, &given, &admin_pw) {
            thr.record_fail(peer_ip);
            return Some(json_resp_val(
                StatusCode::OK,
                &json!({"code": 401, "msg": "Invalid login"}),
            ));
        }
        thr.reset(peer_ip);
        drop(thr);
        let new_tok = stoks.lock().await.issue();
        let url = format!("/cgi-bin/luci/;stok={new_tok}/web/home");
        return Some(json_resp_val(
            StatusCode::OK,
            &json!({"code": 0, "token": new_tok, "url": url}),
        ));
    }

    if !matches!(
        api,
        "identity"
            | "api/save"
            | "api/mesh-reset"
            | "api/ble-gateway"
            | "api/ha-bridge"
            | "api/ha-mesh-cmd"
            | "api/unihome-link"
            | "api/offline-keys"
            | "api/geek-passcode"
            | "api/offline-ota"
            | "api/offline-qr"
    ) {
        return None;
    }
    if api != "identity" && via_luci {
        return None;
    }

    if let Some(denied) = deny_identity_write(peer, tok, headers, listen_port, stoks).await {
        return Some(denied);
    }

    let body = match parse_json_or_form(headers, raw_body) {
        Ok(b) => b,
        Err(msg) => {
            return Some(json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": msg, "msg": msg}),
            ));
        }
    };

    match api {
        "api/save" | "identity" => {
            Some(handle_save_identity(cfg, config_path, supervisor, &body).await)
        }
        "api/mesh-reset" => Some(handle_mesh_reset(cfg).await),
        "api/ble-gateway" => {
            Some(handle_save_ble_gateway(cfg, config_path, supervisor, role_state, ble_stats, &body).await)
        }
        "api/ha-bridge" => Some(handle_save_ha_bridge(cfg, config_path, supervisor, ha_stats, &body).await),
        "api/ha-mesh-cmd" => Some(handle_ha_mesh_cmd(mesh_cmd_bus, &body).await),
        "api/unihome-link" => {
            Some(handle_save_unihome_link(cfg, config_path, supervisor, link_hub, &body).await)
        }
        "api/offline-keys" => Some(
            handle_save_offline_keys(
                cfg,
                config_path,
                supervisor,
                store,
                link_hub,
                role_state,
                ble_stats,
                geek_state,
                &body,
            )
            .await,
        ),
        "api/geek-passcode" => Some(handle_geek_passcode(cfg, role_state, geek_state).await),
        "api/offline-ota" => Some(json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "原生单文件版本请直接通过 GitHub Release 二进制更新，无需本地容器固件包"}),
        )),
        "api/offline-qr" => {
            let action = opt_str(&body, "action");
            let region = opt_str(&body, "region");
            let session_id = opt_str(&body, "session_id");
            let offline = cfg.read().unwrap_or_else(|e| e.into_inner()).offline_barrier();
            let res = qr_store
                .handle_api(&action, &region, &session_id, store, link_hub, role_state, ble_stats, offline)
                .await;
            if res.get("status").and_then(|s| s.as_str()) == Some("synced") {
                supervisor.restart("ble_gateway").await;
            }
            let status = if res.get("code").and_then(|c| c.as_i64()) == Some(0) {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            Some(json_resp_val(status, &res))
        }
        _ => None,
    }
}

fn valid_did(did: &str) -> bool {
    !did.is_empty() && did.len() <= 20 && did.bytes().all(|b| b.is_ascii_digit())
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

async fn handle_save_identity(
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let did = opt_str(body, "did");
    let mac = opt_str(body, "mac");
    let model = opt_str(body, "model");
    let vendor = opt_str(body, "vendor");
    let source_host = opt_str(body, "source_host");
    let bound = opt_bool(body, "bound", false);
    let miot_key = opt_str(body, "miot_key");
    let token = opt_str(body, "token");
    let luci_pw = opt_str(body, "luci_password");

    if !did.is_empty() && !valid_did(&did) {
        return json_resp_val(
            StatusCode::FORBIDDEN,
            &json!({"code": 403, "error": "invalid did: expected decimal digits"}),
        );
    }
    if !mac.is_empty() && !valid_mac(&mac) {
        return json_resp_val(
            StatusCode::FORBIDDEN,
            &json!({"code": 403, "error": "invalid mac: expected aa:bb:cc:dd:ee:ff"}),
        );
    }

    let (id_dir, prod_did) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.identity_dir.clone(), g.core.production_did.clone())
    };
    if !did.is_empty() && (did == "100000001" || (!prod_did.is_empty() && did == prod_did)) {
        return json_resp_val(
            StatusCode::FORBIDDEN,
            &json!({"code": 403, "error": "refusing production DID on standby node"}),
        );
    }

    let body_c = body.clone();
    let (did_c, mac_c, model_c, miot_c, tok_c, pw_c) = (
        did.clone(),
        mac.clone(),
        model.clone(),
        miot_key.clone(),
        token.clone(),
        luci_pw.clone(),
    );
    let io_res: Result<(), (StatusCode, Value)> = tokio::task::spawn_blocking(move || {
        let cur = id_dir.join("current");
        let mut dinfo = read_json_object(&cur.join("dinfo.json"));
        if body_c.contains_key("did") {
            dinfo.insert("did".into(), Value::String(did_c));
        }
        if body_c.contains_key("mac") {
            dinfo.insert("mac".into(), Value::String(mac_c));
        }
        if !model_c.is_empty() {
            dinfo.insert("model".into(), Value::String(model_c));
        }
        if !vendor.is_empty() {
            dinfo.insert("vendor".into(), Value::String(vendor));
        }
        if body_c.contains_key("source_host") {
            dinfo.insert("source_host".into(), Value::String(source_host));
        }
        if body_c.contains_key("bound") {
            dinfo.insert("bound".into(), Value::Bool(bound));
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(dinfo)) {
            if let Err(e) = atomic_write_bytes(&cur.join("dinfo.json"), &bytes, 0o644) {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": 503, "error": format!("write dinfo failed: {e}")}),
                ));
            }
        }
        if !miot_c.is_empty() || !tok_c.is_empty() {
            let mut secrets = read_json_object(&cur.join("secrets.json"));
            if !miot_c.is_empty() {
                secrets.insert("miot_key".into(), Value::String(miot_c));
            }
            if !tok_c.is_empty() {
                secrets.insert("token".into(), Value::String(tok_c));
            }
            if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(secrets)) {
                if let Err(e) = atomic_write_bytes(&cur.join("secrets.json"), &bytes, 0o600) {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"code": 503, "error": format!("write secrets failed: {e}")}),
                    ));
                }
            }
        }
        if !pw_c.is_empty() {
            if let Err(e) = atomic_write_bytes(&cur.join("luci_password"), format!("{pw_c}\n").as_bytes(), 0o600) {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": 503, "error": format!("write luci_password failed: {e}")}),
                ));
            }
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|e| Err((StatusCode::INTERNAL_SERVER_ERROR, json!({"code": 500, "error": e.to_string()}))));
    if let Err((code, val)) = io_res {
        return json_resp_val(code, &val);
    }

    let (identity_changed, snap_cfg) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let before = g.identity.clone();
        if body.contains_key("did") {
            g.identity.did = did;
        }
        if body.contains_key("mac") {
            g.identity.mac = mac;
        }
        if !model.is_empty() {
            g.identity.model = model;
        }
        if !miot_key.is_empty() {
            g.identity.miot_key = miot_key;
        }
        if !token.is_empty() {
            g.identity.token = token;
        }
        if !luci_pw.is_empty() {
            g.identity.admin_password = luci_pw;
        }
        let changed = g.identity.did != before.did
            || g.identity.mac != before.mac
            || g.identity.model != before.model
            || g.identity.miot_key != before.miot_key
            || g.identity.token != before.token;
        (changed, g.clone())
    };
    let cp = config_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await;
    if identity_changed {
        for m in ["cloud_ot", "mdns_discovery", "secondary", "primary_failover"] {
            supervisor.restart(m).await;
        }
    }

    let cfg_c = Arc::clone(cfg);
    let state = tokio::task::spawn_blocking(move || build_public_state(&cfg_c))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

async fn handle_mesh_reset(cfg: &Arc<RwLock<NativeConfig>>) -> Response<Full<Bytes>> {
    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
    let payload = json!({
        "role": "alone",
        "reason": "reset",
        "cap_detected": false,
        "cap_address": "",
        "join_gate": false,
    });
    let bytes = serde_json::to_vec_pretty(&payload).unwrap_or_default();
    let wr = tokio::task::spawn_blocking(move || {
        atomic_write_bytes(&data_dir.join("local/mesh_role.json"), &bytes, 0o644)
    })
    .await;
    match wr {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": format!("mesh reset failed: {e}")}),
            );
        }
        Err(e) => {
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": format!("mesh reset failed: {e}")}),
            );
        }
    }
    let cfg_c = Arc::clone(cfg);
    let state = tokio::task::spawn_blocking(move || build_public_state(&cfg_c))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

fn ble_features_fp(f: &crate::config::FeatureFlags) -> u64 {
    crate::ble::features_bitmask(f)
}

async fn handle_save_ble_gateway(
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    role_state: &Arc<HubRoleState>,
    ble_stats: &Arc<BleStats>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let enabled = opt_bool(body, "enabled", true);
    let gw_mode = opt_str(body, "gateway_mode");
    let gw_mode = if gw_mode.is_empty() { "auto".to_string() } else { gw_mode };
    if !matches!(gw_mode.as_str(), "auto" | "central_slave" | "parallel") {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid gateway_mode"}),
        );
    }
    let local_ble = opt_bool(body, "local_ble_enabled", true);
    let esp_en = opt_bool(body, "esphome_enabled", true);
    let rssi_min = opt_i64(body, "rssi_min", -95);
    let keepalive_s = opt_i64(body, "keepalive_s", 60);
    let offline_s = opt_i64(body, "offline_s", 7200);
    let mesh_enabled = opt_bool(body, "mesh_enabled", false);
    let mesh_prov_enabled = opt_bool(body, "mesh_prov_enabled", false);
    let mesh_rssi = opt_i64(body, "mesh_proxy_rssi_min", -85);
    let mesh_reconn = opt_i64(body, "mesh_reconnect_s", 30);
    let mesh_filter = opt_str(body, "mesh_proxy_filter");
    let esp_text = opt_str(body, "esphome_proxies_text");

    if !(-120..=-30).contains(&rssi_min)
        || !(30..=600).contains(&keepalive_s)
        || !(300..=7200).contains(&offline_s)
        || !(-110..=-30).contains(&mesh_rssi)
        || !(10..=300).contains(&mesh_reconn)
    {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "BLE numeric parameter out of allowed range"}),
        );
    }

    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
    let ble_path = data_dir.join("local/ble-gateway.json");
    let gw_mode_c = gw_mode.clone();
    let esp_text_c = esp_text.clone();
    let node_addrs = tokio::task::spawn_blocking(move || -> Result<Vec<String>, Box<Response<Full<Bytes>>>> {
        let mut stored = read_json_object(&ble_path);

        let mut old_psks: HashMap<String, String> = HashMap::new();
        if let Some(arr) = stored.get("esphome_proxies").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    let h = opt_str(obj, "host");
                    let p = opt_i64(obj, "port", 6053);
                    let k = opt_str(obj, "psk");
                    if !h.is_empty() && !k.is_empty() {
                        old_psks.insert(format!("{h}:{p}"), k);
                    }
                }
            }
        }

        let mut proxy_objs = Vec::new();
        let mut node_addrs = Vec::new();
        for line in esp_text_c.lines().take(16) {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let mut parts = l.splitn(3, ',');
            let hp = parts.next().unwrap_or("").trim();
            let psk_in = parts.next().unwrap_or("").trim();
            let name = parts.next().unwrap_or("").trim();
            let (host, port) = if let Some((h, ps)) = hp.rsplit_once(':') {
                let Ok(p) = ps.trim().parse::<i64>() else {
                    return Err(Box::new(json_resp_val(
                        StatusCode::BAD_REQUEST,
                        &json!({"code": 400, "error": "invalid ESPHome proxy port"}),
                    )));
                };
                if !(1..=65535).contains(&p) {
                    return Err(Box::new(json_resp_val(
                        StatusCode::BAD_REQUEST,
                        &json!({"code": 400, "error": "ESPHome proxy port must be in 1..=65535"}),
                    )));
                }
                (h.trim().to_string(), p)
            } else {
                (hp.to_string(), 6053)
            };
            if host.is_empty() {
                continue;
            }
            let key = format!("{host}:{port}");
            let psk = if psk_in == "***" {
                old_psks.get(&key).cloned().unwrap_or_default()
            } else {
                psk_in.to_string()
            };
            node_addrs.push(key);
            proxy_objs.push(json!({"host": host, "port": port, "psk": psk, "name": name}));
        }

        stored.insert("enabled".into(), Value::Bool(enabled));
        stored.insert("gateway_mode".into(), Value::String(gw_mode_c));
        stored.insert("local_ble_enabled".into(), Value::Bool(local_ble));
        stored.insert("esphome_enabled".into(), Value::Bool(esp_en));
        stored.insert("esphome_proxies".into(), Value::Array(proxy_objs));
        stored.insert("rssi_min".into(), Value::Number(rssi_min.into()));
        stored.insert("keepalive_s".into(), Value::Number(keepalive_s.into()));
        stored.insert("offline_s".into(), Value::Number(offline_s.into()));
        stored.insert("mesh_enabled".into(), Value::Bool(mesh_enabled));
        stored.insert("mesh_prov_enabled".into(), Value::Bool(mesh_prov_enabled));
        stored.insert("mesh_proxy_rssi_min".into(), Value::Number(mesh_rssi.into()));
        stored.insert("mesh_reconnect_s".into(), Value::Number(mesh_reconn.into()));
        stored.insert("mesh_proxy_filter".into(), Value::String(mesh_filter));

        if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(stored)) {
            if let Err(e) = atomic_write_bytes(&ble_path, &bytes, 0o600) {
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": format!("write ble-gateway.json failed: {e}")}),
                )));
            }
        }
        Ok(node_addrs)
    })
    .await;
    let node_addrs = match node_addrs {
        Ok(Ok(v)) => v,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": e.to_string()}),
            );
        }
    };

    let (old_fp, old_any, flags, snap_cfg) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let old_fp = ble_features_fp(&g.features);
        let old_any = g.features.ble_gateway
            || g.features.ble_mesh
            || g.features.esphome_proxies
            || g.features.host_ble;
        g.features.ble_gateway = enabled;
        g.features.host_ble = local_ble;
        g.features.esphome_proxies = esp_en;
        g.features.ble_mesh = mesh_enabled;
        g.ble.mode = gw_mode;
        g.ble.rssi_threshold = rssi_min as i32;
        g.ble.offline_timeout_secs = offline_s as u64;
        g.ble.esphome_nodes = node_addrs;
        (old_fp, old_any, g.features.clone(), g.clone())
    };
    let cp = config_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await;
    supervisor.reconcile(&flags).await;
    let new_any = flags.ble_gateway || flags.ble_mesh || flags.esphome_proxies || flags.host_ble;
    if old_any && new_any && ble_features_fp(&flags) == old_fp {
        supervisor.restart("ble_gateway").await;
    }
    ble_stats.notify_cfg_changed();
    let (c, r, b) = (Arc::clone(cfg), Arc::clone(role_state), Arc::clone(ble_stats));
    let state = tokio::task::spawn_blocking(move || build_ble_gateway_state(&c, &r, &b))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

async fn handle_save_ha_bridge(
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    ha_stats: &Arc<HaMqttStats>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let enabled = opt_bool(body, "enabled", false);
    let host = opt_str(body, "host");
    let port = opt_i64(body, "port", 1883);
    let username = opt_str(body, "username");
    let password_in = opt_str(body, "password");
    let tls = opt_bool(body, "tls", false);
    let disc = opt_str(body, "discovery_prefix");
    let disc = if disc.is_empty() { "homeassistant".to_string() } else { disc };
    let topic = opt_str(body, "topic_prefix");
    let topic = if topic.is_empty() { "xiaomihub".to_string() } else { topic };

    if enabled && host.is_empty() {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "MQTT Broker host is required"}),
        );
    }
    if !(1..=65535).contains(&port) {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid MQTT port"}),
        );
    }

    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
    let ha_path = data_dir.join("local/ha-bridge.json");
    let (host_c, username_c, disc_c) = (host.clone(), username.clone(), disc.clone());
    let pw_res = tokio::task::spawn_blocking(move || -> Result<String, Box<Response<Full<Bytes>>>> {
        let mut stored = read_json_object(&ha_path);
        let password = if !password_in.is_empty() {
            password_in
        } else {
            opt_str(&stored, "password")
        };

        stored.insert("enabled".into(), Value::Bool(enabled));
        stored.insert("host".into(), Value::String(host_c));
        stored.insert("port".into(), Value::Number(port.into()));
        stored.insert("username".into(), Value::String(username_c));
        stored.insert("password".into(), Value::String(password.clone()));
        stored.insert("tls".into(), Value::Bool(tls));
        stored.insert("discovery_prefix".into(), Value::String(disc_c));
        stored.insert("topic_prefix".into(), Value::String(topic));

        if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(stored)) {
            if let Err(e) = atomic_write_bytes(&ha_path, &bytes, 0o600) {
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": format!("write ha-bridge.json failed: {e}")}),
                )));
            }
        }
        Ok(password)
    })
    .await;
    let password = match pw_res {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": e.to_string()}),
            );
        }
    };

    let (was_enabled, flags, snap_cfg) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let was_enabled = g.features.ha_mqtt;
        g.features.ha_mqtt = enabled;
        if !host.is_empty() {
            g.ha_mqtt.broker_host = host;
        }
        g.ha_mqtt.broker_port = port as u16;
        g.ha_mqtt.username = username;
        if !password.is_empty() {
            g.ha_mqtt.password = password;
        }
        g.ha_mqtt.discovery_prefix = disc;
        (was_enabled, g.features.clone(), g.clone())
    };
    let cp = config_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await;
    supervisor.reconcile(&flags).await;
    if was_enabled && enabled {
        supervisor.restart("ha_mqtt").await;
    }
    let (c, h) = (Arc::clone(cfg), Arc::clone(ha_stats));
    let state = tokio::task::spawn_blocking(move || build_ha_bridge_state(&c, &h))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

async fn handle_ha_mesh_cmd(
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let did = opt_str(body, "did");
    if did.is_empty() {
        return json_resp_val(StatusCode::BAD_REQUEST, &json!({"code": 400, "error": "did required"}));
    }
    let siid = opt_i64(body, "siid", 2).clamp(1, 255) as u8;
    let op = if body.contains_key("aiid") {
        let aiid = opt_i64(body, "aiid", 1).clamp(1, 255) as u8;
        let ins = body.get("in").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        MeshOp::Action { did, siid, aiid, in_params: ins }
    } else if let Some(val) = body.get("value") {
        let piid = opt_i64(body, "piid", 1).clamp(1, 255) as u8;
        MeshOp::Set { did, siid, piid, value: val.clone(), ack: true }
    } else if let Some(on_v) = body.get("on") {
        let on_b = on_v.as_bool().unwrap_or(false);
        MeshOp::Set { did, siid, piid: 1, value: Value::Bool(on_b), ack: true }
    } else {
        let piid = opt_i64(body, "piid", 1).clamp(1, 255) as u8;
        MeshOp::Get { did, siid, piid }
    };
    match mesh_cmd_bus.dispatch(op).await {
        Ok(()) => json_resp_val(StatusCode::OK, &json!({"code": 0, "ok": true})),
        Err(e) => json_resp_val(StatusCode::SERVICE_UNAVAILABLE, &json!({"code": 503, "error": e.to_string()})),
    }
}

async fn handle_save_unihome_link(
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    link_hub: &Arc<UniHomeLinkHub>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let enabled = opt_bool(body, "enabled", true);
    let host = {
        let h = opt_str(body, "host");
        if h.is_empty() { "0.0.0.0".to_string() } else { h }
    };
    let tcp_port = opt_i64(body, "tcp_port", 18089);
    let sock = opt_str(body, "socket_path");
    let key_in = opt_str(body, "key");
    let clear_key = opt_bool(body, "clear_key", false);
    let req_unix = opt_bool(body, "require_auth_on_unix", false);

    if !(0..=65535).contains(&tcp_port) || sock.len() > 103 || host.parse::<std::net::IpAddr>().is_err() {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid host, tcp_port, or socket_path"}),
        );
    }

    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
    let link_path = data_dir.join("local/unihome-link.json");
    let host_c = host.clone();
    let sock_c = sock.clone();
    let key_res = tokio::task::spawn_blocking(move || -> Result<String, Box<Response<Full<Bytes>>>> {
        let mut stored = read_json_object(&link_path);
        let key = if clear_key {
            String::new()
        } else if !key_in.is_empty() {
            key_in
        } else {
            opt_str(&stored, "key")
        };

        stored.insert("enabled".into(), Value::Bool(enabled));
        stored.insert("host".into(), Value::String(host_c));
        stored.insert("tcp_port".into(), Value::Number(tcp_port.into()));
        stored.insert("socket_path".into(), Value::String(sock_c));
        stored.insert("key".into(), Value::String(key.clone()));
        stored.insert("require_auth_on_unix".into(), Value::Bool(req_unix));
        if !stored.contains_key("server_name") {
            stored.insert("server_name".into(), Value::String("xiaomihub".into()));
        }

        if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(stored)) {
            if let Err(e) = atomic_write_bytes(&link_path, &bytes, 0o600) {
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": format!("write unihome-link.json failed: {e}")}),
                )));
            }
        }
        Ok(key)
    })
    .await;
    let key = match key_res {
        Ok(Ok(k)) => k,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": e.to_string()}),
            );
        }
    };

    let (was_enabled, flags, snap_cfg) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let was_enabled = g.features.unihome_link;
        g.features.unihome_link = enabled;
        g.ports.unihome_link_tcp = tcp_port as u16;
        g.ports.unihome_link_sock = PathBuf::from(sock);
        g.unihome_link.host = host;
        g.unihome_link.key = key;
        g.unihome_link.require_auth_on_unix = req_unix;
        (was_enabled, g.features.clone(), g.clone())
    };
    let cp = config_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await;
    supervisor.reconcile(&flags).await;
    if was_enabled && enabled {
        supervisor.restart("unihome_link").await;
    }
    let (c, l) = (Arc::clone(cfg), Arc::clone(link_hub));
    let state = tokio::task::spawn_blocking(move || build_unihome_link_state(&c, &l))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

#[allow(clippy::too_many_arguments)]
async fn handle_save_offline_keys(
    cfg: &Arc<RwLock<NativeConfig>>,
    config_path: &Path,
    supervisor: &Arc<Supervisor>,
    store: &Arc<HubStore>,
    link_hub: &Arc<UniHomeLinkHub>,
    role_state: &Arc<HubRoleState>,
    ble_stats: &Arc<BleStats>,
    geek_state: &Arc<GeekUiState>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
    let body_c = body.clone();
    let st_c = Arc::clone(store);
    let lh_c = Arc::clone(link_hub);
    let rs_c = Arc::clone(role_state);
    let bs_c = Arc::clone(ble_stats);
    let io_res = tokio::task::spawn_blocking(move || -> Result<bool, Box<Response<Full<Bytes>>>> {
        let ble_path = data_dir.join("local/ble-gateway.json");
        let mut stored = read_json_object(&ble_path);
        for k in ["offline_mode", "offline_standalone_primary", "geek_auto_login"] {
            if body_c.contains_key(k) {
                stored.insert(k.into(), Value::Bool(opt_bool(&body_c, k, false)));
            }
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(stored)) {
            let _ = atomic_write_bytes(&ble_path, &bytes, 0o600);
        }

        let mut keys_mutated = false;
        if opt_bool(&body_c, "clear_keys", false) {
            let empty = OfflineKeys::default();
            let _ = st_c.save_offline_keys(&empty);
            bs_c.authed_devices.store(0, Ordering::Relaxed);
            bs_c.mesh_dev_count.store(0, Ordering::Relaxed);
            bs_c.mesh_keys_ready.store(false, Ordering::Relaxed);
            keys_mutated = true;
        } else {
            let net = opt_str(&body_c, "net_key");
            let app = opt_str(&body_c, "app_key");
            let imp = opt_str(&body_c, "import_json");
            if !net.is_empty() || !app.is_empty() || !imp.is_empty() {
                let mut okeys = st_c.load_offline_keys().unwrap_or_default();
                if !net.is_empty() {
                    okeys.mesh_netkey = net;
                }
                if !app.is_empty() {
                    okeys.mesh_appkey = app;
                }
                if !imp.is_empty() {
                    if let Ok(parsed) = serde_json::from_str::<OfflineKeys>(&imp) {
                        if !parsed.ble_devices.is_empty() {
                            okeys.ble_devices = parsed.ble_devices;
                        }
                        if !parsed.legacy_devices.is_empty() {
                            okeys.legacy_devices = parsed.legacy_devices;
                        }
                        if !parsed.ble_prods.is_empty() {
                            okeys.ble_prods = parsed.ble_prods;
                        }
                        if !parsed.catalog.is_empty() {
                            okeys.catalog.extend(parsed.catalog);
                        }
                        if !parsed.mesh_ctl.is_empty() {
                            for (k, v) in parsed.mesh_ctl {
                                okeys.mesh_ctl.insert(k, v);
                            }
                        }
                        if !parsed.mesh_devices.is_empty() {
                            okeys.mesh_devices = parsed.mesh_devices;
                        }
                        if !parsed.mesh_rules.is_empty() {
                            okeys.mesh_rules = parsed.mesh_rules;
                        }
                        if !parsed.mesh_netkey.is_empty() {
                            okeys.mesh_netkey = parsed.mesh_netkey;
                        }
                        if !parsed.mesh_appkey.is_empty() {
                            okeys.mesh_appkey = parsed.mesh_appkey;
                        }
                        if parsed.mesh_iv_index > okeys.mesh_iv_index {
                            okeys.mesh_iv_index = parsed.mesh_iv_index;
                        }
                    } else {
                        return Err(Box::new(json_resp_val(
                            StatusCode::BAD_REQUEST,
                            &json!({"code": 400, "error": "invalid import_json: expected JSON matching OfflineKeys schema"}),
                        )));
                    }
                }
                if let Err(e) = st_c.save_offline_keys(&okeys) {
                    return Err(Box::new(json_resp_val(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"code": 503, "error": format!("save offline keys failed: {e}")}),
                    )));
                }
                lh_c.seed_from_store(&st_c, &rs_c);
                bs_c.authed_devices
                    .store(okeys.all_ble_devices().count(), Ordering::Relaxed);
                bs_c.mesh_dev_count
                    .store(okeys.mesh_devices.len(), Ordering::Relaxed);
                bs_c.mesh_keys_ready.store(
                    !okeys.mesh_netkey.is_empty() && !okeys.mesh_appkey.is_empty(),
                    Ordering::Relaxed,
                );
                keys_mutated = true;
            }
        }
        Ok(keys_mutated)
    })
    .await;
    let keys_mutated = match io_res {
        Ok(Ok(m)) => m,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": e.to_string()}),
            );
        }
    };

    let (offline_changed, old_cloud_ot, flags, snap_cfg) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let old_offline = g.core.offline_floor;
        let old_cloud_ot = g.features.cloud_ot;
        if body.contains_key("offline_mode") {
            let om = opt_bool(body, "offline_mode", false);
            g.core.offline_floor = om;
            g.features.cloud_ot = !om;
        }
        (g.core.offline_floor != old_offline, old_cloud_ot, g.features.clone(), g.clone())
    };
    let cp = config_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await;
    supervisor.reconcile(&flags).await;
    if offline_changed {
        for m in ["secondary", "mdns_discovery", "ha_mqtt"] {
            supervisor.restart(m).await;
        }
        if old_cloud_ot && flags.cloud_ot {
            supervisor.restart("cloud_ot").await;
        }
    }
    if keys_mutated {
        supervisor.restart("ble_gateway").await;
    }
    let (c, s, g) = (Arc::clone(cfg), Arc::clone(store), Arc::clone(geek_state));
    let state = tokio::task::spawn_blocking(move || build_offline_keys_state(&c, &s, &g))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}

async fn handle_geek_passcode(
    cfg: &Arc<RwLock<NativeConfig>>,
    role_state: &Arc<HubRoleState>,
    geek_state: &Arc<GeekUiState>,
) -> Response<Full<Bytes>> {
    let (c, r, gs) = (Arc::clone(cfg), Arc::clone(role_state), Arc::clone(geek_state));
    let res = tokio::task::spawn_blocking(move || {
        let g = c.read().unwrap_or_else(|e| e.into_inner());
        let ble_obj = read_json_object(&g.core.data_dir.join("local/ble-gateway.json"));
        let auto_login = opt_bool(&ble_obj, "geek_auto_login", false);
        if r.get() == ROLE_PRIMARY || auto_login {
            let url = format!("http://{}:{}/", g.effective_lan_ip(), g.ports.geek_ui);
            let handoff = gs.issue_handoff();
            let handoff_url = format!("{url}?xh_handoff={handoff}");
            (
                StatusCode::OK,
                json!({"code": 0, "passcode": gs.passcode(), "url": url, "handoff_url": handoff_url}),
            )
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"code": 503, "error": "当前为备中枢模式，极客版连接码仅在主中枢或启用免码时可用"}),
            )
        }
    })
    .await;
    match res {
        Ok((code, val)) => json_resp_val(code, &val),
        Err(e) => json_resp_val(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"code": 500, "error": e.to_string()}),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn offline_keys_preserves_metadata_and_offline_qr_honors_floor() {
        let root = std::env::temp_dir().join(format!("xh_luci_w2c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cfg_path = root.join("config.toml");

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.core.offline_floor = true;
        cfg.features = crate::config::FeatureFlags::minimal();
        cfg.features.unihome_link = true;
        cfg.save_atomic(&cfg_path).unwrap();

        let cfg_rw = Arc::new(RwLock::new(cfg.clone()));
        let store = Arc::new(HubStore::open(&root).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let ble_stats = BleStats::new();
        let ha_stats = HaMqttStats::new();
        let geek_state = GeekUiState::new(&root);
        let mesh_bus = MeshCommandBus::new();
        let qr_store = OfflineQrStore::new();
        let throttle = Arc::new(tokio::sync::Mutex::new(LoginThrottle::new()));
        let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
        let sup = Arc::new(Supervisor::new(CancellationToken::new()));
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let starts_c = Arc::clone(&starts);
        sup.register("unihome_link", |f| f.unihome_link, move |tok| {
            let s = Arc::clone(&starts_c);
            async move {
                s.fetch_add(1, Ordering::Relaxed);
                tok.cancelled().await;
                Ok(())
            }
        })
        .await;
        sup.reconcile(&cfg.features).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(starts.load(Ordering::Relaxed), 1);

        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        let hdrs = HeaderMap::new();

        // 1. POST /api/offline-qr must enforce cfg.core.offline_floor = true -> 403
        let qr_body = br#"{"action":"start","region":"cn"}"#;
        let qr_resp = dispatch_luci_route(
            &hyper::Method::POST,
            "api/offline-qr",
            "",
            false,
            peer,
            &hdrs,
            qr_body,
            18088,
            &cfg_rw,
            &cfg_path,
            &sup,
            &role,
            &store,
            &link_hub,
            &ble_stats,
            &ha_stats,
            &geek_state,
            &mesh_bus,
            &qr_store,
            &throttle,
            &stoks,
        )
        .await
        .unwrap();
        assert_eq!(qr_resp.status(), StatusCode::BAD_REQUEST);

        // 2. POST /api/offline-keys import_json preserves mesh_iv_index/catalog/mesh_ctl/mesh_rules/ble_prods & seeds link_hub
        let imp = serde_json::json!({
            "mesh_iv_index": 42,
            "ble_prods": [{"pdid": 2038}],
            "catalog": {"miaomiaoce.sensor_ht.t2": {"name": "TH"}},
            "mesh_ctl": {"k1": {"siid": 2}},
            "mesh_rules": [{"pdid": 3169}],
            "ble_devices": [{
                "did": "blt.3.imported",
                "mac": "11:22:33:44:55:66",
                "pdid": 2038,
                "name": "ImportedTH",
                "model": "miaomiaoce.sensor_ht.t2",
                "beaconkey": "00112233445566778899aabbccddeeff",
                "room": "Study",
                "spec_supported": true
            }]
        })
        .to_string();
        let save_keys_body = serde_json::json!({ "import_json": imp }).to_string();
        let sk_resp = dispatch_luci_route(
            &hyper::Method::POST,
            "api/offline-keys",
            "",
            false,
            peer,
            &hdrs,
            save_keys_body.as_bytes(),
            18088,
            &cfg_rw,
            &cfg_path,
            &sup,
            &role,
            &store,
            &link_hub,
            &ble_stats,
            &ha_stats,
            &geek_state,
            &mesh_bus,
            &qr_store,
            &throttle,
            &stoks,
        )
        .await
        .unwrap();
        assert_eq!(sk_resp.status(), StatusCode::OK);
        let saved = store.load_offline_keys().unwrap();
        assert_eq!(saved.mesh_iv_index, 42);
        assert_eq!(saved.ble_prods.len(), 1);
        assert!(saved.catalog.contains_key("miaomiaoce.sensor_ht.t2"));
        assert!(saved.mesh_ctl.contains_key("k1"));
        assert_eq!(saved.mesh_rules.len(), 1);
        assert_eq!(link_hub.device_count(), 1);

        // 3. In-place unihome_link edit with enabled=true remaining true triggers supervisor.restart("unihome_link")
        let link_edit = serde_json::json!({"enabled": true, "tcp_port": 18099, "socket_path": ""}).to_string();
        let le_resp = dispatch_luci_route(
            &hyper::Method::POST,
            "api/unihome-link",
            "",
            false,
            peer,
            &hdrs,
            link_edit.as_bytes(),
            18088,
            &cfg_rw,
            &cfg_path,
            &sup,
            &role,
            &store,
            &link_hub,
            &ble_stats,
            &ha_stats,
            &geek_state,
            &mesh_bus,
            &qr_store,
            &throttle,
            &stoks,
        )
        .await
        .unwrap();
        assert_eq!(le_resp.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(starts.load(Ordering::Relaxed), 2);

        // 4. esphome_proxies_text rejects out-of-range port (0 or >65535) with 400 Bad Request
        for bad_line in ["192.168.1.50:0", "192.168.1.50:70000", "192.168.1.50:abc"] {
            let bad_ble = serde_json::json!({
                "enabled": true,
                "esphome_enabled": true,
                "esphome_proxies_text": bad_line
            })
            .to_string();
            let bad_resp = dispatch_luci_route(
                &hyper::Method::POST,
                "api/ble-gateway",
                "",
                false,
                peer,
                &hdrs,
                bad_ble.as_bytes(),
                18088,
                &cfg_rw,
                &cfg_path,
                &sup,
                &role,
                &store,
                &link_hub,
                &ble_stats,
                &ha_stats,
                &geek_state,
                &mesh_bus,
                &qr_store,
                &throttle,
                &stoks,
            )
            .await
            .unwrap();
            assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        }

        sup.shutdown_all().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn lan09_csrf_enforced_even_with_valid_stok_on_loopback() {
        let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
        let tok = stoks.lock().await.issue();
        let loop_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444);

        let mut evil_hdrs = HeaderMap::new();
        evil_hdrs.insert(ORIGIN, hyper::header::HeaderValue::from_static("https://evil.example"));
        let res = deny_identity_write(loop_peer, &tok, &evil_hdrs, 18088, &stoks).await;
        assert_eq!(res.expect("must reject cross-origin even with valid stok").status(), StatusCode::FORBIDDEN);

        let mut same_hdrs = HeaderMap::new();
        same_hdrs.insert(ORIGIN, hyper::header::HeaderValue::from_static("http://127.0.0.1:18088"));
        assert!(deny_identity_write(loop_peer, &tok, &same_hdrs, 18088, &stoks).await.is_none());
    }

    #[tokio::test]
    async fn pkg01_verified_ingress_allowed_and_spoofed_lan_rejected() {
        let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
        let mut ingress_hdrs = HeaderMap::new();
        ingress_hdrs.insert(
            "x-ingress-path",
            hyper::header::HeaderValue::from_static("/api/hassio_ingress/abcDEF_123-xyz"),
        );

        let sup_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 30, 32, 2)), 51000);
        let loop_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51001);
        let lan_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51002);

        // Verified Supervisor peer & loopback allowed
        assert!(is_verified_ingress(sup_peer, &ingress_hdrs));
        assert!(deny_identity_write(sup_peer, "", &ingress_hdrs, 18088, &stoks).await.is_none());
        assert!(is_verified_ingress(loop_peer, &ingress_hdrs));
        assert!(deny_identity_write(loop_peer, "", &ingress_hdrs, 18088, &stoks).await.is_none());

        // Arbitrary LAN peer spoofing X-Ingress-Path must be rejected!
        assert!(!is_verified_ingress(lan_peer, &ingress_hdrs));
        let denied = deny_identity_write(lan_peer, "", &ingress_hdrs, 18088, &stoks)
            .await
            .expect("spoofed LAN ingress must be rejected");
        assert_eq!(denied.status(), StatusCode::OK);
        // Body carries code=401
        let body = http_body_util::BodyExt::collect(denied.into_body()).await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["code"], 401);

        // Traversal / malformed X-Ingress-Path rejected even from Supervisor IP
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(
            "x-ingress-path",
            hyper::header::HeaderValue::from_static("/api/hassio_ingress/../admin"),
        );
        assert!(!is_verified_ingress(sup_peer, &bad_hdrs));
    }
}
