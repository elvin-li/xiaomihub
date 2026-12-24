//! 1:1 LuCI `/identity` console backend parity (`xqsystem/login`, `;stok=` sessions,
//! `/api/bootstrap`, `/api/state`, `/api/save`, `/api/mesh-reset`, `/api/ble-gateway`,
//! `/api/ha-bridge`, `/api/unihome-link`, `/api/offline-keys`, `/api/geek-passcode`).
#![allow(unused_imports)]

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::ble::BleStats;
use crate::config::{atomic_write_bytes, NativeConfig};
use crate::integrations::geek_ui::GeekUiState;
use crate::integrations::ha_mqtt::HaMqttStats;
pub use crate::integrations::luci_auth::{
    csrf_ok, effective_stok, split_luci_path, verify_xq_password, StokStore, XQ_KEY,
};
pub(crate) use crate::integrations::luci_auth::{
    deny_identity_read, deny_identity_write, is_verified_ingress, percent_decode_utf8, verified_ingress_path,
};
use crate::integrations::offline_qr::OfflineQrStore;
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::integrations::LoginThrottle;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::{HubStore, OfflineKeys};
use crate::supervisor::Supervisor;
use crate::util::http_response;
pub use crate::util::json_resp as json_resp_val;
use http_body_util::Full;
use hyper::header::HeaderMap;
use hyper::{body::Bytes, Response, StatusCode};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

pub const MAX_LUCI_BODY: usize = 600 * 1024;
const MAX_FORM_PAIRS: usize = 128;
pub(crate) const MAX_OFFLINE_CATALOG: usize = 2000;
pub(crate) const MAX_OFFLINE_MESH_DEVICES: usize = 1024;
pub(crate) const MAX_OFFLINE_BLE_DEVICES: usize = 2048;
pub(crate) const MAX_OFFLINE_MESH_RULES: usize = 1024;

pub(crate) fn valid_clean_str(s: &str, max_len: usize) -> bool {
    s.len() <= max_len && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn valid_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn normalize_did(s: &str) -> &str {
    let trimmed = s.trim_start_matches('0');
    if trimmed.is_empty() { "0" } else { trimmed }
}

pub(super) fn format_host_port(host: &str, port: i64) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) fn parse_esphome_host_port(hp: &str) -> Result<(String, i64), &'static str> {
    if let Some(after) = hp.strip_prefix('[') {
        let (h, tail) = after.split_once(']').ok_or("invalid ESPHome IPv6 address")?;
        let host = h.trim();
        if host.is_empty() {
            return Err("invalid ESPHome IPv6 address");
        }
        if tail.is_empty() {
            return Ok((host.to_string(), 6053));
        }
        let ps = tail.strip_prefix(':').ok_or("invalid ESPHome proxy port")?;
        let p = ps.trim().parse::<i64>().map_err(|_| "invalid ESPHome proxy port")?;
        if !(1..=65535).contains(&p) {
            return Err("ESPHome proxy port must be in 1..=65535");
        }
        return Ok((host.to_string(), p));
    }
    if hp.parse::<std::net::IpAddr>().is_ok() {
        return Ok((hp.to_string(), 6053));
    }
    if let Some((h, ps)) = hp.rsplit_once(':') {
        let p = ps.trim().parse::<i64>().map_err(|_| "invalid ESPHome proxy port")?;
        if !(1..=65535).contains(&p) {
            return Err("ESPHome proxy port must be in 1..=65535");
        }
        Ok((h.trim().to_string(), p))
    } else {
        Ok((hp.to_string(), 6053))
    }
}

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
    if ctype == "application/json"
        || raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
    {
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
    let mut pair_count = 0usize;
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        pair_count += 1;
        if pair_count > MAX_FORM_PAIRS {
            return Err("too many form parameters".to_string());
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
    let has_key = !g.unihome_link.key.trim().is_empty() || !opt_str(&file_obj, "key").is_empty();
    let raw_host = {
        let h = opt_str(&file_obj, "host");
        if h.is_empty() { g.unihome_link.host.clone() } else { h }
    };
    let host = if !has_key && !raw_host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
        "127.0.0.1".to_string()
    } else {
        raw_host
    };
    let tcp_port = opt_i64(&file_obj, "tcp_port", g.ports.unihome_link_tcp as i64);
    let sock = g.ports.unihome_link_sock.to_string_lossy().into_owned();
    json!({
        "enabled": g.features.unihome_link,
        "host": host,
        "tcp_port": tcp_port,
        "socket_path": sock,
        "require_auth_on_unix": g.unihome_link.require_auth_on_unix,
        "has_key": has_key,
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
        "role_epoch": role_state.epoch(),
        "rss_kib": crate::integrations::read_rss_kib(),
        "cloud_connected": role_state.cloud_connected.load(Ordering::Relaxed),
        "secondary_connected": role_state.connected_to_primary.load(Ordering::Relaxed),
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

mod part_1;
pub(crate) use self::part_1::dispatch_luci_route;
#[allow(unused_imports)]
use self::part_1::valid_did;
#[allow(unused_imports)]
use self::part_1::valid_mac;
#[allow(unused_imports)]
use self::part_1::handle_save_identity;
#[allow(unused_imports)]
use self::part_1::handle_mesh_reset;
#[allow(unused_imports)]
use self::part_1::ble_features_fp;
#[allow(unused_imports)]
use self::part_1::handle_save_ble_gateway;

mod part_2;
#[allow(unused_imports)]
use self::part_2::handle_save_ha_bridge;
#[allow(unused_imports)]
use self::part_2::handle_ha_mesh_cmd;
#[allow(unused_imports)]
use self::part_2::handle_save_unihome_link;
#[allow(unused_imports)]
use self::part_2::handle_save_offline_keys;
#[allow(unused_imports)]
use self::part_2::handle_geek_passcode;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wave9_tests;
