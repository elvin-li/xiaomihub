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
    deny_identity_read, deny_identity_write, is_verified_ingress, percent_decode_utf8,
    verified_ingress_path,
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
    if trimmed.is_empty() {
        "0"
    } else {
        trimmed
    }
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
        let (h, tail) = after
            .split_once(']')
            .ok_or("invalid ESPHome IPv6 address")?;
        let host = h.trim();
        if host.is_empty() {
            return Err("invalid ESPHome IPv6 address");
        }
        if tail.is_empty() {
            return Ok((host.to_string(), 6053));
        }
        let ps = tail.strip_prefix(':').ok_or("invalid ESPHome proxy port")?;
        let p = ps
            .trim()
            .parse::<i64>()
            .map_err(|_| "invalid ESPHome proxy port")?;
        if !(1..=65535).contains(&p) {
            return Err("ESPHome proxy port must be in 1..=65535");
        }
        return Ok((host.to_string(), p));
    }
    if hp.parse::<std::net::IpAddr>().is_ok() {
        return Ok((hp.to_string(), 6053));
    }
    if let Some((h, ps)) = hp.rsplit_once(':') {
        let p = ps
            .trim()
            .parse::<i64>()
            .map_err(|_| "invalid ESPHome proxy port")?;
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
    if ctype == "application/json" || raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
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
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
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
        if m.is_empty() {
            "xiaomi.router.rd08".to_string()
        } else {
            m
        }
    };
    let vendor = {
        let v = opt_str(&dinfo, "vendor");
        if v.is_empty() {
            "xiaomi".to_string()
        } else {
            v
        }
    };
    let mac = if !g.identity.mac.is_empty() {
        g.identity.mac.clone()
    } else {
        opt_str(&dinfo, "mac")
    };
    let mesh_role = {
        let r = opt_str(&mesh, "role");
        if r.is_empty() {
            "alone".to_string()
        } else {
            r
        }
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
                let mut line = if port == 6053 {
                    host
                } else {
                    format!("{host}:{port}")
                };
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
        if h.is_empty() {
            g.ha_mqtt.broker_host.clone()
        } else {
            h
        }
    };
    let port = opt_i64(&file_obj, "port", g.ha_mqtt.broker_port as i64);
    let username = {
        let u = opt_str(&file_obj, "username");
        if u.is_empty() {
            g.ha_mqtt.username.clone()
        } else {
            u
        }
    };
    let has_pw = !opt_str(&file_obj, "password").is_empty() || !g.ha_mqtt.password.is_empty();
    let disc = {
        let d = opt_str(&file_obj, "discovery_prefix");
        if d.is_empty() {
            g.ha_mqtt.discovery_prefix.clone()
        } else {
            d
        }
    };
    let topic = {
        let t = opt_str(&file_obj, "topic_prefix");
        if t.is_empty() {
            "xiaomihub".to_string()
        } else {
            t
        }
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
        if h.is_empty() {
            g.unihome_link.host.clone()
        } else {
            h
        }
    };
    let host = if !has_key
        && !raw_host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    {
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
    let db_present = g
        .core
        .data_dir
        .join("share/custom/devInfo/devInfo.db")
        .is_file();

    json!({
        "code": 0,
        "offline_mode": g.core.offline_floor || opt_bool(&file_obj, "offline_mode", false),
        "offline_standalone_primary": opt_bool(&file_obj, "offline_standalone_primary", false),
        "geek_auto_login": opt_bool(&file_obj, "geek_auto_login", false),
        "has_mesh_keys": has_mesh,
        "mesh_keys_source": if has_mesh { "local" } else { "" },
        "mesh_iv_index": okeys.mesh_iv_index,
        "uni_address": okeys.effective_mesh_uni_address(),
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
        if matches!(
            api,
            "api/bootstrap"
                | "api/state"
                | "api/ble-gateway"
                | "api/ha-bridge"
                | "api/unihome-link"
                | "api/offline-keys"
        ) && !via_luci
        {
            if let Some(denied) = deny_identity_read(peer, tok, headers, stoks).await {
                return Some(denied);
            }
        }
        match api {
            "" | "web" | "web/home" => {
                return Some(html_resp_bytes(StatusCode::OK, HOME_HTML.as_bytes()))
            }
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
                let (c, r, b) = (
                    Arc::clone(cfg),
                    Arc::clone(role_state),
                    Arc::clone(ble_stats),
                );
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
                let body =
                    tokio::task::spawn_blocking(move || build_offline_keys_state(&c, &s, &g))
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
        if !is_verified_ingress(peer, headers) && !csrf_ok(headers, listen_port) {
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
        let user_eff = if user.is_empty() {
            "admin"
        } else {
            user.as_str()
        };
        let nonce = opt_str(&body, "nonce");
        let given = opt_str(&body, "password");
        let admin_pw = cfg
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .identity
            .admin_password
            .clone();

        let peer_ip = peer.ip().to_canonical();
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
        let new_tok = {
            let mut sg = stoks.lock().await;
            if !sg.consume_nonce(&nonce) {
                thr.record_fail(peer_ip);
                return Some(json_resp_val(
                    StatusCode::OK,
                    &json!({"code": 401, "msg": "Invalid login"}),
                ));
            }
            sg.issue()
        };
        thr.reset(peer_ip);
        drop(thr);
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
            Some(handle_save_identity(cfg, config_path, supervisor, stoks, &body).await)
        }
        "api/mesh-reset" => Some(handle_mesh_reset(cfg).await),
        "api/ble-gateway" => Some(
            handle_save_ble_gateway(cfg, config_path, supervisor, role_state, ble_stats, &body)
                .await,
        ),
        "api/ha-bridge" => {
            Some(handle_save_ha_bridge(cfg, config_path, supervisor, ha_stats, &body).await)
        }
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
            let offline = cfg
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .offline_barrier();
            let res = qr_store
                .handle_api(
                    &action,
                    &region,
                    &session_id,
                    store,
                    link_hub,
                    role_state,
                    ble_stats,
                    offline,
                )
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
    stoks: &Arc<tokio::sync::Mutex<StokStore>>,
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

    if !valid_clean_str(&model, 256)
        || !valid_clean_str(&vendor, 256)
        || !valid_clean_str(&source_host, 256)
        || !valid_clean_str(&miot_key, 256)
        || !valid_clean_str(&token, 256)
        || !valid_clean_str(&luci_pw, 256)
    {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid identity field length or control character"}),
        );
    }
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
    let did_norm = normalize_did(&did);
    if !did.is_empty()
        && (did_norm == "100000001"
            || (!prod_did.is_empty() && did_norm == normalize_did(&prod_did)))
    {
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
        let dinfo_bytes = serde_json::to_vec_pretty(&Value::Object(dinfo)).map_err(|e| {
            tracing::warn!(error = %e, "serialize dinfo.json failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"code": 503, "error": "write dinfo failed"}),
            )
        })?;
        if let Err(e) = atomic_write_bytes(&cur.join("dinfo.json"), &dinfo_bytes, 0o600) {
            tracing::warn!(error = %e, "write dinfo.json failed");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"code": 503, "error": "write dinfo failed"}),
            ));
        }
        if !miot_c.is_empty() || !tok_c.is_empty() {
            let mut secrets = read_json_object(&cur.join("secrets.json"));
            if !miot_c.is_empty() {
                secrets.insert("miot_key".into(), Value::String(miot_c));
            }
            if !tok_c.is_empty() {
                secrets.insert("token".into(), Value::String(tok_c));
            }
            let sec_bytes = serde_json::to_vec_pretty(&Value::Object(secrets)).map_err(|e| {
                tracing::warn!(error = %e, "serialize secrets.json failed");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": 503, "error": "write secrets failed"}),
                )
            })?;
            if let Err(e) = atomic_write_bytes(&cur.join("secrets.json"), &sec_bytes, 0o600) {
                tracing::warn!(error = %e, "write secrets.json failed");
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": 503, "error": "write secrets failed"}),
                ));
            }
        }
        if !pw_c.is_empty() {
            if let Err(e) = atomic_write_bytes(
                &cur.join("luci_password"),
                format!("{pw_c}\n").as_bytes(),
                0o600,
            ) {
                tracing::warn!(error = %e, "write luci_password failed");
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": 503, "error": "write luci_password failed"}),
                ));
            }
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "save identity task failed");
        Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"code": 500, "error": "internal error"}),
        ))
    });
    if let Err((code, val)) = io_res {
        return json_resp_val(code, &val);
    }

    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        if body.contains_key("did") {
            g.identity.did = did.clone();
        }
        if body.contains_key("mac") {
            g.identity.mac = mac.clone();
        }
        if !model.is_empty() {
            g.identity.model = model.clone();
        }
        if !miot_key.is_empty() {
            g.identity.miot_key = miot_key.clone();
        }
        if !token.is_empty() {
            g.identity.token = token.clone();
        }
        if !luci_pw.is_empty() {
            g.identity.admin_password = luci_pw.clone();
        }
        g
    };
    let cp = config_path.to_path_buf();
    match tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "save config failed in handle_save_identity");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "save config task failed in handle_save_identity");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
    }

    let (identity_changed, pw_changed) = {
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
        let pw_chg = if !luci_pw.is_empty() {
            let chg = g.identity.admin_password != luci_pw;
            g.identity.admin_password = luci_pw;
            chg
        } else {
            false
        };
        let id_chg = g.identity.did != before.did
            || g.identity.mac != before.mac
            || g.identity.model != before.model
            || g.identity.miot_key != before.miot_key
            || g.identity.token != before.token;
        if g.identity.did != before.did {
            // The LAN push subscriber reads the hub DID when it subscribes.
            crate::primary::appmsg::set_self_did(g.identity.did.trim().parse().unwrap_or(0));
        }
        (id_chg, pw_chg)
    };
    if pw_changed {
        stoks.lock().await.clear();
    }
    if identity_changed {
        for m in [
            "cloud_ot",
            "mdns_discovery",
            "secondary",
            "primary_failover",
        ] {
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
    let data_dir = cfg
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .core
        .data_dir
        .clone();
    let payload = json!({
        "role": "alone",
        "reason": "reset",
        "cap_detected": false,
        "cap_address": "",
        "join_gate": false,
    });
    let Ok(bytes) = serde_json::to_vec_pretty(&payload) else {
        return json_resp_val(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"code": 503, "error": "mesh reset failed"}),
        );
    };
    let wr = tokio::task::spawn_blocking(move || {
        atomic_write_bytes(&data_dir.join("local/mesh_role.json"), &bytes, 0o600)
    })
    .await;
    match wr {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "mesh reset write failed");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "mesh reset failed"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "mesh reset task failed");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "mesh reset failed"}),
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
    let gw_mode = if gw_mode.is_empty() {
        "auto".to_string()
    } else {
        gw_mode
    };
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

    if !valid_clean_str(&mesh_filter, 256) {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid mesh_proxy_filter"}),
        );
    }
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

    let data_dir = cfg
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .core
        .data_dir
        .clone();
    let ble_path = data_dir.join("local/ble-gateway.json");
    let gw_mode_c = gw_mode.clone();
    let esp_text_c = esp_text.clone();
    let node_addrs =
        tokio::task::spawn_blocking(move || -> Result<Vec<String>, Box<Response<Full<Bytes>>>> {
            let mut stored = read_json_object(&ble_path);

            let mut old_psks: HashMap<String, String> = HashMap::new();
            if let Some(arr) = stored.get("esphome_proxies").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(obj) = item.as_object() {
                        let h = opt_str(obj, "host");
                        let p = opt_i64(obj, "port", 6053);
                        let k = opt_str(obj, "psk");
                        if !h.is_empty() && !k.is_empty() {
                            old_psks.insert(format_host_port(&h, p), k);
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
                let (host, port) = match parse_esphome_host_port(hp) {
                    Ok(v) => v,
                    Err(msg) => {
                        return Err(Box::new(json_resp_val(
                            StatusCode::BAD_REQUEST,
                            &json!({"code": 400, "error": msg}),
                        )));
                    }
                };
                if host.is_empty() {
                    continue;
                }
                if !valid_clean_str(&host, 256) || !valid_clean_str(name, 256) {
                    return Err(Box::new(json_resp_val(
                        StatusCode::BAD_REQUEST,
                        &json!({"code": 400, "error": "invalid ESPHome proxy host or name"}),
                    )));
                }
                let key = format_host_port(&host, port);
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
            stored.insert(
                "mesh_proxy_rssi_min".into(),
                Value::Number(mesh_rssi.into()),
            );
            stored.insert("mesh_reconnect_s".into(), Value::Number(mesh_reconn.into()));
            stored.insert("mesh_proxy_filter".into(), Value::String(mesh_filter));

            let bytes = serde_json::to_vec_pretty(&Value::Object(stored)).map_err(|e| {
                tracing::warn!(error = %e, "serialize ble-gateway.json failed");
                Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write ble-gateway.json failed"}),
                ))
            })?;
            if let Err(e) = atomic_write_bytes(&ble_path, &bytes, 0o600) {
                tracing::warn!(error = %e, "write ble-gateway.json failed");
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write ble-gateway.json failed"}),
                )));
            }
            Ok(node_addrs)
        })
        .await;
    let node_addrs = match node_addrs {
        Ok(Ok(v)) => v,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            tracing::warn!(error = %e, "save ble-gateway task failed");
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            );
        }
    };

    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        g.features.ble_gateway = enabled;
        g.features.host_ble = local_ble;
        g.features.esphome_proxies = esp_en;
        g.features.ble_mesh = mesh_enabled;
        g.ble.mode = gw_mode.clone();
        g.ble.rssi_threshold = rssi_min as i32;
        g.ble.offline_timeout_secs = offline_s as u64;
        g.ble.esphome_nodes = node_addrs.clone();
        g
    };
    let cp = config_path.to_path_buf();
    match tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "save config failed in handle_save_ble_gateway");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "save config task failed in handle_save_ble_gateway");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
    }

    let (old_fp, old_any, flags) = {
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
        (old_fp, old_any, g.features.clone())
    };
    supervisor.reconcile(&flags).await;
    let new_any = flags.ble_gateway || flags.ble_mesh || flags.esphome_proxies || flags.host_ble;
    if old_any && new_any && ble_features_fp(&flags) == old_fp {
        supervisor.restart("ble_gateway").await;
    }
    ble_stats.notify_cfg_changed();
    let (c, r, b) = (
        Arc::clone(cfg),
        Arc::clone(role_state),
        Arc::clone(ble_stats),
    );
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
    let disc = if disc.is_empty() {
        "homeassistant".to_string()
    } else {
        disc
    };
    let topic = opt_str(body, "topic_prefix");
    let topic = if topic.is_empty() {
        "xiaomihub".to_string()
    } else {
        topic
    };

    if !crate::integrations::ha_mqtt::valid_mqtt_prefix(&disc)
        || !crate::integrations::ha_mqtt::valid_mqtt_prefix(&topic)
    {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid discovery_prefix or topic_prefix"}),
        );
    }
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

    let data_dir = cfg
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .core
        .data_dir
        .clone();
    let ha_path = data_dir.join("local/ha-bridge.json");
    let (host_c, username_c, disc_c) = (host.clone(), username.clone(), disc.clone());
    let pw_res =
        tokio::task::spawn_blocking(move || -> Result<String, Box<Response<Full<Bytes>>>> {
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

            let bytes = serde_json::to_vec_pretty(&Value::Object(stored)).map_err(|e| {
                tracing::warn!(error = %e, "serialize ha-bridge.json failed");
                Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write ha-bridge.json failed"}),
                ))
            })?;
            if let Err(e) = atomic_write_bytes(&ha_path, &bytes, 0o600) {
                tracing::warn!(error = %e, "write ha-bridge.json failed");
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write ha-bridge.json failed"}),
                )));
            }
            Ok(password)
        })
        .await;
    let password = match pw_res {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            tracing::warn!(error = %e, "save ha-bridge task failed");
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            );
        }
    };

    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        g.features.ha_mqtt = enabled;
        if !host.is_empty() {
            g.ha_mqtt.broker_host = host.clone();
        }
        g.ha_mqtt.broker_port = port as u16;
        g.ha_mqtt.username = username.clone();
        if !password.is_empty() {
            g.ha_mqtt.password = password.clone();
        }
        g.ha_mqtt.discovery_prefix = disc.clone();
        g
    };
    let cp = config_path.to_path_buf();
    match tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "save config failed in handle_save_ha_bridge");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "save config task failed in handle_save_ha_bridge");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
    }

    let (was_enabled, flags) = {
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
        (was_enabled, g.features.clone())
    };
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

fn parse_miot_id(body: &Map<String, Value>, key: &str, default: u8) -> Option<u8> {
    let Some(v) = body.get(key) else {
        return Some(default);
    };
    let n = match v {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => s.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    u8::try_from(n).ok().filter(|&id| id >= 1)
}

async fn handle_ha_mesh_cmd(
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let did = opt_str(body, "did");
    if did.is_empty() {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "did required"}),
        );
    }
    let Some(siid) = parse_miot_id(body, "siid", 2) else {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "siid must be in 1..=255"}),
        );
    };
    let op = if body.contains_key("aiid") {
        let Some(aiid) = parse_miot_id(body, "aiid", 1) else {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "aiid must be in 1..=255"}),
            );
        };
        let ins = body
            .get("in")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        MeshOp::Action {
            did,
            siid,
            aiid,
            in_params: ins,
        }
    } else if let Some(val) = body.get("value") {
        let Some(piid) = parse_miot_id(body, "piid", 1) else {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "piid must be in 1..=255"}),
            );
        };
        MeshOp::Set {
            did,
            siid,
            piid,
            value: val.clone(),
            ack: true,
        }
    } else if let Some(on_v) = body.get("on") {
        let on_b = on_v.as_bool().unwrap_or(false);
        MeshOp::Set {
            did,
            siid,
            piid: 1,
            value: Value::Bool(on_b),
            ack: true,
        }
    } else {
        let Some(piid) = parse_miot_id(body, "piid", 1) else {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "piid must be in 1..=255"}),
            );
        };
        MeshOp::Get { did, siid, piid }
    };
    match mesh_cmd_bus.dispatch(op).await {
        Ok(()) => json_resp_val(StatusCode::OK, &json!({"code": 0, "ok": true})),
        Err(e) => {
            tracing::warn!(error = %e, "ha mesh command dispatch failed");
            json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "mesh command dispatch failed"}),
            )
        }
    }
}

fn valid_unix_socket_path(sock: &str, data_dir: &Path) -> bool {
    if sock.is_empty() {
        return true;
    }
    // Cap at 88 bytes so ".<name>.tmp.<pid>" fits inside OS sun_path limits (104B macOS / 108B Linux).
    if sock.len() > 88 || sock.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let p = Path::new(sock);
    if !p.is_absolute() {
        return false;
    }
    if p.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return false;
    }
    let Some(file_name) = p.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.len() <= 5 || !file_name.ends_with(".sock") {
        return false;
    }
    let allowed_roots = [
        data_dir,
        Path::new("/tmp/xiaomihub"),
        Path::new("/private/tmp/xiaomihub"),
    ];
    let Some(matched_root) = allowed_roots.iter().copied().find(|r| p.starts_with(r)) else {
        return false;
    };
    if *matched_root != *data_dir {
        if let Ok(md) = std::fs::symlink_metadata(matched_root) {
            if md.file_type().is_symlink() {
                return false;
            }
        }
    }
    if let Ok(canon_root) = matched_root.canonicalize() {
        let mut anc = p.parent();
        while let Some(dir) = anc {
            if dir.exists() {
                if let Ok(canon_anc) = dir.canonicalize() {
                    if !canon_anc.starts_with(&canon_root) {
                        return false;
                    }
                } else {
                    return false;
                }
                break;
            }
            anc = dir.parent();
        }
    }
    true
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
        if h.is_empty() {
            "0.0.0.0".to_string()
        } else {
            h
        }
    };
    let tcp_port = opt_i64(body, "tcp_port", 18089);
    let sock = opt_str(body, "socket_path");
    let key_in = opt_str(body, "key");
    let clear_key = opt_bool(body, "clear_key", false);
    let req_unix = opt_bool(body, "require_auth_on_unix", false);

    if !(0..=65535).contains(&tcp_port) || host.parse::<std::net::IpAddr>().is_err() {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid host, tcp_port, or socket_path"}),
        );
    }

    let data_dir = cfg
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .core
        .data_dir
        .clone();
    let sock_chk = sock.clone();
    let dd_chk = data_dir.clone();
    let sock_ok = tokio::task::spawn_blocking(move || valid_unix_socket_path(&sock_chk, &dd_chk))
        .await
        .unwrap_or(false);
    if !sock_ok {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid socket_path"}),
        );
    }

    let link_path = data_dir.join("local/unihome-link.json");
    let host_c = host.clone();
    let sock_c = sock.clone();
    let key_res =
        tokio::task::spawn_blocking(move || -> Result<String, Box<Response<Full<Bytes>>>> {
            let mut stored = read_json_object(&link_path);
            let key = if clear_key {
                String::new()
            } else if !key_in.is_empty() {
                key_in
            } else {
                opt_str(&stored, "key")
            };

            let effective_host = if key.is_empty()
                && !host_c
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
            {
                "127.0.0.1".to_string()
            } else {
                host_c
            };
            stored.insert("enabled".into(), Value::Bool(enabled));
            stored.insert("host".into(), Value::String(effective_host));
            stored.insert("tcp_port".into(), Value::Number(tcp_port.into()));
            stored.insert("socket_path".into(), Value::String(sock_c));
            stored.insert("key".into(), Value::String(key.clone()));
            stored.insert("clear_key".into(), Value::Bool(clear_key && key.is_empty()));
            stored.insert("require_auth_on_unix".into(), Value::Bool(req_unix));
            if !stored.contains_key("server_name") {
                stored.insert("server_name".into(), Value::String("xiaomihub".into()));
            }

            let bytes = serde_json::to_vec_pretty(&Value::Object(stored)).map_err(|e| {
                tracing::warn!(error = %e, "serialize unihome-link.json failed");
                Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write unihome-link.json failed"}),
                ))
            })?;
            if let Err(e) = atomic_write_bytes(&link_path, &bytes, 0o600) {
                tracing::warn!(error = %e, "write unihome-link.json failed");
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "write unihome-link.json failed"}),
                )));
            }
            Ok(key)
        })
        .await;
    let key = match key_res {
        Ok(Ok(k)) => k,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            tracing::warn!(error = %e, "save unihome-link task failed");
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            );
        }
    };

    let effective_host = if key.is_empty()
        && !host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    {
        "127.0.0.1".to_string()
    } else {
        host
    };
    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        g.features.unihome_link = enabled;
        g.ports.unihome_link_tcp = tcp_port as u16;
        g.ports.unihome_link_sock = PathBuf::from(&sock);
        g.unihome_link.host = effective_host.clone();
        g.unihome_link.key = key.clone();
        g.unihome_link.require_auth_on_unix = req_unix;
        g
    };
    let cp = config_path.to_path_buf();
    match tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "save config failed in handle_save_unihome_link");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "save config task failed in handle_save_unihome_link");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
    }

    let (was_enabled, flags) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let was_enabled = g.features.unihome_link;
        g.features.unihome_link = enabled;
        g.ports.unihome_link_tcp = tcp_port as u16;
        g.ports.unihome_link_sock = PathBuf::from(sock);
        g.unihome_link.host = effective_host;
        g.unihome_link.key = key;
        g.unihome_link.require_auth_on_unix = req_unix;
        (was_enabled, g.features.clone())
    };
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

fn parse_iv_index(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex_s, 16).ok();
    }
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u32::from_str_radix(s, 16).ok();
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u32>().ok();
    }
    if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u32::from_str_radix(s, 16).ok();
    }
    None
}

fn parse_uni_address(body: &Map<String, Value>) -> Result<Option<u16>, &'static str> {
    let Some(v) = body
        .get("uni_address")
        .or_else(|| body.get("mesh_uni_address"))
    else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let n = match v {
        Value::Number(num) => num
            .as_i64()
            .ok_or("invalid uni_address: expected 1..=32767")?,
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                i64::from_str_radix(h, 16).map_err(|_| "invalid uni_address: expected 1..=32767")?
            } else {
                t.parse::<i64>()
                    .map_err(|_| "invalid uni_address: expected 1..=32767")?
            }
        }
        _ => return Err("invalid uni_address: expected 1..=32767"),
    };
    if !(1..=0x7FFF).contains(&n) {
        return Err("uni_address must be in 1..=32767");
    }
    Ok(Some(n as u16))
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
    let clear_keys = opt_bool(body, "clear_keys", false);
    let net_in = opt_str(body, "net_key");
    let app_in = opt_str(body, "app_key");
    let iv_in = opt_str(body, "iv_index");
    let imp_in = opt_str(body, "import_json");
    let mut iv_parsed: Option<u32> = None;
    let mut uni_parsed: Option<u16> = None;
    if !clear_keys {
        if !net_in.is_empty() && !valid_hex32(&net_in) {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "invalid net_key: expected 32 hex chars"}),
            );
        }
        if !app_in.is_empty() && !valid_hex32(&app_in) {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "invalid app_key: expected 32 hex chars"}),
            );
        }
        if !iv_in.is_empty() {
            let Some(iv) = parse_iv_index(&iv_in) else {
                return json_resp_val(
                    StatusCode::BAD_REQUEST,
                    &json!({"code": 400, "error": "invalid iv_index: expected uint32 hex or decimal"}),
                );
            };
            iv_parsed = Some(iv);
        }
        match parse_uni_address(body) {
            Ok(u) => uni_parsed = u,
            Err(msg) => {
                return json_resp_val(StatusCode::BAD_REQUEST, &json!({"code": 400, "error": msg}));
            }
        }
    }
    let parsed_imp = if !clear_keys && !imp_in.is_empty() {
        let Ok(parsed) = serde_json::from_str::<OfflineKeys>(&imp_in) else {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "invalid import_json: expected JSON matching OfflineKeys schema"}),
            );
        };
        if (!parsed.mesh_netkey.is_empty() && !valid_hex32(&parsed.mesh_netkey))
            || (!parsed.mesh_appkey.is_empty() && !valid_hex32(&parsed.mesh_appkey))
        {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "invalid mesh net_key or app_key in import_json: expected 32 hex chars"}),
            );
        }
        if parsed.catalog.len() > MAX_OFFLINE_CATALOG
            || parsed.mesh_devices.len() > MAX_OFFLINE_MESH_DEVICES
            || parsed.ble_devices.len() > MAX_OFFLINE_BLE_DEVICES
            || parsed.legacy_devices.len() > MAX_OFFLINE_BLE_DEVICES
            || parsed.mesh_rules.len() > MAX_OFFLINE_MESH_RULES
        {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "import_json exceeds maximum collection limits"}),
            );
        }
        Some(parsed)
    } else {
        None
    };

    let data_dir = cfg
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .core
        .data_dir
        .clone();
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
        let ble_bytes = serde_json::to_vec_pretty(&Value::Object(stored)).map_err(|e| {
            tracing::warn!(error = %e, "serialize ble-gateway.json failed");
            Box::new(json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "write ble-gateway.json failed"}),
            ))
        })?;
        if let Err(e) = atomic_write_bytes(&ble_path, &ble_bytes, 0o600) {
            tracing::warn!(error = %e, "write ble-gateway.json failed");
            return Err(Box::new(json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "write ble-gateway.json failed"}),
            )));
        }

        let mut keys_mutated = false;
        if clear_keys {
            if let Err(e) = st_c.update_offline_keys(|okeys| {
                *okeys = OfflineKeys::default();
                Ok(())
            }) {
                tracing::warn!(error = %e, "clear offline keys failed");
                return Err(Box::new(json_resp_val(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"code": 503, "error": "save offline keys failed"}),
                )));
            }
            bs_c.authed_devices.store(0, Ordering::Relaxed);
            bs_c.mesh_dev_count.store(0, Ordering::Relaxed);
            bs_c.mesh_keys_ready.store(false, Ordering::Relaxed);
            keys_mutated = true;
        } else if !net_in.is_empty()
            || !app_in.is_empty()
            || iv_parsed.is_some()
            || uni_parsed.is_some()
            || parsed_imp.is_some()
        {
            let upd = st_c.update_offline_keys(|okeys| {
                if !net_in.is_empty() {
                    okeys.mesh_netkey = net_in;
                }
                if !app_in.is_empty() {
                    okeys.mesh_appkey = app_in;
                }
                if let Some(iv) = iv_parsed {
                    okeys.mesh_iv_index = iv;
                }
                if let Some(uni) = uni_parsed {
                    okeys.mesh_uni_address = uni;
                }
                if let Some(parsed) = parsed_imp {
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
                    if (1..=0x7FFF).contains(&parsed.mesh_uni_address) && uni_parsed.is_none() {
                        okeys.mesh_uni_address = parsed.mesh_uni_address;
                    }
                }
                if okeys.catalog.len() > MAX_OFFLINE_CATALOG
                    || okeys.mesh_devices.len() > MAX_OFFLINE_MESH_DEVICES
                    || okeys.ble_devices.len() > MAX_OFFLINE_BLE_DEVICES
                    || okeys.legacy_devices.len() > MAX_OFFLINE_BLE_DEVICES
                    || okeys.mesh_rules.len() > MAX_OFFLINE_MESH_RULES
                {
                    anyhow::bail!("cap_exceeded");
                }
                Ok((
                    okeys.all_ble_devices().count(),
                    okeys.mesh_devices.len(),
                    !okeys.mesh_netkey.is_empty() && !okeys.mesh_appkey.is_empty(),
                ))
            });
            let (ble_cnt, mesh_cnt, mesh_ready) = match upd {
                Ok(v) => v,
                Err(e) if e.to_string() == "cap_exceeded" => {
                    return Err(Box::new(json_resp_val(
                        StatusCode::BAD_REQUEST,
                        &json!({"code": 400, "error": "offline keys exceed maximum collection limits"}),
                    )));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "save offline keys failed");
                    return Err(Box::new(json_resp_val(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"code": 503, "error": "save offline keys failed"}),
                    )));
                }
            };
            lh_c.seed_from_store(&st_c, &rs_c);
            bs_c.authed_devices.store(ble_cnt, Ordering::Relaxed);
            bs_c.mesh_dev_count.store(mesh_cnt, Ordering::Relaxed);
            bs_c.mesh_keys_ready.store(mesh_ready, Ordering::Relaxed);
            keys_mutated = true;
        }
        Ok(keys_mutated)
    })
    .await;
    let keys_mutated = match io_res {
        Ok(Ok(m)) => m,
        Ok(Err(resp)) => return *resp,
        Err(e) => {
            tracing::warn!(error = %e, "save offline keys task failed");
            return json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            );
        }
    };

    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        if body.contains_key("offline_mode") {
            let om = opt_bool(body, "offline_mode", false);
            g.core.offline_floor = om;
            g.features.cloud_ot = !om;
        }
        g
    };
    let cp = config_path.to_path_buf();
    match tokio::task::spawn_blocking(move || snap_cfg.save_atomic(&cp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "save config failed in handle_save_offline_keys");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "save config task failed in handle_save_offline_keys");
            return json_resp_val(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"code": 503, "error": "failed to save configuration"}),
            );
        }
    }

    let (offline_changed, old_cloud_ot, flags) = {
        let mut g = cfg.write().unwrap_or_else(|e| e.into_inner());
        let old_offline = g.core.offline_floor;
        let old_cloud_ot = g.features.cloud_ot;
        if body.contains_key("offline_mode") {
            let om = opt_bool(body, "offline_mode", false);
            g.core.offline_floor = om;
            g.features.cloud_ot = !om;
        }
        (
            g.core.offline_floor != old_offline,
            old_cloud_ot,
            g.features.clone(),
        )
    };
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
    let (c, r, gs) = (
        Arc::clone(cfg),
        Arc::clone(role_state),
        Arc::clone(geek_state),
    );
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
        Err(e) => {
            tracing::warn!(error = %e, "geek passcode task failed");
            json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            )
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wave9_tests;
