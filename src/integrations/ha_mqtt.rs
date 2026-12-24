//! Home Assistant MQTT Auto-Discovery & Mesh Bidirectional Control Bridge (`features.ha_mqtt`).
#![allow(unused_imports)]

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::config::NativeConfig;
use crate::crypto::sha256_bytes;
use crate::http_client::build_tls_client_config;
use crate::secondary::mqtt_wire::{
    decode_mqtt_packet, encode_mqtt_connect_with_will, encode_mqtt_packet, encode_mqtt_publish_ex,
    MqttPacket,
};
use crate::store::HubStore;
use crate::util::write_all_timed;
use anyhow::{bail, Result};
use rustls::pki_types::ServerName;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct HaMqttStats {
    pub connected: AtomicBool,
    pub entities_discovered: AtomicUsize,
    pub published: AtomicU64,
    pub commands_rx: AtomicU64,
    pub commands_ok: AtomicU64,
    pub commands_failed: AtomicU64,
    pub last_error: RwLock<String>,
}

#[derive(Debug, Clone)]
struct HaBridgeSettings {
    host: String,
    port: u16,
    username: String,
    password: String,
    tls: bool,
    discovery_prefix: String,
    topic_prefix: String,
}

#[derive(Clone)]
struct HaDeviceMeta {
    did: String,
    node_id: String,
    name: String,
    model: String,
    proto: &'static str, // "ble" | "mesh"
    state_topic: String,
}

#[derive(serde::Deserialize)]
struct IotNotifyMsg<'a> {
    #[serde(borrow, default)]
    did: std::borrow::Cow<'a, str>,
    #[serde(default)]
    siid: u64,
    #[serde(default)]
    piid: u64,
    #[serde(default)]
    value: Value,
}

const MAX_HA_CACHED_DEVICES: usize = 4096;
const MAX_HA_DISCOVERY_HASHES: usize = MAX_HA_CACHED_DEVICES * 12;

/// Validate MQTT topic/discovery prefixes against wildcards, nulls, whitespace, control chars, and empty/edge slashes.
pub(crate) fn valid_mqtt_prefix(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return false;
    }
    !s.chars()
        .any(|c| matches!(c, '+' | '#' | '\0') || c.is_control() || c.is_whitespace())
}

impl HaMqttStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

impl HaBridgeSettings {
    fn load(cfg: &Arc<RwLock<NativeConfig>>) -> Self {
        let (data_dir, def_host, def_port, def_user, def_pw, def_disc) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                g.core.data_dir.clone(),
                g.ha_mqtt.broker_host.clone(),
                g.ha_mqtt.broker_port,
                g.ha_mqtt.username.clone(),
                g.ha_mqtt.password.clone(),
                g.ha_mqtt.discovery_prefix.clone(),
            )
        };
        let mut s = Self {
            host: def_host,
            port: def_port,
            username: def_user,
            password: def_pw,
            tls: false,
            discovery_prefix: if valid_mqtt_prefix(def_disc.trim()) {
                def_disc.trim().to_string()
            } else {
                "homeassistant".to_string()
            },
            topic_prefix: "xiaomihub".to_string(),
        };
        if let Ok(raw) = std::fs::read_to_string(data_dir.join("local/ha-bridge.json")) {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) {
                if let Some(h) = obj.get("host").and_then(|v| v.as_str()).filter(|v| !v.trim().is_empty()) {
                    s.host = h.trim().to_string();
                }
                if let Some(p) = obj.get("port").and_then(|v| v.as_u64()).filter(|p| (1..=65535).contains(p)) {
                    s.port = p as u16;
                }
                if let Some(u) = obj.get("username").and_then(|v| v.as_str()) {
                    if !u.trim().is_empty() {
                        s.username = u.trim().to_string();
                    }
                }
                if let Some(p) = obj.get("password").and_then(|v| v.as_str()) {
                    if !p.trim().is_empty() {
                        s.password = p.to_string();
                    }
                }
                if let Some(t) = obj.get("tls").and_then(|v| v.as_bool()) {
                    s.tls = t;
                }
                if let Some(d) = obj.get("discovery_prefix").and_then(|v| v.as_str()).map(str::trim) {
                    s.discovery_prefix = if valid_mqtt_prefix(d) {
                        d.to_string()
                    } else {
                        "homeassistant".to_string()
                    };
                }
                if let Some(tp) = obj.get("topic_prefix").and_then(|v| v.as_str()).map(str::trim) {
                    s.topic_prefix = if valid_mqtt_prefix(tp) {
                        tp.to_string()
                    } else {
                        "xiaomihub".to_string()
                    };
                }
            }
        }
        s
    }
}

/// Privacy-safe anonymized Home Assistant node ID (`xh_<10_hex_sha1>`).
pub fn anonymize_node_id(did: &str) -> String {
    let mut h = Sha1::new();
    h.update(did.trim().as_bytes());
    let dig = hex::encode(h.finalize());
    format!("xh_{}", &dig[..10])
}

fn collect_ha_devices(store: &HubStore) -> Vec<HaDeviceMeta> {
    let mut by_did: HashMap<String, HaDeviceMeta> = HashMap::new();
    for d in store.list_devices().unwrap_or_default() {
        if d.did.is_empty() {
            continue;
        }
        let proto = match d.connect_type.as_str() {
            "6" => "ble",
            "16" => "mesh",
            _ => continue,
        };
        let node_id = anonymize_node_id(&d.did);
        let name = if d.dev_name.is_empty() {
            node_id.clone()
        } else {
            d.dev_name.clone()
        };
        by_did.insert(
            d.did.clone(),
            HaDeviceMeta {
                did: d.did,
                state_topic: format!("{}/{}/{}", "{prefix}", proto, node_id),
                node_id,
                name,
                model: d.model,
                proto,
            },
        );
    }
    if let Ok(okeys) = store.load_offline_keys() {
        for b in okeys.all_ble_devices() {
            if b.did.is_empty() {
                continue;
            }
            by_did.entry(b.did.clone()).or_insert_with(|| {
                let node_id = anonymize_node_id(&b.did);
                HaDeviceMeta {
                    did: b.did.clone(),
                    state_topic: format!("{}/{}/{}", "{prefix}", "ble", node_id),
                    node_id,
                    name: if b.name.is_empty() {
                        format!("BLE {}", b.pdid)
                    } else {
                        b.name.clone()
                    },
                    model: b.model.clone(),
                    proto: "ble",
                }
            });
        }
        for m in &okeys.mesh_devices {
            if let Some(did) = m.get("did").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                by_did.entry(did.to_string()).or_insert_with(|| {
                    let node_id = anonymize_node_id(did);
                    HaDeviceMeta {
                        did: did.to_string(),
                        state_topic: format!("{}/{}/{}", "{prefix}", "mesh", node_id),
                        node_id,
                        name: m
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Mesh Device")
                            .to_string(),
                        model: m
                            .get("model")
                            .and_then(|v| v.as_str())
                            .unwrap_or("miot.mesh")
                            .to_string(),
                        proto: "mesh",
                    }
                });
            }
        }
    }
    by_did.into_values().collect()
}

/// Infer baseline BLE sensor capabilities from `model` so door/motion/leak sensors do not pollute
/// Home Assistant with permanently `unknown` temperature/smoke entities, while any additional
/// property observed live at runtime dynamically unlocks its corresponding Discovery entity.
fn inferred_ble_props(model: &str) -> &'static [&'static str] {
    let m = model.to_ascii_lowercase();
    if m.contains("magnet")
        || m.contains("door")
        || m.contains("window")
        || m.contains("lock")
        || m.contains("dw2")
    {
        &["p_90_5", "p_90_3", "p_90_11"]
    } else if m.contains("motion") || m.contains("pir") || m.contains("rtc") || m.contains("occup") {
        &["p_90_6", "p_90_4", "p_90_3", "p_90_11"]
    } else if m.contains("flood") || m.contains("water") || m.contains("leak") || m.contains("sjws") {
        &["p_90_8", "p_90_3", "p_90_11"]
    } else if m.contains("smoke") || m.contains("gas") || m.contains("honeywell") {
        &["p_90_9", "p_90_3", "p_90_11"]
    } else if m.contains("light") || m.contains("illum") || m.contains("gzcgq") {
        &["p_90_4", "p_90_3", "p_90_11"]
    } else {
        &["p_90_1", "p_90_2", "p_90_3", "p_90_11"]
    }
}

fn build_discovery_messages(
    settings: &HaBridgeSettings,
    dev: &HaDeviceMeta,
    observed: Option<&[String]>,
) -> Vec<(String, Vec<u8>)> {
    let avail_topic = format!("{}/bridge/availability", settings.topic_prefix);
    let state_topic = format!("{}/{}/{}/state", settings.topic_prefix, dev.proto, dev.node_id);
    let dev_block = json!({
        "identifiers": [dev.node_id],
        "name": dev.name,
        "model": if dev.model.is_empty() { "Xiaomi Smart Device" } else { &dev.model },
        "manufacturer": "Xiaomi",
        "via_device": "xiaomihub_native",
    });
    let has_obs = |prop_k: &str| observed.is_some_and(|keys| keys.iter().any(|k| k == prop_k));

    let mut msgs = Vec::new();
    if dev.proto == "ble" {
        let baseline = inferred_ble_props(&dev.model);
        let wants = |prop_k: &str| baseline.contains(&prop_k) || has_obs(prop_k);
        let sensors: &[(&str, &str, &str, &str, &str)] = &[
            ("temperature", "Temperature", "°C", "temperature", "p_90_1"),
            ("humidity", "Humidity", "%", "humidity", "p_90_2"),
            ("battery", "Battery", "%", "battery", "p_90_3"),
            ("illuminance", "Illuminance", "lx", "illuminance", "p_90_4"),
            ("rssi", "RSSI", "dBm", "signal_strength", "p_90_11"),
        ];
        for (key, label, unit, dev_cls, prop_k) in sensors {
            if !wants(prop_k) {
                continue;
            }
            let topic = format!(
                "{}/sensor/{}/{}/config",
                settings.discovery_prefix, dev.node_id, key
            );
            let payload = json!({
                "name": label,
                "unique_id": format!("{}_{}", dev.node_id, key),
                "state_topic": state_topic,
                "availability_topic": avail_topic,
                "device_class": dev_cls,
                "unit_of_measurement": unit,
                "state_class": "measurement",
                "value_template": format!("{{{{ value_json.get('{prop_k}') }}}}"),
                "device": dev_block,
            });
            msgs.push((topic, serde_json::to_vec(&payload).unwrap_or_default()));
        }
        let bins: &[(&str, &str, &str, &str)] = &[
            ("opening", "Door", "door", "p_90_5"),
            ("occupancy", "Motion", "motion", "p_90_6"),
            ("moisture", "Moisture", "moisture", "p_90_8"),
            ("smoke", "Smoke", "smoke", "p_90_9"),
        ];
        for (key, label, dev_cls, prop_k) in bins {
            if !wants(prop_k) {
                continue;
            }
            let topic = format!(
                "{}/binary_sensor/{}/{}/config",
                settings.discovery_prefix, dev.node_id, key
            );
            let payload = json!({
                "name": label,
                "unique_id": format!("{}_{}", dev.node_id, key),
                "state_topic": state_topic,
                "availability_topic": avail_topic,
                "device_class": dev_cls,
                "payload_on": "ON",
                "payload_off": "OFF",
                "value_template": format!("{{{{ 'ON' if value_json.get('{prop_k}') else 'OFF' }}}}"),
                "device": dev_block,
            });
            msgs.push((topic, serde_json::to_vec(&payload).unwrap_or_default()));
        }
    } else {
        let topic = format!(
            "{}/switch/{}/switch/config",
            settings.discovery_prefix, dev.node_id
        );
        let cmd_topic = format!("{}/mesh/{}/set", settings.topic_prefix, dev.node_id);
        let payload = json!({
            "name": "Switch",
            "unique_id": format!("{}_switch", dev.node_id),
            "state_topic": state_topic,
            "command_topic": cmd_topic,
            "availability_topic": avail_topic,
            "payload_on": "ON",
            "payload_off": "OFF",
            "state_on": "ON",
            "state_off": "OFF",
            "value_template": "{{ 'ON' if value_json.get('p_2_1') else 'OFF' }}",
            "device": dev_block,
        });
        msgs.push((topic, serde_json::to_vec(&payload).unwrap_or_default()));

        if has_obs("p_2_2") {
            let b_topic = format!(
                "{}/number/{}/brightness/config",
                settings.discovery_prefix, dev.node_id
            );
            let b_payload = json!({
                "name": "Brightness",
                "unique_id": format!("{}_brightness", dev.node_id),
                "state_topic": state_topic,
                "command_topic": cmd_topic,
                "availability_topic": avail_topic,
                "min": 1,
                "max": 100,
                "unit_of_measurement": "%",
                "value_template": "{{ value_json.get('p_2_2') }}",
                "command_template": "{\"siid\":2,\"piid\":2,\"value\":{{ value | int }}}",
                "device": dev_block,
            });
            msgs.push((b_topic, serde_json::to_vec(&b_payload).unwrap_or_default()));
        }
        if has_obs("p_2_3") {
            let ct_topic = format!(
                "{}/number/{}/color_temp/config",
                settings.discovery_prefix, dev.node_id
            );
            let ct_payload = json!({
                "name": "Color Temperature",
                "unique_id": format!("{}_color_temp", dev.node_id),
                "state_topic": state_topic,
                "command_topic": cmd_topic,
                "availability_topic": avail_topic,
                "min": 2700,
                "max": 6500,
                "unit_of_measurement": "K",
                "value_template": "{{ value_json.get('p_2_3') }}",
                "command_template": "{\"siid\":2,\"piid\":3,\"value\":{{ value | int }}}",
                "device": dev_block,
            });
            msgs.push((ct_topic, serde_json::to_vec(&ct_payload).unwrap_or_default()));
        }
        let mesh_sensors: &[(&str, &str, &str, &str, &str)] = &[
            ("temperature", "Temperature", "°C", "temperature", "p_90_1"),
            ("humidity", "Humidity", "%", "humidity", "p_90_2"),
            ("battery", "Battery", "%", "battery", "p_90_3"),
        ];
        for (key, label, unit, dev_cls, prop_k) in mesh_sensors {
            if !has_obs(prop_k) {
                continue;
            }
            let s_topic = format!(
                "{}/sensor/{}/{}/config",
                settings.discovery_prefix, dev.node_id, key
            );
            let s_payload = json!({
                "name": label,
                "unique_id": format!("{}_{}", dev.node_id, key),
                "state_topic": state_topic,
                "availability_topic": avail_topic,
                "device_class": dev_cls,
                "unit_of_measurement": unit,
                "state_class": "measurement",
                "value_template": format!("{{{{ value_json.get('{prop_k}') }}}}"),
                "device": dev_block,
            });
            msgs.push((s_topic, serde_json::to_vec(&s_payload).unwrap_or_default()));
        }
    }
    msgs
}

fn collect_discovery_updates(
    settings: &HaBridgeSettings,
    store: &HubStore,
    observed_by_did: &HashMap<String, Vec<String>>,
    discovery_hashes: &mut HashMap<String, [u8; 32]>,
    by_did: &mut HashMap<String, HaDeviceMeta>,
    by_node: &mut HashMap<String, String>,
) -> Vec<(String, Vec<u8>)> {
    let mut devices = collect_ha_devices(store);
    let mut pending = Vec::new();
    for mut dev in devices.drain(..) {
        dev.state_topic = format!("{}/{}/{}/state", settings.topic_prefix, dev.proto, dev.node_id);
        let obs = observed_by_did.get(&dev.did).map(|v| v.as_slice());
        for (dtopic, dpayload) in build_discovery_messages(settings, &dev, obs) {
            let digest = sha256_bytes(&dpayload);
            if discovery_hashes.get(&dtopic) != Some(&digest) {
                if discovery_hashes.len() >= MAX_HA_DISCOVERY_HASHES
                    && !discovery_hashes.contains_key(&dtopic)
                {
                    discovery_hashes.clear();
                }
                discovery_hashes.insert(dtopic.clone(), digest);
                pending.push((dtopic, dpayload));
            }
        }
        if by_node.contains_key(&dev.node_id) || by_node.len() < MAX_HA_CACHED_DEVICES {
            by_node.insert(dev.node_id.clone(), dev.did.clone());
        }
        if by_did.contains_key(&dev.did) || by_did.len() < MAX_HA_CACHED_DEVICES {
            by_did.insert(dev.did.clone(), dev);
        }
    }
    pending
}

fn snapshot_observed_keys(state_cache: &HashMap<String, Map<String, Value>>) -> HashMap<String, Vec<String>> {
    state_cache
        .iter()
        .map(|(did, props)| (did.clone(), props.keys().cloned().collect()))
        .collect()
}

async fn emit_discovery_updates<S: AsyncWrite + Unpin>(
    stream: &mut S,
    updates: Vec<(String, Vec<u8>)>,
    ha_stats: &Arc<HaMqttStats>,
) -> Result<usize> {
    let mut emitted = 0usize;
    let mut batch_buf = Vec::with_capacity(4096);
    for (dtopic, dpayload) in updates {
        batch_buf.extend_from_slice(&encode_mqtt_publish_ex(&dtopic, &dpayload, 0, None, true)?);
        emitted += 1;
        ha_stats.published.fetch_add(1, Ordering::Relaxed);
        if batch_buf.len() >= 16384 {
            mqtt_write_timed(stream, &batch_buf).await?;
            batch_buf.clear();
        }
    }
    if !batch_buf.is_empty() {
        mqtt_write_timed(stream, &batch_buf).await?;
    }
    Ok(emitted)
}

/// Run the supervised HA MQTT Discovery client loop until cancelled.
pub async fn run_ha_mqtt_bridge(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    ha_stats: Arc<HaMqttStats>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut backoff = Duration::from_secs(3);
    ha_stats.connected.store(false, Ordering::Relaxed);

    while !cancel.is_cancelled() {
        let cfg_c = Arc::clone(&cfg);
        let settings = tokio::task::spawn_blocking(move || HaBridgeSettings::load(&cfg_c))
            .await
            .unwrap_or_else(|_| HaBridgeSettings::load(&cfg));
        let offline = cfg.read().unwrap_or_else(|e| e.into_inner()).offline_barrier();
        if offline && settings.host != "127.0.0.1" && settings.host != "localhost" {
            *ha_stats.last_error.write().unwrap_or_else(|e| e.into_inner()) = "offline barrier active".into();
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
            }
        }
        let sess_start = tokio::time::Instant::now();
        match run_ha_mqtt_session(&settings, &bus, &store, &mesh_cmd_bus, &ha_stats, cancel.clone()).await {
            Ok(()) => break,
            Err(e) => {
                ha_stats.connected.store(false, Ordering::Relaxed);
                *ha_stats.last_error.write().unwrap_or_else(|e| e.into_inner()) = e.to_string();
                tracing::debug!(broker = %settings.host, port = settings.port, error = %e, "HA MQTT session ended");
                if sess_start.elapsed() >= Duration::from_secs(30) {
                    backoff = Duration::from_secs(3);
                }
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }

    ha_stats.connected.store(false, Ordering::Relaxed);
    Ok(())
}

async fn run_ha_mqtt_session(
    settings: &HaBridgeSettings,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    ha_stats: &Arc<HaMqttStats>,
    cancel: CancellationToken,
) -> Result<()> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((settings.host.as_str(), settings.port)),
    )
    .await??;
    let _ = tcp.set_nodelay(true);

    if settings.tls {
        let tls_cfg = build_tls_client_config()?;
        let connector = TlsConnector::from(tls_cfg);
        let sname = ServerName::try_from(settings.host.clone())
            .map_err(|_| anyhow::anyhow!("invalid MQTT TLS host {}", settings.host))?;
        let stream = tokio::time::timeout(Duration::from_secs(6), connector.connect(sname, tcp)).await??;
        serve_mqtt_io(stream, settings, bus, store, mesh_cmd_bus, ha_stats, cancel).await
    } else {
        serve_mqtt_io(tcp, settings, bus, store, mesh_cmd_bus, ha_stats, cancel).await
    }
}

async fn mqtt_write_timed<S: AsyncWrite + Unpin>(stream: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(stream, buf, Duration::from_secs(5), "HA MQTT").await
}

mod part_1;
#[allow(unused_imports)]
use self::part_1::serve_mqtt_io;
pub(crate) use self::part_1::should_publish_ha_telemetry;
#[allow(unused_imports)]
use self::part_1::parse_ha_set_payload;

#[cfg(test)]
mod tests;
