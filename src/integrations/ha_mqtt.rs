//! Home Assistant MQTT Auto-Discovery & Mesh Bidirectional Control Bridge (`features.ha_mqtt`).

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

impl HaMqttStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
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
            discovery_prefix: if def_disc.is_empty() {
                "homeassistant".to_string()
            } else {
                def_disc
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
                if let Some(d) = obj.get("discovery_prefix").and_then(|v| v.as_str()).filter(|v| !v.trim().is_empty()) {
                    s.discovery_prefix = d.trim().to_string();
                }
                if let Some(tp) = obj.get("topic_prefix").and_then(|v| v.as_str()).filter(|v| !v.trim().is_empty()) {
                    s.topic_prefix = tp.trim().to_string();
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

const MAX_HA_CACHED_DEVICES: usize = 4096;

async fn mqtt_write_timed<S: AsyncWrite + Unpin>(stream: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(stream, buf, Duration::from_secs(5), "HA MQTT").await
}

async fn serve_mqtt_io<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    settings: &HaBridgeSettings,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    ha_stats: &Arc<HaMqttStats>,
    cancel: CancellationToken,
) -> Result<()> {
    let avail_topic = format!("{}/bridge/availability", settings.topic_prefix);
    let user_opt = (!settings.username.is_empty()).then_some(settings.username.as_str());
    let pw_opt = (!settings.password.is_empty()).then_some(settings.password.as_str());
    let conn_pkt = encode_mqtt_connect_with_will(
        "xiaomihub-native-ha",
        user_opt,
        pw_opt,
        60,
        Some((&avail_topic, b"offline", true)),
    )?;
    mqtt_write_timed(&mut stream, &conn_pkt).await?;

    let mut rx_buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];

    // Wait for CONNACK
    let connack_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if let Some((pkt, used)) = decode_mqtt_packet(&rx_buf)? {
            rx_buf.drain(..used);
            match pkt {
                MqttPacket::ConnAck { code: 0 } => break,
                MqttPacket::ConnAck { code } => bail!("HA MQTT CONNACK rejected code={code}"),
                _ => bail!("expected CONNACK from HA MQTT broker"),
            }
        }
        let rem = connack_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("HA MQTT CONNACK timeout");
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp)).await??;
        if n == 0 {
            bail!("HA MQTT broker closed before CONNACK");
        }
        if rx_buf.len() + n > 512 * 1024 {
            bail!("HA MQTT rx buffer overflow");
        }
        rx_buf.extend_from_slice(&tmp[..n]);
    }

    ha_stats.connected.store(true, Ordering::Relaxed);
    *ha_stats.last_error.write().unwrap_or_else(|e| e.into_inner()) = String::new();

    // Publish online status & subscribe inbound mesh control topic
    mqtt_write_timed(
        &mut stream,
        &encode_mqtt_publish_ex(&avail_topic, b"online", 0, None, true)?,
    )
    .await?;
    let sub_filter = format!("{}/mesh/+/set", settings.topic_prefix);
    mqtt_write_timed(
        &mut stream,
        &encode_mqtt_packet(&MqttPacket::Subscribe {
            packet_id: 1,
            filters: vec![sub_filter],
        })?,
    )
    .await?;

    // Emit discovery configs & build node_id -> HaDeviceMeta index (tracking SHA-256 hashes for metadata updates)
    let mut discovery_hashes: HashMap<String, [u8; 32]> = HashMap::new();
    let mut by_did: HashMap<String, HaDeviceMeta> = HashMap::new();
    let mut by_node: HashMap<String, String> = HashMap::new();
    let (init_updates, next_hashes, next_by_did, next_by_node) = {
        let st_c = Arc::clone(store);
        let settings_c = settings.clone();
        let mut h = std::mem::take(&mut discovery_hashes);
        let mut bd = std::mem::take(&mut by_did);
        let mut bn = std::mem::take(&mut by_node);
        let empty_obs = HashMap::new();
        tokio::task::spawn_blocking(move || {
            let upd = collect_discovery_updates(&settings_c, &st_c, &empty_obs, &mut h, &mut bd, &mut bn);
            (upd, h, bd, bn)
        })
        .await
        .unwrap_or_default()
    };
    discovery_hashes = next_hashes;
    by_did = next_by_did;
    by_node = next_by_node;
    emit_discovery_updates(&mut stream, init_updates, ha_stats).await?;
    ha_stats
        .entities_discovered
        .store(discovery_hashes.len(), Ordering::Relaxed);

    let mesh_cmd_prefix = format!("{}/mesh/", settings.topic_prefix);
    let mut iot_rx = bus.subscribe("local/appMsg/notify/iot/#");
    let mut state_cache: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut telemetry_gate = mesh_core::telemetry::TelemetryGate::new(1024, 60.0);
    let gate_epoch = std::time::Instant::now();
    let mut ping_tick = tokio::time::interval(Duration::from_secs(30));
    ping_tick.tick().await;
    let mut discovery_tick = tokio::time::interval(Duration::from_secs(60));
    discovery_tick.tick().await;
    let mut last_rx = tokio::time::Instant::now();
    let mut ping_deadline: Option<tokio::time::Instant> = None;

    loop {
        while let Some((pkt, used)) = decode_mqtt_packet(&rx_buf)? {
            if used == rx_buf.len() {
                rx_buf.clear();
            } else {
                rx_buf.drain(..used);
            }
            match pkt {
                MqttPacket::Publish {
                    topic,
                    payload,
                    qos,
                    packet_id,
                } => {
                    if qos == 1 {
                        if let Some(pid) = packet_id {
                            if let Ok(ack) = encode_mqtt_packet(&MqttPacket::PubAck { packet_id: pid }) {
                                let _ = mqtt_write_timed(&mut stream, &ack).await;
                            }
                        }
                    }
                    if let Some(node_id) = topic
                        .strip_prefix(&mesh_cmd_prefix)
                        .and_then(|r| r.strip_suffix("/set"))
                    {
                        if let Some(did) = by_node.get(node_id).cloned() {
                            if let Some(op) = parse_ha_set_payload(&did, &payload) {
                                ha_stats.commands_rx.fetch_add(1, Ordering::Relaxed);
                                match mesh_cmd_bus.dispatch(op).await {
                                    Ok(()) => {
                                        ha_stats.commands_ok.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(e) => {
                                        ha_stats.commands_failed.fetch_add(1, Ordering::Relaxed);
                                        *ha_stats.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                                            e.to_string();
                                        tracing::warn!(did = %did, error = %e, "HA MQTT Mesh command failed");
                                    }
                                }
                            }
                        }
                    }
                }
                MqttPacket::PingReq => {
                    mqtt_write_timed(&mut stream, &encode_mqtt_packet(&MqttPacket::PingResp)?).await?;
                }
                MqttPacket::PingResp => {
                    ping_deadline = None;
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        let rx_deadline = last_rx + Duration::from_secs(75);
        let watchdog_deadline = ping_deadline.map(|p| p.min(rx_deadline)).unwrap_or(rx_deadline);

        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    if let Ok(p) = encode_mqtt_publish_ex(&avail_topic, b"offline", 0, None, true) {
                        let _ = stream.write_all(&p).await;
                    }
                    if let Ok(d) = encode_mqtt_packet(&MqttPacket::Disconnect) {
                        let _ = stream.write_all(&d).await;
                    }
                })
                .await;
                return Ok(());
            }
            _ = tokio::time::sleep_until(watchdog_deadline) => {
                bail!("HA MQTT keepalive/PINGRESP timeout");
            }
            _ = ping_tick.tick() => {
                mqtt_write_timed(&mut stream, &encode_mqtt_packet(&MqttPacket::PingReq)?).await?;
                if ping_deadline.is_none() {
                    ping_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(20));
                }
            }
            _ = discovery_tick.tick() => {
                let st_c = Arc::clone(store);
                let settings_c = settings.clone();
                let obs_snap = snapshot_observed_keys(&state_cache);
                let mut h = std::mem::take(&mut discovery_hashes);
                let mut bd = std::mem::take(&mut by_did);
                let mut bn = std::mem::take(&mut by_node);
                let (updates, next_h, next_bd, next_bn) = tokio::task::spawn_blocking(move || {
                    let upd = collect_discovery_updates(&settings_c, &st_c, &obs_snap, &mut h, &mut bd, &mut bn);
                    (upd, h, bd, bn)
                })
                .await
                .unwrap_or_default();
                discovery_hashes = next_h;
                by_did = next_bd;
                by_node = next_bn;
                if !updates.is_empty() {
                    emit_discovery_updates(&mut stream, updates, ha_stats).await?;
                    ha_stats
                        .entities_discovered
                        .store(discovery_hashes.len(), Ordering::Relaxed);
                }
            }
            Some(msg) = iot_rx.recv() => {
                if let Ok(ev) = serde_json::from_slice::<IotNotifyMsg<'_>>(&msg.payload) {
                    let did_str = ev.did.as_ref();
                    if !did_str.is_empty() && ev.siid > 0 && ev.piid > 0 {
                        let should_emit = should_publish_ha_telemetry(
                            &mut telemetry_gate,
                            did_str,
                            ev.siid,
                            ev.piid,
                            &ev.value,
                            gate_epoch.elapsed().as_secs_f64(),
                        );
                        let prop_key = format!("p_{}_{}", ev.siid, ev.piid);
                        let is_new_prop = state_cache
                            .get(did_str)
                            .is_none_or(|m| !m.contains_key(&prop_key));
                        if !should_emit && !is_new_prop {
                            if let Some(entry) = state_cache.get_mut(did_str) {
                                if entry.contains_key(&prop_key) || entry.len() < 128 {
                                    entry.insert(prop_key, ev.value);
                                }
                                continue;
                            }
                        }
                        let st_topic_buf;
                        let st_topic = if let Some(meta) = by_did.get(did_str) {
                            meta.state_topic.as_str()
                        } else {
                            let node_id = anonymize_node_id(did_str);
                            let proto = if did_str.starts_with("blt.") { "ble" } else { "mesh" };
                            let state_topic = format!("{}/{}/{}/state", settings.topic_prefix, proto, node_id);
                            if by_did.len() < MAX_HA_CACHED_DEVICES {
                                let did_owned = did_str.to_string();
                                if by_node.len() < MAX_HA_CACHED_DEVICES {
                                    by_node.entry(node_id.clone()).or_insert_with(|| did_owned.clone());
                                }
                                let meta = by_did.entry(did_owned.clone()).or_insert_with(|| HaDeviceMeta {
                                    did: did_owned,
                                    node_id: node_id.clone(),
                                    name: node_id,
                                    model: String::new(),
                                    proto,
                                    state_topic,
                                });
                                st_topic_buf = meta.state_topic.clone();
                            } else {
                                st_topic_buf = state_topic;
                            }
                            st_topic_buf.as_str()
                        };
                        let st_topic_owned = st_topic.to_string();

                        let cached_bytes = if let Some(entry) = state_cache.get_mut(did_str) {
                            if entry.contains_key(&prop_key) || entry.len() < 128 {
                                entry.insert(prop_key, ev.value);
                            }
                            serde_json::to_vec(entry).ok()
                        } else if state_cache.len() < MAX_HA_CACHED_DEVICES {
                            let entry = state_cache.entry(did_str.to_string()).or_default();
                            entry.insert(prop_key, ev.value);
                            serde_json::to_vec(entry).ok()
                        } else {
                            let mut one = Map::new();
                            one.insert(prop_key, ev.value);
                            serde_json::to_vec(&one).ok()
                        };

                        if is_new_prop {
                            if let (Some(meta), Some(props)) = (by_did.get(did_str), state_cache.get(did_str)) {
                                let obs_keys: Vec<String> = props.keys().cloned().collect();
                                let mut dyn_updates = Vec::new();
                                for (dtopic, dpayload) in build_discovery_messages(settings, meta, Some(&obs_keys)) {
                                    let digest = sha256_bytes(&dpayload);
                                    if discovery_hashes.get(&dtopic) != Some(&digest) {
                                        discovery_hashes.insert(dtopic.clone(), digest);
                                        dyn_updates.push((dtopic, dpayload));
                                    }
                                }
                                if !dyn_updates.is_empty() {
                                    emit_discovery_updates(&mut stream, dyn_updates, ha_stats).await?;
                                    ha_stats
                                        .entities_discovered
                                        .store(discovery_hashes.len(), Ordering::Relaxed);
                                }
                            }
                        }

                        if let Some(st_bytes) = cached_bytes {
                            mqtt_write_timed(
                                &mut stream,
                                &encode_mqtt_publish_ex(&st_topic_owned, &st_bytes, 0, None, true)?,
                            )
                            .await?;
                            ha_stats.published.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            n_res = stream.read(&mut tmp) => {
                let n = n_res?;
                if n == 0 {
                    bail!("HA MQTT broker EOF");
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() + n > 512 * 1024 {
                    bail!("HA MQTT rx buffer overflow");
                }
                rx_buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

/// Suppress sub-deadband BLE numeric jitter (`SENSOR_SIID == 90`) within a 60s window
/// while passing first-sight readings, significant shifts, and all discrete/control states immediately.
pub(crate) fn should_publish_ha_telemetry(
    gate: &mut mesh_core::telemetry::TelemetryGate,
    did: &str,
    siid: u64,
    piid: u64,
    val: &Value,
    now_s: f64,
) -> bool {
    if siid != 90 {
        return true;
    }
    let dev_cls = match piid {
        1 => "temperature",
        2 => "humidity",
        3 => "battery",
        4 => "illuminance",
        11 => "signal_strength",
        _ => return true,
    };
    let Some(num) = val.as_f64() else {
        return true;
    };
    if !num.is_finite() {
        return true;
    }
    let key = format!("{did}:{siid}:{piid}");
    gate.should_emit(&key, dev_cls, num, now_s)
}

fn parse_ha_set_payload(did: &str, payload: &[u8]) -> Option<MeshOp> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.eq_ignore_ascii_case("ON") || text.eq_ignore_ascii_case("TRUE") || text == "1" {
        return Some(MeshOp::Set {
            did: did.to_string(),
            siid: 2,
            piid: 1,
            value: Value::Bool(true),
            ack: true,
        });
    }
    if text.eq_ignore_ascii_case("OFF") || text.eq_ignore_ascii_case("FALSE") || text == "0" {
        return Some(MeshOp::Set {
            did: did.to_string(),
            siid: 2,
            piid: 1,
            value: Value::Bool(false),
            ack: true,
        });
    }
    let v: Value = serde_json::from_str(text).ok()?;
    if let Some(act) = v.get("action").and_then(|x| x.as_object()) {
        let siid = act.get("siid").and_then(|x| x.as_u64()).unwrap_or(2) as u8;
        let aiid = act.get("aiid").and_then(|x| x.as_u64()).unwrap_or(1) as u8;
        let in_params = act
            .get("in")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        return Some(MeshOp::Action {
            did: did.to_string(),
            siid,
            aiid,
            in_params,
        });
    }
    if let Some(on) = v.get("on").and_then(|x| x.as_bool()) {
        return Some(MeshOp::Set {
            did: did.to_string(),
            siid: 2,
            piid: 1,
            value: Value::Bool(on),
            ack: true,
        });
    }
    let siid = v.get("siid").and_then(|x| x.as_u64())? as u8;
    let piid = v.get("piid").and_then(|x| x.as_u64())? as u8;
    let value = v.get("value")?.clone();
    Some(MeshOp::Set {
        did: did.to_string(),
        siid,
        piid,
        value,
        ack: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DeviceRecord;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn ha_mqtt_discovery_publish_and_inbound_mesh_set() {
        let root = std::env::temp_dir().join(format!("xh_hamqtt_{}", std::process::id()));
        let store = Arc::new(HubStore::open(&root).unwrap());
        store
            .upsert_device(&DeviceRecord {
                did: "mesh.dev.1".into(),
                dev_name: "Hall Light".into(),
                connect_type: "16".into(),
                pdid: "3169".into(),
                model: "yeelink.light.mesh".into(),
                online: "1".into(),
                ..Default::default()
            })
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let seen_topics = Arc::new(RwLock::new(Vec::<(String, String)>::new()));
        let seen_c = Arc::clone(&seen_topics);
        let node_id = anonymize_node_id("mesh.dev.1");
        let cmd_topic = format!("xiaomihub/mesh/{node_id}/set");

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut sent_cmd = false;
            for _ in 0..10 {
                let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                while let Some((pkt, used)) = decode_mqtt_packet(&buf).unwrap() {
                    buf.drain(..used);
                    match pkt {
                        MqttPacket::Connect { .. } => {
                            s.write_all(&encode_mqtt_packet(&MqttPacket::ConnAck { code: 0 }).unwrap())
                                .await
                                .unwrap();
                        }
                        MqttPacket::Subscribe { packet_id, .. } => {
                            s.write_all(
                                &encode_mqtt_packet(&MqttPacket::SubAck {
                                    packet_id,
                                    codes: vec![0],
                                })
                                .unwrap(),
                            )
                            .await
                            .unwrap();
                        }
                        MqttPacket::Publish { topic, payload, .. } => {
                            seen_c
                                .write()
                                .unwrap()
                                .push((topic, String::from_utf8_lossy(&payload).into_owned()));
                            if !sent_cmd && seen_c.read().unwrap().iter().any(|(t, _)| t.ends_with("/config")) {
                                sent_cmd = true;
                                s.write_all(
                                    &encode_mqtt_publish_ex(&cmd_topic, b"ON", 0, None, false).unwrap(),
                                )
                                .await
                                .unwrap();
                            }
                        }
                        _ => {}
                    }
                }
            }
        });

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.ha_mqtt.broker_host = "127.0.0.1".into();
        cfg.ha_mqtt.broker_port = port;
        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let ha_stats = HaMqttStats::new();
        let mesh_bus = MeshCommandBus::new();
        let (mtx, mut mrx) = mpsc::channel(8);
        mesh_bus.attach(Some(mtx));

        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let st = Arc::clone(&store);
            let mb = Arc::clone(&mesh_bus);
            let hs = Arc::clone(&ha_stats);
            let t = tok.clone();
            async move {
                let _ = run_ha_mqtt_bridge(c, b, st, mb, hs, t).await;
            }
        });

        // Receive dispatched MeshOp::Set from inbound HA MQTT "ON" command
        let env = tokio::time::timeout(Duration::from_secs(3), mrx.recv())
            .await
            .unwrap()
            .unwrap();
        match env.op {
            MeshOp::Set { did, siid, piid, value, .. } => {
                assert_eq!(did, "mesh.dev.1");
                assert_eq!((siid, piid), (2, 1));
                assert_eq!(value, Value::Bool(true));
            }
            _ => panic!("expected MeshOp::Set"),
        }
        if let Some(tx) = env.reply {
            let _ = tx.send(Ok(()));
        }

        // Publish live state event via MipsBus and observe MQTT publish
        bus.publish(
            "local/appMsg/notify/iot/mesh.dev.1",
            br#"{"did":"mesh.dev.1","siid":2,"piid":1,"value":true}"#.to_vec(),
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        assert!(ha_stats.connected.load(Ordering::Relaxed));
        assert_eq!(ha_stats.commands_rx.load(Ordering::Relaxed), 1);
        assert!(seen_topics.read().unwrap().iter().any(|(t, v)| t.ends_with("/availability") && v == "online"));
        assert!(seen_topics.read().unwrap().iter().any(|(t, _)| t.contains("/switch/")));
        assert!(seen_topics.read().unwrap().iter().any(|(t, v)| t.ends_with("/state") && v.contains("p_2_1")));

        tok.cancel();
        let _ = h.await;
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ha_mqtt_telemetry_gate_suppresses_ble_jitter_and_passes_discrete_states() {
        let mut gate = mesh_core::telemetry::TelemetryGate::new(64, 60.0);
        // First reading always emits
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 1, &json!(23.4), 0.0));
        // 0.1 C jitter within 60s suppressed
        assert!(!should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 1, &json!(23.5), 12.0));
        // >= 0.15 C change emits immediately
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 1, &json!(23.6), 20.0));
        // RSSI 2 dBm jitter suppressed; 4 dBm shift emits
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 11, &json!(-65), 1.0));
        assert!(!should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 11, &json!(-67), 8.0));
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.ht", 90, 11, &json!(-70), 15.0));
        // Discrete binary / Mesh switch states never suppressed
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.door", 90, 5, &json!(true), 2.0));
        assert!(should_publish_ha_telemetry(&mut gate, "blt.3.door", 90, 5, &json!(true), 3.0));
        assert!(should_publish_ha_telemetry(&mut gate, "mesh.lamp", 2, 1, &json!(true), 4.0));
    }

    #[test]
    fn ha_mqtt_discovery_republishes_on_metadata_change() {
        let root = std::env::temp_dir().join(format!("xh_hamqtt_meta_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = HubStore::open(&root).unwrap();
        let settings = HaBridgeSettings {
            host: "127.0.0.1".into(),
            port: 1883,
            username: String::new(),
            password: String::new(),
            tls: false,
            discovery_prefix: "homeassistant".into(),
            topic_prefix: "xiaomihub".into(),
        };
        let mut hashes = HashMap::new();
        let mut by_did = HashMap::new();
        let mut by_node = HashMap::new();
        let empty_obs = HashMap::new();

        store
            .upsert_device(&DeviceRecord {
                did: "mesh.meta.1".into(),
                dev_name: "Old Name".into(),
                connect_type: "16".into(),
                pdid: "3169".into(),
                model: "yeelink.light.old".into(),
                online: "1".into(),
                ..Default::default()
            })
            .unwrap();

        let first = collect_discovery_updates(&settings, &store, &empty_obs, &mut hashes, &mut by_did, &mut by_node);
        assert_eq!(first.len(), 1);
        let p1 = String::from_utf8_lossy(&first[0].1);
        assert!(p1.contains("Old Name"));
        assert!(p1.contains("yeelink.light.old"));

        // Unchanged metadata must not re-publish
        let second = collect_discovery_updates(&settings, &store, &empty_obs, &mut hashes, &mut by_did, &mut by_node);
        assert!(second.is_empty());

        // Updated name/model must re-publish retained discovery with new metadata
        store
            .upsert_device(&DeviceRecord {
                did: "mesh.meta.1".into(),
                dev_name: "New Name".into(),
                connect_type: "16".into(),
                pdid: "3169".into(),
                model: "yeelink.light.new".into(),
                online: "1".into(),
                ..Default::default()
            })
            .unwrap();
        let third = collect_discovery_updates(&settings, &store, &empty_obs, &mut hashes, &mut by_did, &mut by_node);
        assert_eq!(third.len(), 1);
        let p3 = String::from_utf8_lossy(&third[0].1);
        assert!(p3.contains("New Name"));
        assert!(p3.contains("yeelink.light.new"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ha_mqtt_capability_driven_ble_and_mesh_discovery() {
        let settings = HaBridgeSettings {
            host: "127.0.0.1".into(),
            port: 1883,
            username: String::new(),
            password: String::new(),
            tls: false,
            discovery_prefix: "homeassistant".into(),
            topic_prefix: "xiaomihub".into(),
        };
        // Door magnet BLE sensor emits ONLY opening + battery + rssi (3 entities, NOT 9)
        let door_dev = HaDeviceMeta {
            did: "blt.3.door1".into(),
            node_id: anonymize_node_id("blt.3.door1"),
            name: "Front Door".into(),
            model: "isa.magnet.dw2hl".into(),
            proto: "ble",
            state_topic: "xiaomihub/ble/xh_1/state".into(),
        };
        let door_msgs = build_discovery_messages(&settings, &door_dev, None);
        assert_eq!(door_msgs.len(), 3);
        assert!(door_msgs.iter().any(|(t, _)| t.ends_with("/opening/config")));
        assert!(!door_msgs.iter().any(|(t, _)| t.ends_with("/temperature/config")));

        // Mesh dimmer dynamically emits brightness & color_temp once observed
        let mesh_dev = HaDeviceMeta {
            did: "mesh.light.1".into(),
            node_id: anonymize_node_id("mesh.light.1"),
            name: "Ceiling Lamp".into(),
            model: "yeelink.light.ml2".into(),
            proto: "mesh",
            state_topic: "xiaomihub/mesh/xh_2/state".into(),
        };
        let obs = vec!["p_2_1".to_string(), "p_2_2".to_string(), "p_2_3".to_string()];
        let mesh_msgs = build_discovery_messages(&settings, &mesh_dev, Some(&obs));
        assert_eq!(mesh_msgs.len(), 3);
        assert!(mesh_msgs.iter().any(|(t, _)| t.ends_with("/brightness/config")));
        assert!(mesh_msgs.iter().any(|(t, _)| t.ends_with("/color_temp/config")));
    }
}
