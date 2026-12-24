#![allow(unused_imports)]
use super::*;


pub(super) async fn serve_mqtt_io<S: AsyncRead + AsyncWrite + Unpin>(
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
    let (mut iot_rx, iot_drops) = bus.subscribe_tracked("local/appMsg/notify/iot/#", 1024);
    let mut last_iot_drops = 0u64;
    let mut pending_state_resync = false;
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
                match evaluate_ha_iot_lag(&iot_drops, &mut last_iot_drops) {
                    (HaLagAction::Reconnect, delta) => {
                        bail!("HA MQTT IoT subscriber severely lagged ({delta} dropped); forcing clean resync reconnect");
                    }
                    (HaLagAction::Resync, delta) => {
                        tracing::warn!(dropped = delta, "HA MQTT IoT subscriber lagged; republishing retained state cache");
                        pending_state_resync = true;
                    }
                    (HaLagAction::None, _) => {}
                }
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
                if pending_state_resync {
                    for (topic, payload) in collect_retained_state_resync(&by_did, &state_cache, &settings.topic_prefix) {
                        mqtt_write_timed(
                            &mut stream,
                            &encode_mqtt_publish_ex(&topic, &payload, 0, None, true)?,
                        )
                        .await?;
                        ha_stats.published.fetch_add(1, Ordering::Relaxed);
                    }
                    pending_state_resync = false;
                }
            }
            Some(msg) = iot_rx.recv() => {
                match evaluate_ha_iot_lag(&iot_drops, &mut last_iot_drops) {
                    (HaLagAction::Reconnect, delta) => {
                        bail!("HA MQTT IoT subscriber severely lagged ({delta} dropped); forcing clean resync reconnect");
                    }
                    (HaLagAction::Resync, delta) => {
                        tracing::warn!(dropped = delta, "HA MQTT IoT subscriber lagged; scheduling retained state resync");
                        pending_state_resync = true;
                    }
                    (HaLagAction::None, _) => {}
                }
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
                                        if discovery_hashes.len() >= MAX_HA_DISCOVERY_HASHES
                                            && !discovery_hashes.contains_key(&dtopic)
                                        {
                                            discovery_hashes.clear();
                                        }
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

pub(super) fn parse_ha_set_payload(did: &str, payload: &[u8]) -> Option<MeshOp> {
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
        let siid = match act.get("siid") {
            None => 2u8,
            Some(x) => u8::try_from(x.as_u64()?).ok().filter(|&n| n >= 1)?,
        };
        let aiid = match act.get("aiid") {
            None => 1u8,
            Some(x) => u8::try_from(x.as_u64()?).ok().filter(|&n| n >= 1)?,
        };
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
    let siid = u8::try_from(v.get("siid")?.as_u64()?).ok().filter(|&n| n >= 1)?;
    let piid = u8::try_from(v.get("piid")?.as_u64()?).ok().filter(|&n| n >= 1)?;
    let value = v.get("value")?.clone();
    Some(MeshOp::Set {
        did: did.to_string(),
        siid,
        piid,
        value,
        ack: true,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HaLagAction {
    None,
    Resync,
    Reconnect,
}

const HA_SEVERE_LAG_THRESHOLD: u64 = 4096;

pub(super) fn evaluate_ha_iot_lag(
    iot_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
) -> (HaLagAction, u64) {
    let cur = iot_drops.load(Ordering::Relaxed);
    let delta = cur.saturating_sub(*last_drops);
    *last_drops = cur;
    if delta == 0 {
        (HaLagAction::None, 0)
    } else if delta >= HA_SEVERE_LAG_THRESHOLD {
        (HaLagAction::Reconnect, delta)
    } else {
        (HaLagAction::Resync, delta)
    }
}

pub(super) fn collect_retained_state_resync(
    by_did: &HashMap<String, HaDeviceMeta>,
    state_cache: &HashMap<String, Map<String, Value>>,
    topic_prefix: &str,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(state_cache.len());
    for (did, props) in state_cache {
        if props.is_empty() {
            continue;
        }
        let Ok(payload) = serde_json::to_vec(props) else {
            continue;
        };
        let topic = by_did
            .get(did)
            .map(|m| m.state_topic.clone())
            .unwrap_or_else(|| {
                let proto = if did.starts_with("blt.") { "ble" } else { "mesh" };
                format!("{topic_prefix}/{proto}/{}/state", anonymize_node_id(did))
            });
        out.push((topic, payload));
    }
    out
}
