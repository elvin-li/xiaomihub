#![allow(unused_imports)]
use super::*;


pub(super) async fn handle_save_ha_bridge(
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
        if !host.is_empty() { g.ha_mqtt.broker_host = host.clone(); }
        g.ha_mqtt.broker_port = port as u16;
        g.ha_mqtt.username = username.clone();
        if !password.is_empty() { g.ha_mqtt.password = password.clone(); }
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

pub(super) async fn handle_ha_mesh_cmd(
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    body: &Map<String, Value>,
) -> Response<Full<Bytes>> {
    let did = opt_str(body, "did");
    if did.is_empty() {
        return json_resp_val(StatusCode::BAD_REQUEST, &json!({"code": 400, "error": "did required"}));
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
        let ins = body.get("in").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        MeshOp::Action { did, siid, aiid, in_params: ins }
    } else if let Some(val) = body.get("value") {
        let Some(piid) = parse_miot_id(body, "piid", 1) else {
            return json_resp_val(
                StatusCode::BAD_REQUEST,
                &json!({"code": 400, "error": "piid must be in 1..=255"}),
            );
        };
        MeshOp::Set { did, siid, piid, value: val.clone(), ack: true }
    } else if let Some(on_v) = body.get("on") {
        let on_b = on_v.as_bool().unwrap_or(false);
        MeshOp::Set { did, siid, piid: 1, value: Value::Bool(on_b), ack: true }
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
            json_resp_val(StatusCode::SERVICE_UNAVAILABLE, &json!({"code": 503, "error": "mesh command dispatch failed"}))
        }
    }
}

pub(super) fn valid_unix_socket_path(sock: &str, data_dir: &Path) -> bool {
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
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
    {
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

pub(super) async fn handle_save_unihome_link(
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

    if !(0..=65535).contains(&tcp_port) || host.parse::<std::net::IpAddr>().is_err() {
        return json_resp_val(
            StatusCode::BAD_REQUEST,
            &json!({"code": 400, "error": "invalid host, tcp_port, or socket_path"}),
        );
    }

    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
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
    let key_res = tokio::task::spawn_blocking(move || -> Result<String, Box<Response<Full<Bytes>>>> {
        let mut stored = read_json_object(&link_path);
        let key = if clear_key {
            String::new()
        } else if !key_in.is_empty() {
            key_in
        } else {
            opt_str(&stored, "key")
        };

        let effective_host = if key.is_empty() && !host_c.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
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

    let effective_host = if key.is_empty() && !host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_save_offline_keys(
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
    let imp_in = opt_str(body, "import_json");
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
        } else if !net_in.is_empty() || !app_in.is_empty() || parsed_imp.is_some() {
            let upd = st_c.update_offline_keys(|okeys| {
                if !net_in.is_empty() {
                    okeys.mesh_netkey = net_in;
                }
                if !app_in.is_empty() {
                    okeys.mesh_appkey = app_in;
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
        (g.core.offline_floor != old_offline, old_cloud_ot, g.features.clone())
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

pub(super) async fn handle_geek_passcode(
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
        Err(e) => {
            tracing::warn!(error = %e, "geek passcode task failed");
            json_resp_val(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"code": 500, "error": "internal error"}),
            )
        }
    }
}
