#![allow(unused_imports)]
use super::*;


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
        let user_eff = if user.is_empty() { "admin" } else { user.as_str() };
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

pub(super) fn valid_did(did: &str) -> bool {
    !did.is_empty() && did.len() <= 20 && did.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub(super) async fn handle_save_identity(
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
            (StatusCode::SERVICE_UNAVAILABLE, json!({"code": 503, "error": "write dinfo failed"}))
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
                (StatusCode::SERVICE_UNAVAILABLE, json!({"code": 503, "error": "write secrets failed"}))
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
            if let Err(e) = atomic_write_bytes(&cur.join("luci_password"), format!("{pw_c}\n").as_bytes(), 0o600) {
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
        Err((StatusCode::INTERNAL_SERVER_ERROR, json!({"code": 500, "error": "internal error"})))
    });
    if let Err((code, val)) = io_res {
        return json_resp_val(code, &val);
    }

    let snap_cfg = {
        let mut g = cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        if body.contains_key("did") { g.identity.did = did.clone(); }
        if body.contains_key("mac") { g.identity.mac = mac.clone(); }
        if !model.is_empty() { g.identity.model = model.clone(); }
        if !miot_key.is_empty() { g.identity.miot_key = miot_key.clone(); }
        if !token.is_empty() { g.identity.token = token.clone(); }
        if !luci_pw.is_empty() { g.identity.admin_password = luci_pw.clone(); }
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
        if body.contains_key("did") { g.identity.did = did; }
        if body.contains_key("mac") { g.identity.mac = mac; }
        if !model.is_empty() { g.identity.model = model; }
        if !miot_key.is_empty() { g.identity.miot_key = miot_key; }
        if !token.is_empty() { g.identity.token = token; }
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
        (id_chg, pw_chg)
    };
    if pw_changed {
        stoks.lock().await.clear();
    }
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

pub(super) async fn handle_mesh_reset(cfg: &Arc<RwLock<NativeConfig>>) -> Response<Full<Bytes>> {
    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();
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

pub(super) fn ble_features_fp(f: &crate::config::FeatureFlags) -> u64 {
    crate::ble::features_bitmask(f)
}

pub(super) async fn handle_save_ble_gateway(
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
        stored.insert("mesh_proxy_rssi_min".into(), Value::Number(mesh_rssi.into()));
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
    let (c, r, b) = (Arc::clone(cfg), Arc::clone(role_state), Arc::clone(ble_stats));
    let state = tokio::task::spawn_blocking(move || build_ble_gateway_state(&c, &r, &b))
        .await
        .unwrap_or_default();
    json_resp_val(StatusCode::OK, &state)
}
