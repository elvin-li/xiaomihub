#![allow(unused_imports)]
use super::*;


#[allow(clippy::too_many_arguments)]
pub(super) async fn reconcile_mesh_proxy(
    slot: &mut MeshProxySlot,
    want_enabled: bool,
    want_mode: String,
    want_settings: MeshGatewaySettings,
    data_dir: &std::path::Path,
    bus: &Arc<MipsBus>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    link_hub: &Arc<UniHomeLinkHub>,
    ble_stats: &Arc<BleStats>,
    esphome_pool: &Arc<EsphomeProxyPool>,
    mesh_cmd_bus: &Arc<MeshCommandBus>,
    engine_tok: &CancellationToken,
) {
    let needs_restart = slot.enabled && want_enabled && (slot.mode != want_mode || slot.settings != want_settings);
    if (slot.enabled && !want_enabled) || needs_restart {
        slot.adv_tx = None;
        if let (Some(t), Some(h)) = (slot.tok.take(), slot.handle.take()) {
            stop_task_grace(t, h, Duration::from_millis(500)).await;
        } else if let Some(t) = slot.tok.take() {
            t.cancel();
        }
        mesh_cmd_bus.attach(None);
        ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        slot.enabled = false;
    }

    if want_enabled && !slot.enabled {
        let (mtx, mrx) = tokio::sync::mpsc::channel::<MeshAdvCandidate>(256);
        let tok = engine_tok.child_token();
        let mh = tokio::spawn(run_mesh_proxy_manager(
            data_dir.to_path_buf(),
            Arc::clone(bus),
            Arc::clone(store),
            Arc::clone(role_state),
            Arc::clone(link_hub),
            Arc::clone(ble_stats),
            Arc::clone(esphome_pool),
            Arc::clone(mesh_cmd_bus),
            mrx,
            want_mode.clone(),
            want_settings.rssi_min,
            want_settings.reconn_s,
            want_settings.filter.clone(),
            want_settings.prov_enabled,
            tok.clone(),
        ));
        slot.adv_tx = Some(mtx);
        slot.tok = Some(tok);
        slot.handle = Some(mh);
        slot.enabled = true;
    }
    slot.mode = want_mode;
    slot.settings = want_settings;
}

/// Unified BLE Gateway + macOS CoreBluetooth + BLE Mesh + ESPHome Proxy pool engine.
#[allow(clippy::too_many_arguments)]
pub async fn run_ble_engine(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    cancel: CancellationToken,
) -> Result<()> {
    let (data_dir, nodes, esphome_enabled, ble_mesh_enabled, host_ble_enabled, ble_gw_enabled, ble_mode) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.core.data_dir.clone(),
            g.ble.esphome_nodes.iter().take(16).cloned().collect::<Vec<_>>(),
            g.features.esphome_proxies,
            g.features.ble_mesh,
            g.features.host_ble,
            g.features.ble_gateway,
            g.ble.mode.clone(),
        )
    };
    let dd_c = data_dir.clone();
    let st_c = Arc::clone(&store);
    let nodes_c = nodes.clone();
    let (mesh_settings, esphome_specs, (authed_by_mac, mut replay_window)) =
        tokio::task::spawn_blocking(move || {
            let ms = load_ble_gateway_mesh_settings(&dd_c);
            let specs = if esphome_enabled {
                load_esphome_specs(&dd_c, &nodes_c)
            } else {
                Vec::new()
            };
            let mut authed: HashMap<u64, AuthedBle> = HashMap::new();
            let mut rw = MiBeaconReplayWindow::new();
            if let Ok(okeys) = st_c.load_offline_keys() {
                for b in okeys.all_ble_devices() {
                    if let Some(key) = parse_beaconkey_hex(&b.beaconkey) {
                        if let Some(mac_u64) = parse_mac_u64(&b.mac) {
                            if !b.did.is_empty() {
                                let expanded = expand_legacy_beaconkey(&key, false).unwrap_or_else(|_| key.clone());
                                let cipher = <[u8; 16]>::try_from(expanded.as_slice())
                                    .ok()
                                    .map(|k| Aes128Enc::new((&k).into()));
                                let notify_topic = format!("local/appMsg/notify/iot/{}", b.did);
                                authed.insert(
                                    mac_u64,
                                    AuthedBle {
                                        did: b.did.clone(),
                                        pdid: b.pdid,
                                        key,
                                        cipher,
                                        notify_topic,
                                    },
                                );
                                rw.pin_device(mac_u64);
                            }
                        }
                    }
                }
            }
            (ms, specs, (authed, rw))
        })
        .await
        .unwrap_or_else(|_| (MeshGatewaySettings::default(), Vec::new(), (HashMap::new(), MiBeaconReplayWindow::new())));
    ble_stats.authed_devices.store(authed_by_mac.len(), Ordering::Relaxed);
    tracing::info!(authed_ble = authed_by_mac.len(), esphome_nodes = nodes.len(), ble_mesh = ble_mesh_enabled, "BLE engine armed");

    let engine_tok = cancel.child_token();
    let (adv_tx, mut adv_rx) = tokio::sync::mpsc::channel::<BleAdvMsg>(512);
    let esphome_pool = EsphomeProxyPool::new();

    let mut mesh_slot = MeshProxySlot {
        adv_tx: None,
        tok: None,
        handle: None,
        enabled: false,
        mode: ble_mode.clone(),
        settings: mesh_settings.clone(),
    };
    if ble_mesh_enabled {
        reconcile_mesh_proxy(
            &mut mesh_slot,
            true,
            ble_mode,
            mesh_settings,
            &data_dir,
            &bus,
            &store,
            &role_state,
            &link_hub,
            &ble_stats,
            &esphome_pool,
            &mesh_cmd_bus,
            &engine_tok,
        )
        .await;
    } else {
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
        mesh_cmd_bus.attach(None);
    }

    // Optional macOS CoreBluetooth / Linux raw HCI host radio scanner (passive local RF)
    let want_cb = host_ble_enabled || (ble_gw_enabled && cfg!(target_os = "macos"));
    let mut hci_handle: Option<std::thread::JoinHandle<()>> = None;
    let mut host_scanning = false;
    if want_cb && cfg!(target_os = "macos") {
        host_scanning = macos_cb::start_scan(adv_tx.clone());
        if !host_scanning {
            tracing::warn!("macOS CoreBluetooth scanner failed to initialize");
        }
    } else if host_ble_enabled && cfg!(target_os = "linux") {
        hci_handle = linux_hci::spawn_linux_hci_scan_tracked(
            adv_tx.clone(),
            engine_tok.child_token(),
            Some(Arc::clone(&ble_stats)),
        );
        host_scanning = hci_handle.is_some();
    }
    ble_stats.scanning.store(host_scanning, Ordering::Relaxed);

    // Optional ESPHome :6053 Proxy Pool (up to 16 nodes, plaintext or Noise NNpsk0 + GATT proxy)
    let mut proxy_handles = Vec::new();
    if esphome_enabled {
        for spec in esphome_specs {
            let tok = engine_tok.child_token();
            let atx = adv_tx.clone();
            let pool = Arc::clone(&esphome_pool);
            let stats = Arc::clone(&ble_stats);
            let h = tokio::spawn(async move {
                let mut fail_attempts: u32 = 0;
                let node_hash = {
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for b in spec.key().bytes() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    h
                };
                while !tok.is_cancelled() {
                    let session_start = Instant::now();
                    let mut conn_guard = EsphomeConnGuard {
                        up: false,
                        stats: Arc::clone(&stats),
                    };
                    let r = run_esphome_proxy(&spec, Some(Arc::clone(&pool)), tok.clone(), |adv| {
                        conn_guard.mark_up();
                        let mac_le = Some(u64_to_mac_le(adv.address));
                        let rssi = adv.rssi.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        for (u16_id, data) in adv.svc_data_16 {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: u16_id,
                                rssi,
                                data,
                            });
                        }
                        for msg in adv.mesh_messages {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: AD_UUID_MESH_MESSAGE,
                                rssi,
                                data: msg,
                            });
                        }
                        for bcn in adv.mesh_beacons {
                            let _ = atx.try_send(BleAdvMsg {
                                mac: mac_le,
                                uuid16: AD_UUID_MESH_BEACON,
                                rssi,
                                data: bcn,
                            });
                        }
                    })
                    .await;
                    let saw_frame = conn_guard.up;
                    let session_elapsed = session_start.elapsed();
                    conn_guard.reset();
                    if should_reset_esphome_backoff(saw_frame, session_elapsed) {
                        fail_attempts = 0;
                    }
                    fail_attempts = fail_attempts.saturating_add(1);
                    let is_auth_err = r.as_ref().err().is_some_and(|e| is_esphome_auth_error(&e.to_string()));
                    let time_seed = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    let delay = esphome_reconnect_delay(
                        fail_attempts,
                        is_auth_err,
                        node_hash ^ u64::from(fail_attempts) ^ time_seed,
                    );
                    if let Err(e) = r {
                        tracing::debug!(
                            node = %spec.key(),
                            error = %e,
                            attempts = fail_attempts,
                            retry_ms = delay.as_millis() as u64,
                            auth_error = is_auth_err,
                            "ESPHome node disconnected; retrying with backoff"
                        );
                    }
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            });
            proxy_handles.push(h);
        }
    }

    let mut cmd_rx = bus.register_rpc("local/ble/meshWrite");
    let role_c = Arc::clone(&role_state);
    let engine_start = Instant::now();
    let mut cfg_rx = ble_stats.subscribe_cfg();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            Ok(()) = cfg_rx.changed() => {
                let (live_mesh, live_mode) = {
                    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
                    (g.features.ble_mesh, g.ble.mode.clone())
                };
                let dd_c = data_dir.clone();
                let live_settings = tokio::task::spawn_blocking(move || load_ble_gateway_mesh_settings(&dd_c))
                    .await
                    .unwrap_or_else(|_| mesh_slot.settings.clone());
                reconcile_mesh_proxy(
                    &mut mesh_slot,
                    live_mesh,
                    live_mode,
                    live_settings,
                    &data_dir,
                    &bus,
                    &store,
                    &role_state,
                    &link_hub,
                    &ble_stats,
                    &esphome_pool,
                    &mesh_cmd_bus,
                    &engine_tok,
                )
                .await;
            }
            Some(adv) = adv_rx.recv() => {
                ble_stats.frames_rx.fetch_add(1, Ordering::Relaxed);
                let fb_mac_le = adv.mac;
                let uuid16 = adv.uuid16;
                let rssi = adv.rssi as i32;
                let payload = adv.data;
                if let Some(ref mtx) = mesh_slot.adv_tx {
                    let is_raw_mesh = matches!(uuid16, AD_UUID_MESH_MESSAGE | AD_UUID_MESH_BEACON);
                    let is_mesh_cand = (is_raw_mesh || fb_mac_le.is_some())
                        && match uuid16 {
                            0xFE95 => {
                                payload.len() >= 5 && {
                                    let fctrl = u16::from_le_bytes([payload[0], payload[1]]);
                                    (fctrl & 0x0080) != 0 && (fctrl & 0x0008) == 0
                                }
                            }
                            0x1828 | 0x1827 | AD_UUID_MESH_MESSAGE | AD_UUID_MESH_BEACON => true,
                            _ => false,
                        };
                    if is_mesh_cand {
                        let mac_str = fb_mac_le.as_ref().map(format_mac_le).unwrap_or_default();
                        if matches!(uuid16, mesh_core::QINGPING_UUID16 | mesh_core::ATC_PVVX_UUID16 | mesh_core::SWITCHBOT_UUID16) {
                    let fb_str = fb_mac_le.as_ref().map(format_mac_le).unwrap_or_default();
                    let decoded = match uuid16 {
                        mesh_core::QINGPING_UUID16 => mesh_core::decode_qingping(&payload, &fb_str),
                        mesh_core::ATC_PVVX_UUID16 => mesh_core::decode_atc_pvvx(&payload, &fb_str),
                        mesh_core::SWITCHBOT_UUID16 => mesh_core::decode_switchbot(Some(&payload), None, &fb_str),
                        _ => None,
                    };
                    if let Some(frame) = decoded {
                        let topic = format!("local/ble/passive/{}", frame.mac);
                        if bus.has_subscribers(&topic) {
                            let mut readings_map = serde_json::Map::with_capacity(frame.readings.len());
                            for r in &frame.readings {
                                let jv = match r.value {
                                    mesh_core::PassiveBleVal::Bool(b) => Value::Bool(b),
                                    mesh_core::PassiveBleVal::Int(i) => json!(i),
                                    mesh_core::PassiveBleVal::Float(fv) => json!(fv),
                                };
                                readings_map.insert(r.key.to_string(), jv);
                            }
                            if let Ok(ev_bytes) = serde_json::to_vec(&json!({
                                "mac": frame.mac,
                                "brand": frame.brand,
                                "model": frame.model,
                                "protocol": frame.protocol,
                                "frame_cnt": frame.frame_cnt,
                                "encrypted": frame.encrypted,
                                "rssi": rssi,
                                "readings": Value::Object(readings_map),
                            })) {
                                bus.publish(&topic, ev_bytes);
                            }
                        }
                    }
                    continue;
                }
                if uuid16 == 0xFE95 {
                            let _ = mtx.try_send(MeshAdvCandidate {
                                mac: mac_str,
                                rssi,
                                local_name: String::new(),
                                svc_data_16: vec![(uuid16, payload.clone())],
                                seen_at: Instant::now(),
                            });
                        } else {
                            let _ = mtx.try_send(MeshAdvCandidate {
                                mac: mac_str,
                                rssi,
                                local_name: String::new(),
                                svc_data_16: vec![(uuid16, payload)],
                                seen_at: Instant::now(),
                            });
                            continue;
                        }
                    }
                }
                if uuid16 == 0xFE95 {
                    let fb_mac_u64 = fb_mac_le.as_ref().map(mac_le_to_u64).unwrap_or(0);
                    if let Some(dedup_f) = extract_fe95_dedup_fields(&payload, fb_mac_u64) {
                        if let Some(dev) = authed_by_mac.get(&dedup_f.mac_u64) {
                            if let Ok(frame) = parse_mibeacon_ref(&payload, fb_mac_le) {
                                let full_cnt = extract_mibeacon_full_counter_ref(&frame);
                                let now_ms = engine_start.elapsed().as_millis() as u64;
                                if !replay_window.should_decrypt(frame.mac_u64, full_cnt, now_ms, frame.payload) {
                                    continue;
                                }
                                if let Ok((pt, dec_cnt)) = decrypt_mibeacon_ref_with_cipher(&frame, dev.cipher.as_ref(), &dev.key) {
                                    replay_window.commit(frame.mac_u64, dec_cnt, now_ms, frame.payload);
                                    let stop_on_zero = !(frame.encrypted && frame.version >= 4);
                                    let objs = parse_mibeacon_objects_ref(&pt, stop_on_zero);
                                    let mut link_props = Vec::new();
                                    for (eid, edata) in &objs {
                                        if *eid == 0 {
                                            continue;
                                        }
                                        link_props.extend(decode_mibeacon_eid_for_link(*eid, edata));
                                    }
                                    tracing::debug!(did = %dev.did, pdid = frame.product_id, obj_cnt = objs.len(), props = link_props.len(), "mibeacon decoded");
                                    ble_stats.frames_decrypted.fetch_add(1, Ordering::Relaxed);
                                    let pdid = if dev.pdid > 0 { dev.pdid } else { frame.product_id as u32 };
                                    link_hub.publish_mibeacon(&dev.did, pdid, rssi, &link_props);
                                    if bus.has_subscribers(&dev.notify_topic) {
                                        let mut bus_props = Vec::new();
                                        for (eid, edata) in &objs {
                                            if *eid == 0 {
                                                continue;
                                            }
                                            bus_props.extend(
                                                decode_mibeacon_eid_to_props(*eid, edata)
                                                    .into_iter()
                                                    .filter(|(siid, _, _)| *siid > 0),
                                            );
                                        }
                                        for (siid, piid, val) in &bus_props {
                                            if let Ok(ev_bytes) = serde_json::to_vec(&json!({
                                                "did": dev.did,
                                                "siid": siid,
                                                "piid": piid,
                                                "value": val.to_json(),
                                            })) {
                                                bus.publish(&dev.notify_topic, ev_bytes);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some((req, rep)) = cmd_rx.recv() => {
                let (live_mesh, mode_c) = {
                    let g = cfg.read().unwrap_or_else(|e| e.into_inner());
                    (g.features.ble_mesh, g.ble.mode.clone())
                };
                if live_mesh != mesh_slot.enabled || mode_c != mesh_slot.mode {
                    let dd_c = data_dir.clone();
                    let live_settings = tokio::task::spawn_blocking(move || load_ble_gateway_mesh_settings(&dd_c))
                        .await
                        .unwrap_or_else(|_| mesh_slot.settings.clone());
                    reconcile_mesh_proxy(
                        &mut mesh_slot,
                        live_mesh,
                        mode_c.clone(),
                        live_settings,
                        &data_dir,
                        &bus,
                        &store,
                        &role_state,
                        &link_hub,
                        &ble_stats,
                        &esphome_pool,
                        &mesh_cmd_bus,
                        &engine_tok,
                    )
                    .await;
                }
                if mesh_slot.enabled {
                    // Yield once so a freshly spawned run_mesh_proxy_manager can attach cmd_tx.
                    tokio::task::yield_now().await;
                }
                if !mesh_slot.enabled {
                    let _ = rep.send(br#"{"code":-4004,"message":"ble_mesh disabled"}"#.to_vec());
                } else if !mesh_writes_allowed(&mode_c, &role_c) {
                    let _ = rep.send(br#"{"code":-4003,"message":"ERR_READONLY"}"#.to_vec());
                } else if let Ok(v) = serde_json::from_slice::<Value>(&req) {
                    let did = v.get("did").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let siid = v.get("siid").and_then(|x| x.as_u64()).unwrap_or(2) as u8;
                    if let Some(aiid) = v.get("aiid").and_then(|x| x.as_u64()) {
                        let ins = v.get("in").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                        match mesh_cmd_bus.dispatch(MeshOp::Action { did, siid, aiid: aiid as u8, in_params: ins }).await {
                            Ok(()) => { let _ = rep.send(br#"{"code":0,"message":"ok"}"#.to_vec()); }
                            Err(e) => { let _ = rep.send(json!({"code":-4001,"message":e.to_string()}).to_string().into_bytes()); }
                        }
                    } else if let Some(piid) = v.get("piid").and_then(|x| x.as_u64()) {
                        let val = v.get("value").cloned().unwrap_or(Value::Null);
                        let op = if val.is_null() {
                            MeshOp::Get { did, siid, piid: piid as u8 }
                        } else {
                            MeshOp::Set { did, siid, piid: piid as u8, value: val, ack: true }
                        };
                        match mesh_cmd_bus.dispatch(op).await {
                            Ok(()) => { let _ = rep.send(br#"{"code":0,"message":"ok"}"#.to_vec()); }
                            Err(e) => { let _ = rep.send(json!({"code":-4001,"message":e.to_string()}).to_string().into_bytes()); }
                        }
                    } else {
                        let _ = rep.send(br#"{"code":-4004,"message":"missing piid or aiid"}"#.to_vec());
                    }
                } else {
                    let _ = rep.send(br#"{"code":-4004,"message":"invalid meshWrite JSON"}"#.to_vec());
                }
            }
        }
    }

    engine_tok.cancel();
    if want_cb && cfg!(target_os = "macos") {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(macos_cb::stop_scan),
        )
        .await;
    }
    if let Some(jh) = hci_handle.take() {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || { let _ = jh.join(); }),
        )
        .await;
    }
    ble_stats.scanning.store(false, Ordering::Relaxed);
    mesh_slot.adv_tx = None;
    if let (Some(t), Some(h)) = (mesh_slot.tok.take(), mesh_slot.handle.take()) {
        stop_task_grace(t, h, Duration::from_millis(500)).await;
    } else if let Some(t) = mesh_slot.tok.take() {
        t.cancel();
    }
    mesh_cmd_bus.attach(None);
    bus.unregister_rpc("local/ble/meshWrite");
    for mut h in proxy_handles {
        if tokio::time::timeout(Duration::from_millis(500), &mut h).await.is_err() {
            h.abort();
            let _ = h.await;
        }
    }
    Ok(())
}
