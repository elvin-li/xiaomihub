#![allow(unused_imports)]
use super::*;


#[allow(clippy::too_many_arguments)]
pub async fn run_mesh_proxy_manager(
    data_dir: PathBuf,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    ble_stats: Arc<BleStats>,
    esphome_pool: Arc<EsphomeProxyPool>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    mut adv_rx: mpsc::Receiver<MeshAdvCandidate>,
    ble_mode: String,
    proxy_rssi_min: i32,
    reconnect_secs: u64,
    proxy_filter: String,
    prov_enabled: bool,
    cancel: CancellationToken,
) {
    let st_init = Arc::clone(&store);
    let seq_path = data_dir.join("local/mesh_seq.json");
    let Some((okeys, keys, mut seq_store, dev_index)) = tokio::task::spawn_blocking(move || {
        let okeys = st_init.load_offline_keys().unwrap_or_default();
        let mut keys = MeshKeySet::from_hex(
            &okeys.mesh_netkey,
            &okeys.mesh_appkey,
            okeys.mesh_iv_index,
            0x0001,
        )?;
        let seq_store = MeshSeqStore::open(seq_path, keys.iv_index);
        keys.iv_index = keys.iv_index.max(seq_store.iv_index());
        let dev_index = MeshDeviceIndex::load(&st_init);
        Some((okeys, keys, seq_store, dev_index))
    })
    .await
    .unwrap_or(None)
    else {
        ble_stats.mesh_keys_ready.store(false, Ordering::Relaxed);
        mesh_cmd_bus.attach(None);
        return;
    };

    ble_stats.mesh_keys_ready.store(true, Ordering::Relaxed);
    ble_stats
        .mesh_dev_count
        .store(okeys.mesh_devices.len().max(dev_index.by_did.len()), Ordering::Relaxed);

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MeshCmdEnvelope>(64);
    mesh_cmd_bus.attach(Some(cmd_tx));

    let mut decoder = MeshDecoderState::new(keys.clone());
    let mut pct_addrs: Vec<u16> = Vec::new();
    let mut ct_elem_map: HashMap<String, u16> = HashMap::new();
    let mut proxy_cands: HashMap<String, (i32, Instant)> = HashMap::new();
    let mut proxy_fail_backoff: HashMap<String, (u32, Instant)> = HashMap::new();
    let mut unprov_cands: HashMap<String, (Instant, u16)> = HashMap::new();
    let mut active_conn: Option<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>)> = None;
    let mut active_conn_mac: Option<String> = None;
    type PendingGattConnect = tokio::task::JoinHandle<Result<(EsphomeGattConn, u32, mpsc::Receiver<Vec<u8>>, i32)>>;
    let mut pending_connect: Option<(CancellationToken, PendingGattConnect)> = None;
    let mut pending_connect_mac: Option<String> = None;
    let reconnect_wait = Duration::from_secs(reconnect_secs.max(10));
    let mut last_connect_try: Option<Instant> = None;
    let mut health_tracker = MeshHealthTracker::new(HealthMonitorConfig::default());
    let mut lifeguard = LifeguardObserver::default();
    let mut mac_to_did: HashMap<String, String> = HashMap::new();
    let mut last_adv_health: HashMap<String, Instant> = HashMap::new();
    let mut active_probe: Option<ActiveProbe> = None;
    let mut last_probe_sent: Option<Instant> = None;
    let init_now = Instant::now();
    for entry in dev_index.by_did.values() {
        if entry.unicast == 0 || entry.did.starts_with("blt.") || entry.did.starts_with("proxy.") {
            continue;
        }
        if !entry.mac.is_empty() {
            mac_to_did.insert(entry.mac.clone(), entry.did.clone());
        }
        if mesh_core::is_pct_sig_lightness_model(&entry.model) {
            let span = if entry.unicast >= 0xC000 { 1 } else { entry.ele_num.max(1) };
            for eidx in 0..span {
                pct_addrs.push(entry.unicast.saturating_add(eidx));
            }
        }
        let ps = classify_power_source(&entry.model, &entry.category, false, false, false);
        health_tracker.register(&entry.did, ps, init_now, true);
        if !ps.is_passive_only() && (entry.use_sig || matches!(ps, PowerSource::Mains)) {
            health_tracker.register_probe_candidate(&entry.did, 2, 1, false);
        }
    }
    decoder.set_pct_lightness_nodes(pct_addrs);
    let mut health_tick = tokio::time::interval(Duration::from_secs(1));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_cand_prune = Instant::now();
    let proxy_filter_upper = proxy_filter.to_ascii_uppercase();
    let mut tid_counter: u8 = 1;

    loop {
        let connect_sleep_dur = if active_conn.is_none() && pending_connect.is_none() {
            next_proxy_connect_delay(
                &proxy_cands,
                &proxy_fail_backoff,
                last_connect_try,
                reconnect_wait,
                Instant::now(),
            )
        } else {
            None
        };
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(cand) = adv_rx.recv() => {
                let now = Instant::now();
                if !cand.mac.is_empty() {
                    if let Some(did) = mac_to_did.get(&cand.mac) {
                        let allow = last_adv_health
                            .get(did)
                            .is_none_or(|prev| now.duration_since(*prev) >= Duration::from_secs(5));
                        if allow {
                            last_adv_health.insert(did.clone(), now);
                            if health_tracker.record_seen(did, TrafficSource::PassiveBeacon, now, None, None, None) {
                                link_hub.set_device_availability(did, true);
                            }
                        }
                    }
                }
                let has_proxy_1828 = cand
                    .svc_data_16
                    .iter()
                    .any(|(u, d)| *u == SVC_MESH_PROXY && !d.is_empty());
                let fe95_prov_hint = cand
                    .svc_data_16
                    .iter()
                    .find_map(|(u, d)| (*u == 0xFE95).then(|| mesh_core::mibeacon::is_fe95_provisioned(d)).flatten());
                if (has_proxy_1828 || fe95_prov_hint == Some(true)) && !cand.mac.is_empty() {
                    unprov_cands.remove(&cand.mac);
                }
                for (u16_id, data) in &cand.svc_data_16 {
                    if *u16_id == SVC_MESH_PROXY && decoder.keys.matches_proxy_service_data(data) {
                        if !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        if should_accept_proxy_cand(
                            &cand.mac,
                            cand.rssi,
                            proxy_rssi_min,
                            &proxy_filter,
                            &proxy_filter_upper,
                            &cand.local_name,
                        ) {
                            proxy_cands.insert(cand.mac.clone(), (cand.rssi, now));
                        }
                    } else if *u16_id == AD_UUID_MESH_MESSAGE {
                        ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                        let events = decoder.ingest_network_pdu(data);
                        if !events.is_empty() && !cand.mac.is_empty() {
                            unprov_cands.remove(&cand.mac);
                        }
                        for ev in events {
                            let had_conn = active_conn.is_some();
                            publish_decoded_mesh_event(
                                ev,
                                &decoder,
                                &mut seq_store,
                                &mut active_conn,
                                &dev_index,
                                &mut ct_elem_map,
                                &ble_stats,
                                &link_hub,
                                &bus,
                                &mut health_tracker,
                                &mut lifeguard,
                                &mut active_probe,
                            )
                            .await;
                            if had_conn && active_conn.is_none() {
                                if let Some(m) = active_conn_mac.take() {
                                    record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                                }
                            }
                        }
                    } else if *u16_id == AD_UUID_MESH_BEACON {
                        if decoder.ingest_mesh_beacon(data).is_some() {
                            if !cand.mac.is_empty() {
                                unprov_cands.remove(&cand.mac);
                            }
                            if decoder.keys.iv_index > seq_store.iv_index() {
                                if let Err(e) = seq_store.sync_iv_index_async(decoder.keys.iv_index).await {
                                    tracing::warn!(error = %e, "failed to persist advanced Mesh IV index from ADV beacon");
                                }
                            }
                        } else if !has_proxy_1828
                            && fe95_prov_hint != Some(true)
                            && data.len() >= 17
                            && data.first() == Some(&0x00)
                            && !cand.mac.is_empty()
                        {
                            unprov_cands.insert(cand.mac.clone(), (now, 0));
                        }
                    } else if *u16_id == 0xFE95 && data.len() >= 5 {
                        if let Ok(hdr) = mesh_core::mibeacon::parse_mibeacon_header(data) {
                            if hdr.provisioned_hint() == Some(true) {
                                unprov_cands.remove(&cand.mac);
                            } else if !has_proxy_1828 && hdr.is_mesh_unprovisioned() && !cand.mac.is_empty() {
                                unprov_cands.insert(cand.mac.clone(), (now, hdr.product_id));
                            }
                        }
                    } else if *u16_id == 0x1827
                        && !has_proxy_1828
                        && fe95_prov_hint != Some(true)
                        && data.len() >= 16
                        && !cand.mac.is_empty()
                    {
                        let pdid = u16::from_le_bytes([data[10], data[11]]);
                        unprov_cands.insert(cand.mac.clone(), (now, pdid));
                    }
                }
                if now.duration_since(last_cand_prune) >= Duration::from_secs(30)
                    || proxy_cands.len() > MAX_MESH_CANDS
                    || unprov_cands.len() > MAX_MESH_CANDS
                {
                    prune_and_cap_cands(&mut proxy_cands, &mut unprov_cands, now);
                    prune_proxy_fail_backoff(&mut proxy_fail_backoff, &proxy_cands, now);
                    last_adv_health.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(3600));
                    if last_adv_health.len() > MAX_MESH_CANDS { last_adv_health.clear(); }
                    last_cand_prune = now;
                }
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);

                if prov_enabled {
                    if let Some((umac, (_, up_pdid))) = unprov_cands.iter().next().map(|(m, (t, p))| (m.clone(), (*t, *p))) {
                        if up_pdid > 0 && *ble_stats.mesh_prov_stage.read().unwrap_or_else(|e| e.into_inner()) == "idle" {
                            tracing::debug!(mac = %umac, pdid = up_pdid, "unprovisioned Mesh candidate tracked");
                        }
                    }
                }
            }
            Some(env) = cmd_rx.recv() => {
                if env.is_expired() {
                    tracing::debug!("dropping expired/cancelled BLE Mesh command before SEQ allocation");
                    if let Some(tx) = env.reply {
                        let _ = tx.send(Err(anyhow::anyhow!("BLE Mesh command expired before transmit")));
                    }
                    continue;
                }
                let allowed = ble_mode == "parallel" || role_state.get() == ROLE_PRIMARY;
                let res = if !allowed {
                    Err(anyhow::anyhow!("ERR_READONLY: secondary node cannot write Mesh"))
                } else {
                    tid_counter = tid_counter.wrapping_add(1);
                    let target_did = match &env.op {
                        MeshOp::Set { did, .. } | MeshOp::Get { did, .. } | MeshOp::Action { did, .. } => did,
                    };
                    let entry_opt = dev_index.by_did.get(target_did);
                    let dst_access_res: Result<(u16, Vec<u8>)> = match &env.op {
                        MeshOp::Set { siid, piid, value, ack, .. } => {
                            let ct_idx = ct_elem_map.get(target_did).copied().unwrap_or(0);
                            encode_mesh_set_for_entry(entry_opt, *siid, *piid, value, tid_counter, *ack, ct_idx)
                        }
                        MeshOp::Get { siid, piid, .. } => {
                            let dst = entry_opt.map(|d| d.unicast).unwrap_or(0);
                            if dst == 0 {
                                Err(anyhow::anyhow!("unknown mesh unicast address for {target_did}"))
                            } else {
                                Ok((dst, encode_xiaomi_get(*siid, *piid)))
                            }
                        }
                        MeshOp::Action { siid, aiid, in_params, .. } => {
                            let dst = entry_opt.map(|d| d.unicast).unwrap_or(0);
                            if dst == 0 {
                                Err(anyhow::anyhow!("unknown mesh unicast address for {target_did}"))
                            } else {
                                Ok((dst, encode_xiaomi_action(*siid, *aiid, tid_counter, in_params)))
                            }
                        }
                    };
                    match dst_access_res {
                        Err(e) => Err(e),
                        Ok((dst, access)) => {
                                let rem = env.remaining();
                                if rem.is_zero() || env.is_expired() {
                                    Err(anyhow::anyhow!("BLE Mesh command expired before transmit"))
                                } else if let Some((ref gatt, h_in, _)) = active_conn {
                                    let _ = seq_store.ensure_headroom_async(32).await;
                                    let mut drop_dead_conn = false;
                                    let mtu = gatt.mtu as usize;
                                    let tx_out = match build_access_tx_chunks(&decoder.keys, dst, &access, &mut seq_store, 7, mtu) {
                                        Ok(sar_pkts) => {
                                            let gatt_ref = gatt;
                                            let tx_fut = send_sar_chunks(&sar_pkts, |pkt| async move {
                                                gatt_ref.write_char(h_in, &pkt, false).await?;
                                                tokio::time::sleep(Duration::from_millis(12)).await;
                                                Ok(())
                                            });
                                            match tokio::time::timeout(rem, tx_fut).await {
                                                Ok(Ok(n)) => {
                                                    ble_stats.mesh_tx_pdus.fetch_add(n as u64, Ordering::Relaxed);
                                                    ble_stats.mesh_cmds_sent.fetch_add(1, Ordering::Relaxed);
                                                    Ok(())
                                                }
                                                Ok(Err(e)) => {
                                                    drop_dead_conn = true;
                                                    Err(e)
                                                }
                                                Err(_) => {
                                                    drop_dead_conn = true;
                                                    Err(anyhow::anyhow!(
                                                        "dispatched Mesh SAR write unconfirmed before deadline"
                                                    ))
                                                }
                                            }
                                        }
                                        Err(e) => Err(e),
                                    };
                                    if drop_dead_conn {
                                        drop_active_conn(
                                            &mut active_conn,
                                            &ble_stats,
                                            &mut health_tracker,
                                            &mut lifeguard,
                                            &mut active_probe,
                                        )
                                        .await;
                                        if let Some(m) = active_conn_mac.take() {
                                            record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                                        }
                                    }
                                    tx_out
                                } else {
                                    let _ = seq_store.ensure_headroom_async(1).await;
                                    match seq_store.reserve(1).and_then(|adv_seq| {
                                        let enc = encrypt_access_payload(
                                            &decoder.keys.app_key,
                                            decoder.keys.iv_index,
                                            adv_seq,
                                            decoder.keys.uni_address,
                                            dst,
                                            &access,
                                            0,
                                        )?;
                                        let mut lt = vec![0x40 | (decoder.keys.aid & 0x3F)];
                                        lt.extend_from_slice(&enc);
                                        encrypt_network_pdu(
                                            &decoder.keys,
                                            false,
                                            7,
                                            adv_seq,
                                            decoder.keys.uni_address,
                                            dst,
                                            &lt,
                                            false,
                                        )
                                    }) {
                                        Ok(raw_net) => {
                                            match tokio::time::timeout(rem, esphome_pool.send_mesh_pdu_adv(&raw_net)).await {
                                                Ok(Ok(true)) => {
                                                    ble_stats.mesh_tx_pdus.fetch_add(1, Ordering::Relaxed);
                                                    ble_stats.mesh_cmds_sent.fetch_add(1, Ordering::Relaxed);
                                                    Ok(())
                                                }
                                                Ok(_) => Err(anyhow::anyhow!("no connected Mesh GATT proxy or send_mesh_pdu relay")),
                                                Err(_) => Err(anyhow::anyhow!("dispatched Mesh ADV relay unconfirmed before deadline")),
                                            }
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                        }
                    }
                };
                if let Some(tx) = env.reply {
                    if res.is_err() {
                        let cmd_did = match &env.op {
                            MeshOp::Set { did, .. }
                            | MeshOp::Get { did, .. }
                            | MeshOp::Action { did, .. } => Some(did.as_str()),
                        };
                        if let Some(did) = cmd_did {
                            health_tracker.submit_suspect_evidence(did, "control_timeout", Instant::now(), None);
                        }
                    }
                    let _ = tx.send(res);
                }
            }
            _ = health_tick.tick() => {
                let now = Instant::now();
                let proxy_up = active_conn.is_some();
                lifeguard.proxy_connected = proxy_up;
                if let Some((pd, t0, gen, tr, pcmd, pver)) = active_probe.as_ref() {
                    let timeout_s = health_tracker
                        .records
                        .get(pd)
                        .map(|r| health_tracker.probe_timeout_s(r))
                        .unwrap_or(health_tracker.config.probe_timeout_s);
                    if now.saturating_duration_since(*t0).as_secs_f64() >= timeout_s {
                        let pd = pd.clone();
                        let (gen, tr, pcmd, pver) = (*gen, *tr, *pcmd, *pver);
                        active_probe = None;
                        if let Some(rec) = health_tracker.records.get_mut(&pd) {
                            rec.probe_inflight = false;
                        }
                        let rx_ok = lifeguard.is_rx_healthy(
                            now,
                            health_tracker.config.scanner_stale_timeout_s,
                            health_tracker.has_active_devices(),
                        );
                        let outcome = if !proxy_up {
                            ProbeOutcome::ProxyDisconnected
                        } else if !rx_ok {
                            ProbeOutcome::ScannerUnhealthy
                        } else {
                            ProbeOutcome::NoResponse
                        };
                        if let Some(false) = health_tracker.record_probe_result(
                            &pd,
                            outcome,
                            Some(gen),
                            tr,
                            None,
                            None,
                            Some(pcmd),
                            pver,
                            now,
                        ) {
                            if health_tracker.is_device_offline_authoritative(&pd, proxy_up)
                                && dev_index.by_did.get(&pd).is_some_and(|e| e.unicast > 0)
                            {
                                link_hub.set_device_availability(&pd, false);
                            }
                        }
                    }
                }
                let (due_probes, newly_offline) = health_tracker.evaluate_due(now);
                for off_did in newly_offline {
                    if dev_index.by_did.get(&off_did).is_some_and(|e| e.unicast > 0) {
                        link_hub.set_device_availability(&off_did, false);
                    }
                }
                if active_probe.is_none()
                    && proxy_up
                    && !lifeguard.is_breaker_open(now)
                    && last_probe_sent.is_none_or(|t| {
                        now.duration_since(t).as_secs_f64() >= health_tracker.config.probe_min_interval_s
                    })
                {
                    if let Some(did) = due_probes.into_iter().next() {
                        if !(health_tracker.avalanche_detected()
                            && !lifeguard.is_rx_healthy(
                                now,
                                health_tracker.config.scanner_stale_timeout_s,
                                health_tracker.has_active_devices(),
                            ))
                        {
                            if let (Some(entry), Some(cmd)) = (
                                dev_index.by_did.get(&did),
                                health_tracker.select_probe_command(&did),
                            ) {
                                let pdu = encode_xiaomi_get(cmd.siid as u8, cmd.piid as u8);
                                let _ = seq_store.ensure_headroom_async(4).await;
                                let mut drop_probe_conn = false;
                                let sent = if let Some((ref gatt, h_in, _)) = active_conn {
                                    if let Ok(pks) = build_access_tx_chunks(
                                        &decoder.keys,
                                        entry.unicast,
                                        &pdu,
                                        &mut seq_store,
                                        7,
                                        gatt.mtu as usize,
                                    ) {
                                        let gatt_ref = gatt;
                                        match send_sar_chunks_timed(&pks, PROXY_WRITE_TIMEOUT, |p| async move {
                                            gatt_ref.write_char(h_in, &p, false).await?;
                                            tokio::time::sleep(Duration::from_millis(12)).await;
                                            Ok(())
                                        })
                                        .await
                                        {
                                            Ok(_) => true,
                                            Err(e) => {
                                                tracing::warn!(did = %did, error = %e, "Mesh proxy health probe write failed/timed out; dropping stalled proxy");
                                                drop_probe_conn = true;
                                                false
                                            }
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                                if drop_probe_conn {
                                    drop_active_conn(
                                        &mut active_conn,
                                        &ble_stats,
                                        &mut health_tracker,
                                        &mut lifeguard,
                                        &mut active_probe,
                                    )
                                    .await;
                                    if let Some(m) = active_conn_mac.take() {
                                        record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, now);
                                    }
                                }
                                last_probe_sent = Some(now);
                                lifeguard.record_tx_result(
                                    sent,
                                    now,
                                    health_tracker.config.tx_fail_breaker_threshold,
                                    health_tracker.config.breaker_cooldown_s,
                                );
                                if sent {
                                    if let Some(rec) = health_tracker.records.get_mut(&did) {
                                        rec.probe_inflight = true;
                                        active_probe = Some((
                                            did,
                                            now,
                                            rec.generation,
                                            rec.last_trusted,
                                            (cmd.siid, cmd.piid),
                                            cmd.verified,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            n_res = async {
                match active_conn {
                    Some((_, _, ref mut rx)) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(chunk) = n_res {
                    lifeguard.record_rx(Instant::now());
                    ble_stats.mesh_rx_pdus.fetch_add(1, Ordering::Relaxed);
                    let events = decoder.ingest_proxy_chunk(&chunk);
                    if decoder.keys.iv_index > seq_store.iv_index() {
                        if let Err(e) = seq_store.sync_iv_index_async(decoder.keys.iv_index).await {
                            tracing::warn!(error = %e, "failed to persist advanced Mesh IV index");
                        }
                    }
                    for ev in events {
                        let had_conn = active_conn.is_some();
                        publish_decoded_mesh_event(
                            ev,
                            &decoder,
                            &mut seq_store,
                            &mut active_conn,
                            &dev_index,
                            &mut ct_elem_map,
                            &ble_stats,
                            &link_hub,
                            &bus,
                            &mut health_tracker,
                            &mut lifeguard,
                            &mut active_probe,
                        )
                        .await;
                        if had_conn && active_conn.is_none() {
                            if let Some(m) = active_conn_mac.take() {
                                record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                            }
                        }
                    }
                } else {
                    drop_active_conn(
                        &mut active_conn,
                        &ble_stats,
                        &mut health_tracker,
                        &mut lifeguard,
                        &mut active_probe,
                    )
                    .await;
                    if let Some(m) = active_conn_mac.take() {
                        record_proxy_connect_failure(&mut proxy_fail_backoff, &m, reconnect_wait, Instant::now());
                    }
                }
            }
            conn_res = async {
                match pending_connect {
                    Some((_, ref mut jh)) => jh.await,
                    None => std::future::pending().await,
                }
            } => {
                pending_connect = None;
                let tried_mac = pending_connect_mac.take();
                if let Ok(Ok((gatt, h_in, rx, rssi))) = conn_res {
                    if active_conn.is_some() {
                        gatt.disconnect().await;
                    } else {
                        let _ = seq_store.ensure_headroom_async(8).await;
                        match seq_store.reserve(1) {
                            Ok(fseq) => {
                                let mut filter_failed = false;
                                if let Ok(fpkts) = build_proxy_blacklist_filter(&decoder.keys, fseq, gatt.mtu as usize) {
                                    let gatt_ref = &gatt;
                                    if let Err(e) = send_sar_chunks_timed(&fpkts, PROXY_WRITE_TIMEOUT, |p| async move {
                                        gatt_ref.write_char(h_in, &p, false).await?;
                                        tokio::time::sleep(Duration::from_millis(12)).await;
                                        Ok(())
                                    })
                                    .await
                                    {
                                        tracing::warn!(error = %e, "Mesh proxy filter setup write failed/timed out; disconnecting");
                                        filter_failed = true;
                                    }
                                }
                                if filter_failed {
                                    gatt.disconnect().await;
                                    if let Some(ref m) = tried_mac {
                                        record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
                                    }
                                } else {
                                    if let Some(ref m) = tried_mac {
                                        proxy_fail_backoff.remove(m);
                                    }
                                    ble_stats.mesh_proxy_connected.store(true, Ordering::Relaxed);
                                    ble_stats.mesh_proxy_rssi.store(rssi, Ordering::Relaxed);
                                    lifeguard.proxy_connected = true;
                                    active_conn_mac = tried_mac;
                                    active_conn = Some((gatt, h_in, rx));
                                    tracing::info!(rssi, "BLE Mesh GATT Proxy session active");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "refusing Mesh proxy filter setup: SEQ persistence failed");
                                gatt.disconnect().await;
                                if let Some(ref m) = tried_mac {
                                    record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
                                }
                            }
                        }
                    }
                } else if let Some(ref m) = tried_mac {
                    record_proxy_connect_failure(&mut proxy_fail_backoff, m, reconnect_wait, Instant::now());
                }
            }
            _ = async {
                match connect_sleep_dur {
                    Some(d) if d.is_zero() => {}
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let now = Instant::now();
                prune_and_cap_cands(&mut proxy_cands, &mut unprov_cands, now);
                prune_proxy_fail_backoff(&mut proxy_fail_backoff, &proxy_cands, now);
                last_adv_health.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(3600));
                if last_adv_health.len() > MAX_MESH_CANDS { last_adv_health.clear(); }
                last_cand_prune = now;
                ble_stats.mesh_proxy_count.store(proxy_cands.len(), Ordering::Relaxed);
                ble_stats.mesh_unprov_count.store(unprov_cands.len(), Ordering::Relaxed);
                if active_conn.is_none() && pending_connect.is_none() && last_connect_try.is_none_or(|t| t.elapsed() >= reconnect_wait) {
                    if let Some((best_mac, rssi)) = select_best_proxy_candidate(&proxy_cands, &proxy_fail_backoff, now) {
                        last_connect_try = Some(now);
                        pending_connect_mac = Some(best_mac.clone());
                        let pool = Arc::clone(&esphome_pool);
                        let ctok = cancel.child_token();
                        let ctok_c = ctok.clone();
                        let jh = tokio::spawn(async move {
                            let gatt = tokio::select! {
                                _ = ctok_c.cancelled() => anyhow::bail!("cancelled"),
                                r = pool.connect_gatt(&best_mac, Duration::from_secs(12)) => r?,
                            };
                            let Some(c_in) = gatt.find_char(SVC_MESH_PROXY, CHAR_PROXY_DATA_IN) else {
                                gatt.disconnect().await;
                                anyhow::bail!("missing Mesh Proxy Data In char");
                            };
                            let Some(c_out) = gatt.find_char(SVC_MESH_PROXY, CHAR_PROXY_DATA_OUT) else {
                                gatt.disconnect().await;
                                anyhow::bail!("missing Mesh Proxy Data Out char");
                            };
                            let h_in = c_in.handle;
                            let h_out = c_out.handle;
                            let cccd = c_out.cccd_handle();
                            match gatt.start_notify(h_out, cccd).await {
                                Ok(rx) => Ok((gatt, h_in, rx, rssi)),
                                Err(e) => {
                                    gatt.disconnect().await;
                                    Err(e)
                                }
                            }
                        });
                        pending_connect = Some((ctok, jh));
                    }
                }
            }
        }
    }

    if let Some((ctok, jh)) = pending_connect.take() {
        crate::util::stop_task_grace(ctok, jh, Duration::from_millis(300)).await;
    }
    if let Some((gatt, _, _)) = active_conn.take() {
        gatt.disconnect().await;
    }
    ble_stats.mesh_proxy_connected.store(false, Ordering::Relaxed);
    mesh_cmd_bus.attach(None);
}
