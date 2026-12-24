#![allow(unused_imports)]
use super::*;


/// Run Secondary Central mTLS client + role arbitrator + `local/central/*` MIPS handlers.
pub async fn run_secondary_hub(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    props: Arc<PropertyStore>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    peers: Arc<PeerDiscoveryStore>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut rpc_status = bus.register_rpc("local/central/getServiceStatus");
    let mut rpc_ready = bus.register_rpc("local/central/getServiceReady");
    let mut rpc_role = bus.register_rpc("local/central/getRole");
    let mut rpc_master = bus.register_rpc("local/central/getMasterInfo");

    let (
        did,
        uid,
        homeid,
        prod_host,
        prod_did,
        prod_port,
        port,
        fs_port,
        miot_key,
        data_dir,
        identity_dir,
        offline,
        can_failover,
        failover_secs,
        lan_ip,
        self_prio,
    ) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.identity.did.clone(),
            g.identity.uid.clone(),
            g.identity.homeid.clone(),
            g.core.production_host.clone(),
            g.core.production_did.clone(),
            g.core.production_port,
            g.ports.central_mqtt_tls,
            g.ports.filesync_tls_psk,
            g.identity.miot_key.clone(),
            g.core.data_dir.clone(),
            g.core.identity_dir.clone(),
            g.offline_barrier(),
            g.features.primary_failover,
            g.core.failover_timeout_secs.max(1),
            g.effective_lan_ip(),
            parse_priority(&g.identity.priority),
        )
    };
    let fallback_port = if prod_port > 0 { prod_port } else { port };
    let trimmed_key = miot_key.trim();
    let (effective_fs_port, psk_secret) = if fs_port > 0 && trimmed_key.is_empty() {
        tracing::warn!("identity.miot_key is empty; disabling fileSync TLS-PSK client (fail-closed)");
        (0u16, Vec::new())
    } else {
        (fs_port, trimmed_key.as_bytes().to_vec())
    };

    let mid = compute_mid(&uid, &homeid);
    let self_did_u64: u64 = did.trim().parse().unwrap_or(0);
    let (dd_c, id_c, uid_c, did_c) = (data_dir.clone(), identity_dir.clone(), uid.clone(), did.clone());
    let (ca_pem, dev_crt, dev_key) = tokio::task::spawn_blocking(move || {
        load_or_generate_central_certs(&dd_c, &id_c, &uid_c, &did_c)
    })
    .await
    .map_err(|e| anyhow::anyhow!("secondary cert init task panicked: {e}"))??;

    let role_rpc = Arc::clone(&role_state);
    let rpc_tok = cancel.child_token();
    let rpc_tok_c = rpc_tok.clone();
    let mut rpc_task = Some(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rpc_tok_c.cancelled() => break,
                Some((_req, rep)) = rpc_status.recv() => {
                    let _ = rep.send(br#"{"version":"v1.1.1","resourceSynced":true}"#.to_vec());
                }
                Some((_req, rep)) = rpc_ready.recv() => {
                    let _ = rep.send(br#"{"result":true}"#.to_vec());
                }
                Some((_req, rep)) = rpc_role.recv() => {
                    let r = role_rpc.get();
                    let _ = rep.send(format!(r#"{{"result":{r}}}"#).into_bytes());
                }
                Some((_req, rep)) = rpc_master.recv() => {
                    let md = role_rpc.master_did.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let _ = rep.send(serde_json::to_vec(&serde_json::json!({"did": md})).unwrap_or_default());
                }
            }
        }
    }));

    // Failover retry threshold
    let retry_delay = Duration::from_secs(if failover_secs <= 5 { 1 } else { 5 });
    let threshold = if failover_secs <= 5 {
        2
    } else {
        ((failover_secs / 5) as u32).max(2)
    };
    let mut tracker = FailoverTracker::new(threshold);
    let mut unhealthy_since: Option<Instant> = None;
    let mut promoted_at: Option<Instant> = None;
    let abdicate_cooldown = if failover_secs <= 5 {
        Duration::ZERO
    } else {
        Duration::from_secs(180)
    };
    let abdicate_needed: u32 = if failover_secs <= 5 { 2 } else { 6 };
    let mut abdicate_streak: u32 = 0;
    let mut tls_cfg_cache: HashMap<String, Arc<rustls::ClientConfig>> = HashMap::new();

    if offline || prod_host.trim().is_empty() {
        let prev = role_state.set(ROLE_PRIMARY);
        role_state.connected_to_primary.store(false, Ordering::Relaxed);
        if prev != ROLE_PRIMARY {
            bus.publish("local/central/selfRoleChange", br#"{"role":1,"source":"offline"}"#.to_vec());
            let dd = data_dir.clone();
            let pr = Arc::clone(&props);
            tokio::spawn(async move {
                persist_role_change_async(&dd, &pr, "primary").await;
            });
        }
        cancel.cancelled().await;
    } else {
        let self_prof = CentralProfile {
            ver: 1,
            online: 1,
            bit0: 0,
            did: self_did_u64,
            mid,
            priority: self_prio,
            role: ROLE_PRIMARY,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        };
        while !cancel.is_cancelled() {
            // Pick discovered Primary in same home if available, else fall back to configured production_host
            let discovered = peers.best_primary_for_home(&mid, self_did_u64, lan_ip);
            let (target_ip, target_port, target_did, target_prio, peer_prof) = match discovered {
                Some(p) => (
                    p.ip.to_string(),
                    p.port,
                    p.profile.did.to_string(),
                    format!("{}.{}.{}", p.profile.priority[0], p.profile.priority[1], p.profile.priority[2]),
                    p.profile,
                ),
                None => {
                    let fb_did = prod_did.trim().parse::<u64>().unwrap_or(0);
                    let (fb_prio_arr, fb_prio_str) = if fb_did > 0 {
                        ([192, 0, 0], "192.0.0".to_string())
                    } else {
                        ([128, 0, 0], "128.0.0".to_string())
                    };
                    let fb_prof = CentralProfile {
                        ver: 1,
                        online: 1,
                        bit0: 0,
                        did: fb_did,
                        mid,
                        priority: fb_prio_arr,
                        role: ROLE_PRIMARY,
                        link_type: 0,
                        signed_b21: 0,
                        flags_b22: 2,
                    };
                    (prod_host.clone(), fallback_port, prod_did.clone(), fb_prio_str, fb_prof)
                }
            };

            let expected_cn = if !uid.trim().is_empty() && !target_did.trim().is_empty() && target_did != "0" {
                compute_cert_cn(&uid, &target_did, 14)
            } else {
                String::new()
            };
            let tls_cfg = if let Some(cached) = tls_cfg_cache.get(&expected_cn) {
                Arc::clone(cached)
            } else {
                let built = build_mtls_client_config_with_cn(&ca_pem, &dev_crt, &dev_key, &expected_cn)?;
                if tls_cfg_cache.len() >= 16 {
                    tls_cfg_cache.clear();
                }
                tls_cfg_cache.insert(expected_cn, Arc::clone(&built));
                built
            };
            let connector = TlsConnector::from(tls_cfg);

            let client_id = if !did.trim().is_empty() {
                did.trim().to_string()
            } else {
                format!("{}-{}", if did.is_empty() { "0" } else { &did }, hex::encode(mid))
            };

            let is_self_target = (!did.trim().is_empty() && target_did == did.trim())
                || ((target_ip == "127.0.0.1" || target_ip == lan_ip.to_string()) && target_port == port);

            // Asymmetric promotion/abdication hysteresis: require minimum promotion cooldown + consecutive healthy mTLS+MQTT probes
            if role_state.get() == ROLE_PRIMARY {
                let cooldown_done = promoted_at.is_none_or(|t| t.elapsed() >= abdicate_cooldown);
                let can_yield = cooldown_done
                    && !is_self_target
                    && peer_outranks_self(&peer_prof, &self_prof)
                    && verify_primary_mtls_mqtt(&target_ip, target_port, &client_id, &connector)
                        .await
                        .is_ok();
                if can_yield {
                    abdicate_streak += 1;
                } else {
                    abdicate_streak = 0;
                }
                if abdicate_streak >= abdicate_needed {
                    abdicate_streak = 0;
                    promoted_at = None;
                    role_state.set(ROLE_SECONDARY);
                    let ep = role_state.epoch();
                    tracing::info!(host = %target_ip, port = target_port, epoch = ep, "higher-priority Primary verified healthy via mTLS+MQTT; yielding back to Secondary");
                    bus.publish(
                        "local/central/selfRoleChange",
                        format!(r#"{{"role":2,"source":"abdicate","epoch":{ep}}}"#).into_bytes(),
                    );
                    let dd = data_dir.clone();
                    let pr = Arc::clone(&props);
                    tokio::spawn(async move {
                        persist_role_change_async(&dd, &pr, "secondary").await;
                    });
                    unhealthy_since = None;
                    tracker.record(ProbeState::Healthy);
                } else {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    continue;
                }
            }

            let connect_res = connect_and_sync_once(
                &target_ip,
                target_port,
                effective_fs_port,
                &psk_secret,
                &client_id,
                &target_did,
                &target_prio,
                &connector,
                &data_dir,
                &bus,
                &props,
                &store,
                &role_state,
                cancel.clone(),
            )
            .await;

            role_state.connected_to_primary.store(false, Ordering::Relaxed);

            match connect_res {
                Ok(()) => {
                    unhealthy_since = None;
                    tracker.record(ProbeState::Healthy);
                    if cancel.is_cancelled() {
                        break;
                    }
                }
                Err(e) => {
                    let first_fail = *unhealthy_since.get_or_insert_with(Instant::now);
                    let elapsed = first_fail.elapsed().as_secs();
                    let offline_now = tracker.record(ProbeState::Failed) || elapsed >= failover_secs;
                    tracing::debug!(error = %e, elapsed_s = elapsed, primary_offline = offline_now, "secondary mTLS link closed/failed");
                    if offline_now && can_failover {
                        let prev = role_state.set(ROLE_PRIMARY);
                        if prev != ROLE_PRIMARY {
                            promoted_at = Some(Instant::now());
                            let ep = role_state.epoch();
                            tracing::warn!(host = %target_ip, elapsed_s = elapsed, epoch = ep, "primary central unreachable; promoting to PRIMARY takeover");
                            bus.publish(
                                "local/central/selfRoleChange",
                                format!(r#"{{"role":1,"source":"failover","epoch":{ep}}}"#).into_bytes(),
                            );
                            let dd = data_dir.clone();
                            let pr = Arc::clone(&props);
                            tokio::spawn(async move {
                                persist_role_change_async(&dd, &pr, "primary").await;
                            });
                        }
                    }
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(retry_delay) => {}
            }
        }
    }

    if let Some(jh) = rpc_task.take() {
        stop_task_grace(rpc_tok, jh, Duration::from_millis(300)).await;
    }
    bus.unregister_rpc("local/central/getServiceStatus");
    bus.unregister_rpc("local/central/getServiceReady");
    bus.unregister_rpc("local/central/getRole");
    bus.unregister_rpc("local/central/getMasterInfo");
    Ok(())
}

pub(super) fn merge_patch_into(dst: &mut TablePatch, incoming: TablePatch) {
    if let Some(rep) = incoming.replace {
        dst.replace = Some(rep);
        dst.change = None;
        dst.delete = None;
        return;
    }
    if let Some(ref mut dst_rep) = dst.replace {
        if let Some(chgs) = incoming.change {
            for (k, v) in chgs {
                dst_rep.insert(k, v);
            }
        }
        if let Some(dels) = incoming.delete {
            for k in dels {
                dst_rep.remove(&k);
            }
        }
        return;
    }
    if let Some(chgs) = incoming.change {
        let dst_chg = dst.change.get_or_insert_with(BTreeMap::new);
        for (k, v) in chgs {
            if let Some(ref mut dst_del) = dst.delete {
                dst_del.retain(|dk| dk != &k);
            }
            dst_chg.insert(k, v);
        }
    }
    if let Some(dels) = incoming.delete {
        let dst_del = dst.delete.get_or_insert_with(Vec::new);
        for k in dels {
            if let Some(ref mut dst_chg) = dst.change {
                dst_chg.remove(&k);
            }
            if !dst_del.iter().any(|dk| dk == &k) {
                dst_del.push(k);
            }
        }
    }
}

pub(super) fn parse_hotdata_to_sync2(obj: &Value) -> Result<(bool, BTreeMap<String, TablePatch>)> {
    let Some(root) = obj.as_object() else {
        bail!("Invalid hotDataSync payload");
    };
    if root.contains_key("data") || root.contains_key("clear") {
        return parse_sync2_object(obj);
    }
    let table = match root.get("table") {
        None | Some(Value::Null) => "appMsg",
        Some(Value::String(s)) if valid_sync2_table(s) => s.as_str(),
        _ => bail!("Invalid hotDataSync table field"),
    };
    let mut chg = BTreeMap::new();
    if let Some(raw_items) = root.get("items") {
        let Some(items) = raw_items.as_object() else {
            bail!("Invalid hotDataSync items field");
        };
        for (k, v) in items {
            chg.insert(k.clone(), encode_hot_value(v));
        }
    } else if root.contains_key("key") || root.contains_key("value") {
        let Some(key) = root.get("key").and_then(|v| v.as_str()) else {
            bail!("Invalid hotDataSync key field");
        };
        let Some(val) = root.get("value") else {
            bail!("Invalid hotDataSync value field");
        };
        chg.insert(key.to_string(), encode_hot_value(val));
    } else {
        bail!("Invalid hotDataSync payload");
    }
    let mut tables = BTreeMap::new();
    if !chg.is_empty() {
        tables.insert(
            table.to_string(),
            TablePatch {
                change: Some(chg),
                ..Default::default()
            },
        );
    }
    Ok((false, tables))
}

pub(super) fn apply_coalesced_hotdata_batch(store: &HubStore, batch: &[(String, Vec<u8>)]) -> Result<(usize, usize)> {
    let mut accum_clear = false;
    let mut accum_tables: BTreeMap<String, TablePatch> = BTreeMap::new();
    let mut valid_msgs = 0usize;

    for (topic, raw) in batch {
        let parsed = serde_json::from_slice::<Value>(raw)
            .map_err(anyhow::Error::from)
            .and_then(|v| parse_hotdata_to_sync2(&v));
        match parsed {
            Ok((clear, tables)) => {
                valid_msgs += 1;
                if clear {
                    accum_clear = true;
                    accum_tables.clear();
                }
                for (tbl, patch) in tables {
                    if let Some(existing) = accum_tables.get_mut(&tbl) {
                        merge_patch_into(existing, patch);
                    } else {
                        accum_tables.insert(tbl, patch);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(topic = %topic, error = %e, "hotDataSync apply failed; preserving previous snapshot");
            }
        }
    }
    if valid_msgs == 0 {
        return Ok((0, 0));
    }
    let ops = if accum_clear || !accum_tables.is_empty() {
        store.hot_apply_sync2(accum_clear, &accum_tables)?
    } else {
        0
    };
    Ok((ops, valid_msgs))
}

pub(super) async fn flush_hds_batch(
    pending: &mut Vec<(String, Vec<u8>)>,
    first_at: &mut Option<tokio::time::Instant>,
    flush_at: &mut Option<tokio::time::Instant>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
) {
    *first_at = None;
    *flush_at = None;
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    let batch_len = batch.len();
    let st_c = Arc::clone(store);
    match tokio::task::spawn_blocking(move || apply_coalesced_hotdata_batch(&st_c, &batch)).await {
        Ok(Ok((ops, valid_msgs))) => {
            if valid_msgs > 0 {
                role_state.last_sync_ts.store(unix_now_secs(), Ordering::Relaxed);
                tracing::debug!(msgs = batch_len, valid = valid_msgs, applied = ops, "applied coalesced Primary hotDataSync batch");
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "hotDataSync batch apply failed; preserving previous snapshot");
        }
        Err(e) => {
            tracing::warn!(error = %e, "hotDataSync batch apply task panicked");
        }
    }
}
