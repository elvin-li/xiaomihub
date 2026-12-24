#![allow(unused_imports)]
use super::*;


#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_and_sync_once(
    host: &str,
    port: u16,
    filesync_port: u16,
    psk_secret: &[u8],
    client_id: &str,
    target_did: &str,
    target_prio: &str,
    connector: &TlsConnector,
    data_dir: &std::path::Path,
    bus: &Arc<MipsBus>,
    props: &Arc<PropertyStore>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    cancel: CancellationToken,
) -> Result<()> {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, port))).await??;
    let sni_str = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        "localhost".to_string()
    } else {
        host.to_string()
    };
    let sni = ServerName::try_from(sni_str)?;
    let mut tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp)).await??;

    // Xiaomi central_service connects with client_id = DID, keepalive = 15s, no username/password
    let connect = encode_mqtt_packet(&MqttPacket::Connect {
        client_id: client_id.to_string(),
        username: None,
        password: None,
        keepalive: 15,
    })?;
    tls_write_timed(&mut tls, &connect).await?;

    struct FsRunnerGuard {
        tok: CancellationToken,
        handle: Option<tokio::task::JoinHandle<()>>,
    }
    impl FsRunnerGuard {
        async fn shutdown(&mut self, grace: Duration) {
            if let Some(jh) = self.handle.take() {
                stop_task_grace(self.tok.clone(), jh, grace).await;
            } else {
                self.tok.cancel();
            }
        }
    }
    impl Drop for FsRunnerGuard {
        fn drop(&mut self) {
            self.tok.cancel();
            if let Some(h) = self.handle.take() {
                h.abort();
            }
        }
    }

    let fs_pending = Arc::new(AtomicBool::new(false));
    let fs_notify = Arc::new(tokio::sync::Notify::new());
    let mut fs_guard = if filesync_port > 0 && !psk_secret.is_empty() {
        let fs_tok = cancel.child_token();
        let fs_tok_c = fs_tok.clone();
        let fs_host = host.to_string();
        let fs_id = format!("DID={client_id}");
        let fs_psk = psk_secret.to_vec();
        let fs_store = Arc::clone(store);
        let fs_bus = Arc::clone(bus);
        let fs_pend = Arc::clone(&fs_pending);
        let fs_not = Arc::clone(&fs_notify);
        let jh = tokio::spawn(async move {
            loop {
                if !fs_pend.swap(false, Ordering::AcqRel) {
                    tokio::select! {
                        _ = fs_tok_c.cancelled() => break,
                        _ = fs_not.notified() => continue,
                    }
                }
                let res = tokio::select! {
                    _ = fs_tok_c.cancelled() => break,
                    r = sync_filesync_psk_detailed(&fs_host, filesync_port, &fs_id, &fs_psk, &fs_store) => r,
                };
                match res {
                    Ok(out) => {
                        tracing::debug!(changes = out.total_changes(), rules_changed = out.rules_changed(), "fileSync completed");
                        if out.rules_changed() {
                            fs_bus.publish("local/automation/reload", br#"{"source":"fileSync"}"#.to_vec());
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "fileSync skipped/failed");
                    }
                }
            }
        });
        Some(FsRunnerGuard {
            tok: fs_tok,
            handle: Some(jh),
        })
    } else {
        None
    };

    let mut rx_buf = Vec::with_capacity(16384);
    let mut tmp = [0u8; 8192];
    let mut sub_sent = false;
    let mut seq = 1u32;
    let mut ping_tick = tokio::time::interval(Duration::from_secs(10));
    ping_tick.tick().await;
    let mut last_rx = Instant::now();
    let mut pending_hds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pending_hds_bytes: usize = 0;
    const MAX_PENDING_HDS_BYTES: usize = 4 * 1024 * 1024;
    let mut hds_first_at: Option<tokio::time::Instant> = None;
    let mut hds_flush_at: Option<tokio::time::Instant> = None;

    let session_res: Result<()> = loop {
        while let Some((pkt, used)) = match decode_mqtt_packet(&rx_buf) {
            Ok(v) => v,
            Err(e) => {
                flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                if let Some(ref mut g) = fs_guard {
                    g.shutdown(Duration::from_millis(500)).await;
                }
                return Err(e);
            }
        } {
            if used == rx_buf.len() {
                rx_buf.clear();
            } else {
                rx_buf.drain(..used);
            }
            match pkt {
                MqttPacket::ConnAck { code } => {
                    if code != 0 {
                        bail!("primary MQTT CONNACK rejected: code={code}");
                    }
                    let prev = role_state.set(ROLE_SECONDARY);
                    role_state.connected_to_primary.store(true, Ordering::Relaxed);
                    role_state.master_port.store(port, Ordering::Relaxed);
                    *role_state.master_ip.write().unwrap_or_else(|e| e.into_inner()) = host.to_string();
                    if !target_did.is_empty() && target_did != "0" {
                        *role_state.master_did.write().unwrap_or_else(|e| e.into_inner()) = target_did.to_string();
                    }
                    if !target_prio.is_empty() {
                        *role_state.master_priority.write().unwrap_or_else(|e| e.into_inner()) = target_prio.to_string();
                    }
                    if prev != ROLE_SECONDARY {
                        bus.publish("local/central/selfRoleChange", br#"{"role":2,"source":"mtls"}"#.to_vec());
                        let dd = data_dir.to_path_buf();
                        let pr = Arc::clone(props);
                        tokio::spawn(async move {
                            persist_role_change_async(&dd, &pr, "secondary").await;
                        });
                    }
                    if !sub_sent {
                        sub_sent = true;
                        let mut filters = vec![
                            "master/#".to_string(),
                            "remote/central/#".to_string(),
                            "remote/hotDataSync/#".to_string(),
                            "remote/fileSync/#".to_string(),
                        ];
                        if !client_id.is_empty() {
                            filters.push(format!("{client_id}/#"));
                        }
                        let sub = encode_mqtt_packet(&MqttPacket::Subscribe {
                            packet_id: 1,
                            filters,
                        })?;
                        tls_write_timed(&mut tls, &sub).await?;

                        // Announce hotDataSync/secondaryReady in MIPS TLV framing
                        let hds_ready = pack_mips_message(seq, br#"{"apiLevel":1}"#, None, "local");
                        seq = seq.wrapping_add(1);
                        let ready_wire = encode_mqtt_packet(&MqttPacket::Publish {
                            topic: "master/hotDataSync/secondaryReady".into(),
                            payload: hds_ready,
                            qos: 0,
                            packet_id: None,
                        })?;
                        tls_write_timed(&mut tls, &ready_wire).await?;
                        tracing::info!(primary = %host, port, master_did = %target_did, "connected to Primary mTLS broker & subscribed");
                        if filesync_port > 0 && !psk_secret.is_empty() {
                            fs_pending.store(true, Ordering::Release);
                            fs_notify.notify_one();
                        }
                    }
                }
                MqttPacket::Publish { topic, payload, qos, packet_id } => {
                    if qos == 1 {
                        if let Some(pid) = packet_id {
                            tls_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PubAck { packet_id: pid })?)
                                .await?;
                        }
                    }
                    // Unpack MIPS TLV if wrapped by official Xiaomi central_service, else raw JSON
                    let json_bytes: Vec<u8> = if let Some(msg) = unpack_mips_message(&payload) {
                        msg.payload
                    } else {
                        payload.clone()
                    };

                    if topic.ends_with("/hotDataSync/sync2") || topic_matches("remote/hotDataSync/#", &topic) {
                        let now = tokio::time::Instant::now();
                        if pending_hds.is_empty() {
                            hds_first_at = Some(now);
                        }
                        pending_hds_bytes = pending_hds_bytes.saturating_add(topic.len() + json_bytes.len());
                        pending_hds.push((topic.clone(), json_bytes.clone()));
                        let max_dl = hds_first_at.unwrap_or(now) + Duration::from_millis(1800);
                        hds_flush_at = Some((now + Duration::from_millis(1000)).min(max_dl));
                        if pending_hds.len() >= 256 || pending_hds_bytes >= MAX_PENDING_HDS_BYTES {
                            flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                            pending_hds_bytes = 0;
                        }
                    } else if topic_matches("remote/fileSync/#", &topic) && filesync_port > 0 && !psk_secret.is_empty() {
                        fs_pending.store(true, Ordering::Release);
                        fs_notify.notify_one();
                    } else if json_bytes.windows(10).any(|w| w == b"master_did") {
                        if let Ok(v) = serde_json::from_slice::<Value>(&json_bytes) {
                            if let Some(md) = v.get("master_did").and_then(|x| x.as_str()) {
                                *role_state.master_did.write().unwrap_or_else(|e| e.into_inner()) = md.to_string();
                            }
                        }
                    }
                    bus.publish(&topic, json_bytes);
                }
                MqttPacket::PingResp | MqttPacket::SubAck { .. } | MqttPacket::PubAck { .. } => {}
                MqttPacket::Disconnect => {
                    flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                    if let Some(ref mut g) = fs_guard {
                        g.shutdown(Duration::from_millis(500)).await;
                    }
                    bail!("primary sent MQTT DISCONNECT");
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        if last_rx.elapsed() >= Duration::from_secs(35) {
            break Err(anyhow::anyhow!("mTLS primary keepalive rx timeout (>35s)"));
        }

        tokio::select! {
            _ = cancel.cancelled() => break Ok(()),
            _ = async {
                match hds_flush_at {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                pending_hds_bytes = 0;
            }
            n_res = tls.read(&mut tmp) => {
                match n_res {
                    Ok(0) => break Err(anyhow::anyhow!("mTLS EOF from primary")),
                    Ok(n) => {
                        last_rx = Instant::now();
                        if rx_buf.len() + n > 4 * 1024 * 1024 {
                            break Err(anyhow::anyhow!("secondary MQTT buffer overflow"));
                        }
                        rx_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) => break Err(e.into()),
                }
            }
            _ = ping_tick.tick() => {
                if let Err(e) = tls_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PingReq)?).await {
                    break Err(e);
                }
            }
        }
    };
    flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
    if let Some(ref mut g) = fs_guard {
        g.shutdown(Duration::from_millis(500)).await;
    }
    session_res
}
