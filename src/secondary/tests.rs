use super::*;
use serde_json::json;

#[test]
fn sync2_strict_validation_and_conflict_rules() {
    let dir = std::env::temp_dir().join(format!("xh_sync2_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = HubStore::open(&dir).unwrap();
    store.hot_set("appMsg", "a", "1").unwrap();
    store.hot_set("appMsg", "b", "2").unwrap();

    // 1. clear=true + bad data field type must reject AND preserve existing table rows.
    assert!(apply_hotdata_delta(&store, &json!({"clear": true, "data": "bad"})).is_err());
    assert_eq!(store.hot_get("appMsg", "a").unwrap().as_deref(), Some("1"));
    assert_eq!(store.hot_get("appMsg", "b").unwrap().as_deref(), Some("2"));

    // 2. Malformed element inside delete array must reject AND preserve table.
    assert!(
        apply_hotdata_delta(
            &store,
            &json!({"clear": true, "data": {"appMsg": {"delete": [123]}}})
        )
        .is_err()
    );
    assert_eq!(store.hot_get("appMsg", "a").unwrap().as_deref(), Some("1"));

    // 3. Invalid table name sqlite_master must reject.
    assert!(
        apply_hotdata_delta(
            &store,
            &json!({"data": {"sqlite_master": {"change": {"x": "1"}}}})
        )
        .is_err()
    );

    // 4. Empty replace={} ignored while applying change={"a":"new"}, keeping "b".
    apply_hotdata_delta(
        &store,
        &json!({"data": {"appMsg": {"replace": {}, "change": {"a": "new"}}}}),
    )
    .unwrap();
    assert_eq!(store.hot_get("appMsg", "a").unwrap().as_deref(), Some("new"));
    assert_eq!(store.hot_get("appMsg", "b").unwrap().as_deref(), Some("2"));

    // 5. Same key in both change and delete: delete wins.
    apply_hotdata_delta(
        &store,
        &json!({"data": {"appMsg": {"change": {"a": "2"}, "delete": ["a"]}}}),
    )
    .unwrap();
    assert!(store.hot_get("appMsg", "a").unwrap().is_none());
    assert_eq!(store.hot_get("appMsg", "b").unwrap().as_deref(), Some("2"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn peer_outranks_self_rejects_equal_and_lower_priority() {
    let self_p = CentralProfile {
        priority: [160, 0, 0],
        online: 1,
        did: 200,
        ..Default::default()
    };
    assert!(!peer_outranks_self(&self_p, &self_p));
    let lower = CentralProfile {
        priority: [150, 0, 0],
        online: 1,
        did: 999,
        ..Default::default()
    };
    assert!(!peer_outranks_self(&lower, &self_p));
    let higher = CentralProfile {
        priority: [192, 0, 0],
        online: 1,
        did: 100,
        ..Default::default()
    };
    assert!(peer_outranks_self(&higher, &self_p));
}

#[cfg(unix)]
#[test]
fn filesync_permissions_0600_0700_and_manifest_filename_validation() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("xh_fs_perm_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = HubStore::open(&root).unwrap();
    let fs_root = root.join("local/filesync");
    ensure_private_dir(&fs_root).unwrap();
    let dir_mode = std::fs::metadata(&fs_root).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    let state_path = fs_root.join("state.json");
    write_filesync_state(
        &fs_root,
        &FileSyncState {
            generation: 1,
            prev_generation: 0,
        },
    )
    .unwrap();
    let file_mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    // Pre-existing symlink target must not be followed by sync_write_file (replaced atomically or rejected).
    let secret = root.join("secret.txt");
    std::fs::write(&secret, b"KEEP").unwrap();
    let sym = fs_root.join("target.json");
    std::os::unix::fs::symlink(&secret, &sym).unwrap();
    sync_write_file(&sym, b"NEW", 0o600).unwrap();
    assert_eq!(std::fs::read(&secret).unwrap(), b"KEEP");
    assert_eq!(std::fs::read(&sym).unwrap(), b"NEW");
    assert_eq!(std::fs::symlink_metadata(&sym).unwrap().permissions().mode() & 0o777, 0o600);

    // recover_filesync_txn must reject traversal filenames inside manifest.json
    let txn_dir = fs_root.join("txn");
    ensure_private_dir(&txn_dir).unwrap();
    let bad_manifest = serde_json::to_vec(&FileSyncTxnManifest {
        generation: 2,
        prev_generation: 1,
        config_changed: false,
        old_config: BTreeMap::new(),
        new_config: BTreeMap::new(),
        writes: vec![TxnWriteEntry {
            dir: "cloudGraphs".into(),
            name: "../escape.json".into(),
            sha256: String::new(),
            had_prev: false,
        }],
        deletes: vec![],
    })
    .unwrap();
    sync_write_file(&txn_dir.join("manifest.json"), &bad_manifest, 0o600).unwrap();
    assert!(recover_filesync_txn(&store).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn filesync_retains_txn_journal_when_rollback_fails() {
    let root = std::env::temp_dir().join(format!("xh_fs_rb_keep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let txn_dir = root.join("local/filesync/txn");
    ensure_private_dir(&txn_dir).unwrap();
    let manifest_path = txn_dir.join("manifest.json");
    std::fs::write(&manifest_path, b"{\"generation\":7}").unwrap();

    // Failed rollback must preserve txn_dir and its manifest for recovery.
    let removed_on_err = finalize_rollback_txn_dir(
        &txn_dir,
        Err(anyhow::anyhow!("simulated ENOSPC during rollback")),
    );
    assert!(!removed_on_err);
    assert!(txn_dir.is_dir());
    assert!(manifest_path.is_file());

    // Successful rollback removes txn_dir cleanly.
    let removed_on_ok = finalize_rollback_txn_dir(&txn_dir, Ok(()));
    assert!(removed_on_ok);
    assert!(!txn_dir.exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn secondary_waits_for_suback_before_ready_and_rejects_failed_suback() {
    use crate::certs::{build_mtls_server_config, load_or_generate_central_certs};
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsAcceptor;

    let root = std::env::temp_dir().join(format!("xh_sec_suback_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let id_dir = root.join("identity");
    let (ca_pem, srv_crt, srv_key) =
        load_or_generate_central_certs(&root, &id_dir, "1000000001", "123456789").unwrap();
    let srv_cfg = build_mtls_server_config(&ca_pem, &srv_crt, &srv_key).unwrap();
    let acceptor = TlsAcceptor::from(srv_cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut rx = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0);
            rx.extend_from_slice(&buf[..n]);
            if let Some((MqttPacket::Connect { .. }, used)) = decode_mqtt_packet(&rx).unwrap() {
                rx.drain(..used);
                break;
            }
        }
        let connack = encode_mqtt_packet(&MqttPacket::ConnAck { code: 0 }).unwrap();
        tls.write_all(&connack).await.unwrap();
        let (pid, count) = loop {
            if let Some((pkt, used)) = decode_mqtt_packet(&rx).unwrap() {
                rx.drain(..used);
                match pkt {
                    MqttPacket::Subscribe { packet_id, filters } => break (packet_id, filters.len()),
                    MqttPacket::Publish { topic, .. } => {
                        panic!("secondary published {topic} before receiving SUBACK");
                    }
                    _ => {}
                }
            }
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0);
            rx.extend_from_slice(&buf[..n]);
        };
        assert_eq!(pid, 1);
        let mut codes = vec![0u8; count];
        *codes.last_mut().unwrap() = 0x80;
        let suback = encode_mqtt_packet(&MqttPacket::SubAck { packet_id: pid, codes }).unwrap();
        tls.write_all(&suback).await.unwrap();
        let _ = tls.shutdown().await;
    });

    let cli_cfg = build_mtls_client_config_with_cn(
        &ca_pem,
        &srv_crt,
        &srv_key,
        &compute_cert_cn("1000000001", "123456789", 14),
    )
    .unwrap();
    let connector = TlsConnector::from(cli_cfg);
    let bus = Arc::new(MipsBus::new());
    let props = Arc::new(PropertyStore::new(root.join("persist.json"), &[]));
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role_state = Arc::new(HubRoleState::new(ROLE_UNKNOWN));

    let res = connect_and_sync_once(
        "127.0.0.1",
        port,
        0,
        &[],
        "987654321",
        "123456789",
        "192.0.0",
        &connector,
        &root,
        &bus,
        &props,
        &store,
        &role_state,
        CancellationToken::new(),
    )
    .await;

    assert!(res.is_err(), "failed SUBACK must reject session");
    assert!(!role_state.connected_to_primary.load(Ordering::Relaxed));
    assert_ne!(role_state.get(), ROLE_SECONDARY);
    srv_task.await.unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn filesync_rejects_symlinked_ancestors_without_escaping_data_dir() {
    let root = std::env::temp_dir().join(format!("xh_fs_sym_anc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let outside = root.join("outside");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let store = HubStore::open(&data_dir).unwrap();

    // Symlink an intermediate ancestor (`share/custom/automation` -> outside).
    let custom_dir = data_dir.join("share/custom");
    std::fs::create_dir_all(&custom_dir).unwrap();
    std::os::unix::fs::symlink(&outside, custom_dir.join("automation")).unwrap();

    let rule_raw = br#"{"id":"g1","nodes":[]}"#;
    let sha = hex::encode(Sha256::digest(rule_raw));
    let b64 = base64::engine::general_purpose::STANDARD.encode(rule_raw);
    let payload = serde_json::to_vec(&json!({
        "version": 2,
        "ok": true,
        "complete": true,
        "config_complete": true,
        "config": {"k": "v"},
        "dirs": {
            "cloudGraphs": {"status": "complete", "count": 1},
            "autoLocal": {"status": "not_provided", "count": 0}
        },
        "files": [{
            "dir": "cloudGraphs",
            "name": "escape.json",
            "sha256": sha,
            "data_b64": b64
        }]
    }))
    .unwrap();

    let err = apply_filesync_payload(&store, &payload, None).unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink rejection, got: {err}"
    );
    assert!(
        !outside.join("cloudGraphs").exists(),
        "fileSync must never create directories or write files outside data_dir via symlinked ancestor"
    );
    assert!(store.hot_get("config", "k").unwrap().is_none());

    // Also verify symlinked `local/filesync` ancestor is rejected by recover_filesync_txn.
    std::fs::remove_file(custom_dir.join("automation")).unwrap();
    let local_dir = data_dir.join("local");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::os::unix::fs::symlink(&outside, local_dir.join("filesync")).unwrap();
    assert!(recover_filesync_txn(&store).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn build_primary_candidates_prefers_configured_primary_over_spoofed_high_priority_peer() {
    use crate::mdns::DiscoveredPeer;
    use std::net::Ipv4Addr;

    let mid = compute_mid("1000000001", "2000000001");
    let peers = PeerDiscoveryStore::new();
    let spoof_ip = Ipv4Addr::new(198, 51, 100, 99);
    let real_ip = Ipv4Addr::new(198, 51, 100, 10);

    // Spoofed unauthenticated peer claims max priority [255, 255, 255].
    peers.upsert_beacon(
        "udp:999999@198.51.100.99".into(),
        DiscoveredPeer {
            instance: "spoof".into(),
            host: spoof_ip.to_string(),
            ip: spoof_ip,
            port: 18883,
            profile: CentralProfile {
                ver: 1,
                online: 1,
                did: 999999,
                mid,
                priority: [255, 255, 255],
                role: ROLE_PRIMARY,
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );

    // Even when the real Primary is only configured via production_host (not yet in mDNS),
    // it must be tried BEFORE the unverified spoofed peer, while keeping the spoofed peer as fallback.
    let cands = build_primary_candidates(
        &peers,
        &mid,
        222222,
        Ipv4Addr::new(198, 51, 100, 20),
        &real_ip.to_string(),
        "111111",
        18883,
    );
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].ip, real_ip.to_string());
    assert_eq!(cands[0].did, "111111");
    assert_eq!(cands[1].ip, spoof_ip.to_string());
    assert_eq!(cands[1].did, "999999");

    // When the real Primary IS discovered in mDNS with matching DID, it stays first and deduped.
    peers.upsert(
        "real@198.51.100.10".into(),
        DiscoveredPeer {
            instance: "real".into(),
            host: real_ip.to_string(),
            ip: real_ip,
            port: 18883,
            profile: CentralProfile {
                ver: 1,
                online: 1,
                did: 111111,
                mid,
                priority: [192, 0, 0],
                role: ROLE_PRIMARY,
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );
    let cands2 = build_primary_candidates(
        &peers,
        &mid,
        222222,
        Ipv4Addr::new(198, 51, 100, 20),
        &real_ip.to_string(),
        "111111",
        18883,
    );
    assert_eq!(cands2.len(), 2);
    assert_eq!(cands2[0].ip, real_ip.to_string());
    assert_eq!(cands2[0].did, "111111");
    assert_eq!(cands2[1].ip, spoof_ip.to_string());
}

#[tokio::test]
async fn spoofed_high_priority_peer_does_not_cause_split_brain_or_block_real_primary() {
    use crate::certs::{
        build_mtls_server_config, issue_device_cert_from_ca_dir, load_or_generate_central_certs,
    };
    use crate::mdns::DiscoveredPeer;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsAcceptor;

    let root = std::env::temp_dir().join(format!("xh_sec_poison_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let p_dir = root.join("primary");
    let s_dir = root.join("secondary");
    let p_id = p_dir.join("identity");
    let s_id = s_dir.join("identity");
    std::fs::create_dir_all(&p_id).unwrap();
    std::fs::create_dir_all(&s_id).unwrap();

    let uid = "1000000001";
    let homeid = "2000000001";
    let p_did = "111111111";
    let s_did = "222222222";
    let (ca_pem, p_crt, p_key) = load_or_generate_central_certs(&p_dir, &p_id, uid, p_did).unwrap();
    let _ = issue_device_cert_from_ca_dir(
        &p_id.join("central_service"),
        &s_id.join("central_service"),
        uid,
        s_did,
    )
    .unwrap();

    let srv_cfg = build_mtls_server_config(&ca_pem, &p_crt, &p_key).unwrap();
    let acceptor = TlsAcceptor::from(srv_cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real_port = listener.local_addr().unwrap().port();

    // Minimal real Primary mTLS MQTT server that accepts CONNECT + SUBSCRIBE.
    let srv_cancel = CancellationToken::new();
    let srv_cancel_c = srv_cancel.clone();
    let srv_task = tokio::spawn(async move {
        tokio::select! {
            _ = srv_cancel_c.cancelled() => {}
            Ok((tcp, _)) = listener.accept() => {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut rx = Vec::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        tokio::select! {
                            _ = srv_cancel_c.cancelled() => break,
                            res = tls.read(&mut buf) => {
                                let Ok(n) = res else { break };
                                if n == 0 { break; }
                                rx.extend_from_slice(&buf[..n]);
                                while let Ok(Some((pkt, used))) = decode_mqtt_packet(&rx) {
                                    rx.drain(..used);
                                    match pkt {
                                        MqttPacket::Connect { .. } => {
                                            let ack = encode_mqtt_packet(&MqttPacket::ConnAck { code: 0 }).unwrap();
                                            let _ = tls.write_all(&ack).await;
                                        }
                                        MqttPacket::Subscribe { packet_id, filters } => {
                                            let ack = encode_mqtt_packet(&MqttPacket::SubAck {
                                                packet_id,
                                                codes: vec![0; filters.len()],
                                            }).unwrap();
                                            let _ = tls.write_all(&ack).await;
                                        }
                                        MqttPacket::PingReq => {
                                            let resp = encode_mqtt_packet(&MqttPacket::PingResp).unwrap();
                                            let _ = tls.write_all(&resp).await;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Inject a spoofed [255,255,255] peer pointing to an unreachable IP:port.
    let mid = compute_mid(uid, homeid);
    let peers = PeerDiscoveryStore::new();
    peers.upsert_beacon(
        "udp:999999999@198.51.100.250".into(),
        DiscoveredPeer {
            instance: "spoof-high-prio".into(),
            host: "198.51.100.250".into(),
            ip: Ipv4Addr::new(198, 51, 100, 250),
            port: 1,
            profile: CentralProfile {
                ver: 1,
                online: 1,
                did: 999999999,
                mid,
                priority: [255, 255, 255],
                role: ROLE_PRIMARY,
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = s_dir.clone();
    cfg.core.identity_dir = s_id.clone();
    cfg.core.production_host = "127.0.0.1".into();
    cfg.core.production_did = p_did.into();
    cfg.core.production_port = real_port;
    cfg.core.failover_timeout_secs = 2;
    cfg.core.lan_ip = "198.51.100.20".into();
    cfg.identity.did = s_did.into();
    cfg.identity.uid = uid.into();
    cfg.identity.homeid = homeid.into();
    cfg.identity.priority = "160.0.0".into();
    cfg.ports.central_mqtt_tls = 0;
    cfg.ports.filesync_tls_psk = 0;
    cfg.features.primary_failover = true;

    let bus = Arc::new(MipsBus::new());
    let props = Arc::new(PropertyStore::new(s_dir.join("persist.json"), &[]));
    let store = Arc::new(HubStore::open(&s_dir).unwrap());
    let role_state = Arc::new(HubRoleState::new(ROLE_UNKNOWN));
    let cancel = CancellationToken::new();

    let sec_task = tokio::spawn(run_secondary_hub(
        Arc::new(RwLock::new(cfg)),
        Arc::clone(&bus),
        Arc::clone(&props),
        Arc::clone(&store),
        Arc::clone(&role_state),
        Arc::clone(&peers),
        cancel.clone(),
    ));

    let mut connected = false;
    for _ in 0..50 {
        if role_state.connected_to_primary.load(Ordering::Relaxed)
            && role_state.get() == ROLE_SECONDARY
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        connected,
        "secondary must connect to real Primary despite spoofed [255,255,255] peer (role={})",
        role_state.get()
    );
    assert_eq!(role_state.get(), ROLE_SECONDARY);
    assert_eq!(
        *role_state.master_did.read().unwrap(),
        p_did,
        "master_did should reflect authenticated real Primary"
    );

    cancel.cancel();
    srv_cancel.cancel();
    let _ = sec_task.await;
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&root);
}
