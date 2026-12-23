#![allow(unused_imports)]
use super::*;


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hotdatasync_single_write_failed_commit_rejected_and_empty_bootstrap_clears_stale() {
    let root = temp_test_dir("hds_single");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000003", "123456791");

    let p_mqtt = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456791".into();
    pri_cfg.identity.uid = "1000000003".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = 0;
    pri_cfg.features.primary_automation = false;

    let mut sec_cfg = NativeConfig::default();
    sec_cfg.identity.did = "987654322".into();
    sec_cfg.identity.uid = "1000000003".into();
    sec_cfg.core.production_host = "127.0.0.1".into();
    sec_cfg.core.production_did = "123456791".into();
    sec_cfg.core.production_port = p_mqtt;
    sec_cfg.core.offline_floor = false;
    sec_cfg.core.data_dir = sec_data.clone();
    sec_cfg.core.identity_dir = id_dir.clone();
    sec_cfg.ports.central_mqtt_tls = free_tcp_port();
    sec_cfg.ports.filesync_tls_psk = 0;
    sec_cfg.features.primary_failover = false;

    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();
    let pri_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Pre-seed stale key in Secondary's empty Primary `automation` table!
    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    sec_store.hot_set("automation", "stale_k", "stale_v").unwrap();
    let sec_bus = Arc::new(MipsBus::new());
    let mut sec_hds_rx = sec_bus.subscribe("#");
    let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
    let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let peers = PeerDiscoveryStore::new();
    let sec_tok = CancellationToken::new();
    let sec_task = tokio::spawn({
        let c = Arc::new(RwLock::new(sec_cfg));
        let b = Arc::clone(&sec_bus);
        let p = Arc::clone(&sec_props);
        let s = Arc::clone(&sec_store);
        let r = Arc::clone(&sec_role);
        let t = sec_tok.clone();
        async move { let _ = run_secondary_hub(c, b, p, s, r, peers, t).await; }
    });

    let mut synced_bootstrap = false;
    for _ in 0..30 {
        if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
            && sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed) > 0
        {
            synced_bootstrap = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_bootstrap);
    // Empty `automation` table on Primary must clear stale row on Secondary during bootstrap!
    assert!(sec_store.hot_get("automation", "stale_k").unwrap().is_none());

    while sec_hds_rx.try_recv().is_ok() {}

    // 1. Valid commit: exactly 1 SQLite change on Primary and 1 SQLite change on Secondary (NOT 2)!
    let pri_before = pri_store.hot_total_changes();
    let sec_before = sec_store.hot_total_changes();
    let ok_rep = pri_bus
        .call_rpc(
            "local/hotDataSync/commit",
            br#"{"clear":false,"data":{"appMsg":{"change":{"single_k":"single_v"}}}}"#.to_vec(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&ok_rep).contains(r#""result":"ok""#));

    let mut got_single = false;
    for _ in 0..50 {
        if sec_store.hot_get("appMsg", "single_k").unwrap().as_deref() == Some("single_v") {
            got_single = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_single);
    assert_eq!(pri_store.hot_total_changes() - pri_before, 1);
    assert_eq!(sec_store.hot_total_changes() - sec_before, 1);

    while sec_hds_rx.try_recv().is_ok() {}
    let ts_before = sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed);

    // 2. Rejected payload: Primary must return error AND NOT forward anything to Secondary!
    let err_rep = pri_bus
        .call_rpc(
            "local/hotDataSync/commit",
            br#"{"clear":true,"data":"bad"}"#.to_vec(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let err_str = String::from_utf8_lossy(&err_rep);
    assert!(err_str.contains(r#""result":"error""#), "expected error reply, got {err_str}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(sec_store.hot_get("appMsg", "single_k").unwrap().as_deref(), Some("single_v"));
    assert_eq!(sec_role.last_sync_ts.load(std::sync::atomic::Ordering::Relaxed), ts_before);
    while let Ok(m) = sec_hds_rx.try_recv() {
        assert!(!m.topic.contains("hotDataSync"), "rejected payload was forwarded to secondary: {}", m.topic);
    }

    sec_tok.cancel();
    pri_tok.cancel();
    let _ = sec_task.await;
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn filesync_r1_rejects_incomplete_oversized_unreadable_and_rolls_back_mid_batch_failures() {
    let root = temp_test_dir("fs_r1_err");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000004", "123456792");

    let p_mqtt = free_tcp_port();
    let p_fs = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456792".into();
    pri_cfg.identity.uid = "1000000004".into();
    pri_cfg.identity.miot_key = "0123456789abcdef".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = p_fs;
    pri_cfg.features.primary_automation = false;

    let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
    let pri_local = pri_data.join("share/custom/autoLocal/graphs");
    std::fs::create_dir_all(&pri_cloud).unwrap();
    std::fs::create_dir_all(&pri_local).unwrap();
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v1")).unwrap();
    std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();
    std::fs::write(pri_local.join("loc_1.jsonz"), make_test_jsonz("loc_1_v1")).unwrap();

    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    pri_store.hot_set("config", "k", "old").unwrap();
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();
    let pri_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    wait_tcp_ready(p_fs).await;

    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
    let sec_local = sec_data.join("share/custom/autoLocal/graphs");
    let out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(out.files_written, 3);
    assert_eq!(out.config_changes, 1);
    let prior_a = std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap();
    let prior_b = std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap();

    // 1. Oversized single rule (4 MiB + 1) -> snapshot marked incomplete/files=null -> Secondary Err, keeps valid rule_b + config.
    {
        let oversized = std::fs::File::create(pri_cloud.join("rule_b.jsonz")).unwrap();
        oversized.set_len(4 * 1024 * 1024 + 1).unwrap();
    }
    pri_store.hot_set("config", "k", "should_not_apply").unwrap();
    assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
    assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));

    // 2. Cumulative payload > 6 MiB (two 3.5 MiB files) -> rejected cleanly.
    {
        let f1 = std::fs::File::create(pri_cloud.join("rule_b.jsonz")).unwrap();
        f1.set_len(3_500_000).unwrap();
        let f2 = std::fs::File::create(pri_cloud.join("rule_big2.jsonz")).unwrap();
        f2.set_len(3_500_000).unwrap();
    }
    assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
    let _ = std::fs::remove_file(pri_cloud.join("rule_big2.jsonz"));

    // 3. Non-regular .jsonz directory or broken entry on Primary -> snapshot marked incomplete -> keeps rule_b.
    std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();
    std::fs::create_dir_all(pri_cloud.join("broken_dir.jsonz")).unwrap();
    assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), prior_b);
    std::fs::remove_dir_all(pri_cloud.join("broken_dir.jsonz")).unwrap();

    // 4. Mid-batch write failure (last file rule_c.jsonz occupied by dir on Secondary) -> rolls back BOTH rule_a & config.
    pri_store.hot_set("config", "k", "new_failed").unwrap();
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_updated")).unwrap();
    std::fs::write(pri_cloud.join("rule_c.jsonz"), make_test_jsonz("rule_c_added")).unwrap();
    std::fs::create_dir_all(sec_cloud.join("rule_c.jsonz")).unwrap();
    assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), prior_a);
    assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));
    std::fs::remove_dir_all(sec_cloud.join("rule_c.jsonz")).unwrap();
    std::fs::remove_file(pri_cloud.join("rule_c.jsonz")).unwrap();

    // 5. Delete failure (stale directory stale_bad.jsonz on Secondary fails remove_file) -> rolls back rule_a & config!
    std::fs::create_dir_all(sec_cloud.join("stale_bad.jsonz")).unwrap();
    assert!(sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), prior_a);
    assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("old"));
    std::fs::remove_dir_all(sec_cloud.join("stale_bad.jsonz")).unwrap();

    // 6. Legitimate complete empty cloudGraphs clears sec_cloud, while unprovided autoLocal preserves sec_local!
    std::fs::remove_file(pri_cloud.join("rule_a.jsonz")).unwrap();
    std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
    std::fs::remove_dir_all(&pri_local).unwrap();
    pri_store.hot_set("config", "k", "final_ok").unwrap();
    let clean_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(clean_out.files_deleted, 2);
    assert_eq!(clean_out.config_changes, 1);
    assert!(!sec_cloud.join("rule_a.jsonz").exists());
    assert!(!sec_cloud.join("rule_b.jsonz").exists());
    assert!(sec_local.join("loc_1.jsonz").is_file(), "unprovided autoLocal must preserve existing rules");
    assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("final_ok"));

    pri_tok.cancel();
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn filesync_r1_crash_recovery_all_stages_and_mixed_versions() {
    let root = temp_test_dir("fs_r1_crash");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000005", "123456793");

    let p_mqtt = free_tcp_port();
    let p_fs = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456793".into();
    pri_cfg.identity.uid = "1000000005".into();
    pri_cfg.identity.miot_key = "0123456789abcdef".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = p_fs;
    pri_cfg.features.primary_automation = false;

    let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
    std::fs::create_dir_all(&pri_cloud).unwrap();
    let v1_a = make_test_jsonz("rule_a_v1");
    let v1_b = make_test_jsonz("rule_b_v1");
    std::fs::write(pri_cloud.join("rule_a.jsonz"), &v1_a).unwrap();
    std::fs::write(pri_cloud.join("rule_b.jsonz"), &v1_b).unwrap();

    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    pri_store.hot_set("config", "k", "v1").unwrap();
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();
    let pri_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
    {
        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
    }

    // Prepare v2 delta: update rule_a, add rule_c, delete rule_b, update config k="v2".
    let v2_a = make_test_jsonz("rule_a_v2");
    let v2_c = make_test_jsonz("rule_c_v2");
    std::fs::write(pri_cloud.join("rule_a.jsonz"), &v2_a).unwrap();
    std::fs::write(pri_cloud.join("rule_c.jsonz"), &v2_c).unwrap();
    std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
    pri_store.hot_set("config", "k", "v2").unwrap();

    // Pre-commit crash stages must ALL recover to 100% Old (v1) after restart!
    for fault in [
        FileSyncFault::AfterPrepare,
        FileSyncFault::AfterFirstFileWrite,
        FileSyncFault::AfterAllFilesBeforeCommit,
    ] {
        {
            let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
            assert!(
                sync_filesync_psk_with_fault("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store, Some(fault))
                    .await
                    .is_err()
            );
        }
        let reopened = Arc::new(HubStore::open(&sec_data).unwrap());
        assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v1_a, "rollback failed for {fault:?}");
        assert_eq!(std::fs::read(sec_cloud.join("rule_b.jsonz")).unwrap(), v1_b, "rollback failed for {fault:?}");
        assert!(!sec_cloud.join("rule_c.jsonz").exists(), "new rule leaked on rollback for {fault:?}");
        assert_eq!(reopened.hot_get("config", "k").unwrap().as_deref(), Some("v1"));
        assert!(!sec_data.join("local/filesync/txn").exists());
    }

    // Post-commit crash must recover cleanly to 100% New (v2) with prev_gen retained!
    {
        let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
        assert!(
            sync_filesync_psk_with_fault(
                "127.0.0.1",
                p_fs,
                "DID=test",
                b"0123456789abcdef",
                &sec_store,
                Some(FileSyncFault::AfterCommitBeforeCleanup)
            )
            .await
            .is_err()
        );
    }
    let reopened = Arc::new(HubStore::open(&sec_data).unwrap());
    assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v2_a);
    assert_eq!(std::fs::read(sec_cloud.join("rule_c.jsonz")).unwrap(), v2_c);
    assert!(!sec_cloud.join("rule_b.jsonz").exists());
    assert_eq!(reopened.hot_get("config", "k").unwrap().as_deref(), Some("v2"));
    assert!(!sec_data.join("local/filesync/txn").exists());
    assert!(sec_data.join("local/filesync/prev_gen/manifest.json").is_file());

    // File-only change + post-commit crash (no config change) also commits deterministically!
    let v3_a = make_test_jsonz("rule_a_v3");
    std::fs::write(pri_cloud.join("rule_a.jsonz"), &v3_a).unwrap();
    assert!(
        sync_filesync_psk_with_fault(
            "127.0.0.1",
            p_fs,
            "DID=test",
            b"0123456789abcdef",
            &reopened,
            Some(FileSyncFault::AfterCommitBeforeCleanup)
        )
        .await
        .is_err()
    );
    let reopened2 = Arc::new(HubStore::open(&sec_data).unwrap());
    assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v3_a);

    // Concurrent sync_filesync_psk batches serialize cleanly via filesync_lock.
    let v4_a = make_test_jsonz("rule_a_v4");
    std::fs::write(pri_cloud.join("rule_a.jsonz"), &v4_a).unwrap();
    let (r1, r2) = tokio::join!(
        sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &reopened2),
        sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &reopened2),
    );
    assert!(r1.is_ok() && r2.is_ok());
    assert_eq!(std::fs::read(sec_cloud.join("rule_a.jsonz")).unwrap(), v4_a);

    // Mixed version 1: legacy v1 Primary payload (no version/dirs/complete) updates rule_a without pruning rule_c!
    let v1_mock_port = free_tcp_port();
    let mock_listener = tokio::net::TcpListener::bind(("127.0.0.1", v1_mock_port)).await.unwrap();
    let legacy_a = make_test_jsonz("rule_a_legacy");
    let legacy_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&legacy_a))
    };
    let legacy_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&legacy_a)
    };
    tokio::spawn(async move {
        if let Ok((tcp, _)) = mock_listener.accept().await {
            if let Ok((mut sess, _)) = crate::tls_psk::PskSession::accept(tcp, |_| Some(b"0123456789abcdef".to_vec())).await {
                let _ = sess.read_app_chunk(1024).await;
                let body = serde_json::json!({
                    "config": {"k": "v_legacy"},
                    "files": [{
                        "dir": "cloudGraphs",
                        "name": "rule_a.jsonz",
                        "sha256": legacy_sha,
                        "data_b64": legacy_b64,
                    }]
                })
                .to_string()
                .into_bytes();
                let _ = sess.write_all_app(&body).await;
                sess.close().await;
            }
        }
    });
    let legacy_out = sync_filesync_psk_detailed("127.0.0.1", v1_mock_port, "DID=test", b"0123456789abcdef", &reopened2)
        .await
        .unwrap();
    assert_eq!(legacy_out.files_written, 1);
    assert_eq!(legacy_out.files_deleted, 0);
    assert!(sec_cloud.join("rule_c.jsonz").is_file(), "legacy v1 payload must never prune unlisted rules");
    assert_eq!(reopened2.hot_get("config", "k").unwrap().as_deref(), Some("v_legacy"));

    // Mixed version 2: Primary error snapshot sets ok=false, complete=false, files=null for legacy clients too.
    std::fs::create_dir_all(pri_cloud.join("bad_dir.jsonz")).unwrap();
    let snap = collect_filesync_snapshot(&pri_store);
    assert_eq!(snap["ok"], false);
    assert_eq!(snap["complete"], false);
    assert!(snap["files"].is_null());

    pri_tok.cancel();
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn filesync_p1c_100x_noop_zero_rewrites_and_single_item_delta() {
    use std::os::unix::fs::MetadataExt;

    let root = temp_test_dir("fs_p1c_noop");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000006", "123456794");

    let p_mqtt = free_tcp_port();
    let p_fs = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456794".into();
    pri_cfg.identity.uid = "1000000006".into();
    pri_cfg.identity.miot_key = "0123456789abcdef".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = p_fs;
    pri_cfg.features.primary_automation = false;

    let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
    std::fs::create_dir_all(&pri_cloud).unwrap();
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v1")).unwrap();
    std::fs::write(pri_cloud.join("rule_b.jsonz"), make_test_jsonz("rule_b_v1")).unwrap();

    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    pri_store.hot_set("config", "k", "v1").unwrap();
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();
    let pri_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    wait_tcp_ready(p_fs).await;

    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
    let fa = sec_cloud.join("rule_a.jsonz");
    let fb = sec_cloud.join("rule_b.jsonz");

    let init = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(init.files_written, 2);
    assert_eq!(init.config_changes, 1);

    let ino_a = std::fs::metadata(&fa).unwrap().ino();
    let ino_b = std::fs::metadata(&fb).unwrap().ino();
    let chg_0 = sec_store.hot_total_changes();
    let wal_0 = sec_store.hot_wal_bytes();
    let t0 = std::time::Instant::now();

    for i in 0..100 {
        let out: FileSyncOutcome = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
            .await
            .unwrap();
        assert_eq!(out.total_changes(), 0, "iter {i} had unexpected changes: {out:?}");
        assert!(!out.rules_changed());
    }
    let elapsed_ms = t0.elapsed().as_millis();
    let chg_delta = sec_store.hot_total_changes() - chg_0;
    let wal_delta = sec_store.hot_wal_bytes().saturating_sub(wal_0);
    println!("P1-C 100x_noop elapsed_ms={elapsed_ms} db_changes={chg_delta} wal_delta={wal_delta}");

    assert_eq!(std::fs::metadata(&fa).unwrap().ino(), ino_a);
    assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
    assert_eq!(chg_delta, 0);
    assert_eq!(wal_delta, 0);

    // Single rule change writes ONLY that rule and leaves rule_b & DB untouched.
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_test_jsonz("rule_a_v2")).unwrap();
    let rule_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(rule_out.files_written, 1);
    assert_eq!(rule_out.files_deleted, 0);
    assert_eq!(rule_out.config_changes, 0);
    assert_ne!(std::fs::metadata(&fa).unwrap().ino(), ino_a);
    assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
    assert_eq!(sec_store.hot_total_changes() - chg_0, 0);

    // Single config change writes ONLY DB config and leaves BOTH rule inodes untouched.
    let ino_a2 = std::fs::metadata(&fa).unwrap().ino();
    pri_store.hot_set("config", "k", "v2").unwrap();
    let cfg_out = sync_filesync_psk_detailed("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(cfg_out.config_changes, 1);
    assert_eq!(cfg_out.files_written, 0);
    assert_eq!(cfg_out.files_deleted, 0);
    assert_eq!(std::fs::metadata(&fa).unwrap().ino(), ino_a2);
    assert_eq!(std::fs::metadata(&fb).unwrap().ino(), ino_b);
    assert_eq!(sec_store.hot_total_changes() - chg_0, 1);
    assert_eq!(sec_store.hot_get("config", "k").unwrap().as_deref(), Some("v2"));

    pri_tok.cancel();
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn zero_dep_cli_and_rust_log_parser() {
    assert_eq!(
        parse_cli(["xiaomihub", "run", "--config", "/etc/xh.toml"], Some("/data/options.json")).unwrap(),
        CliAction::Run(Commands::Run {
            config: PathBuf::from("/etc/xh.toml"),
            haos_options: Some(PathBuf::from("/data/options.json")),
        })
    );
    assert_eq!(
        parse_cli(["xiaomihub", "check", "--haos-options=/tmp/opts.json"], None).unwrap(),
        CliAction::Run(Commands::Check {
            config: PathBuf::from("config.local.toml"),
            haos_options: Some(PathBuf::from("/tmp/opts.json")),
        })
    );
    assert_eq!(
        parse_cli(["xiaomihub", "service-unit", "--platform", "linux", "--config=/a/b.toml"], None).unwrap(),
        CliAction::Run(Commands::ServiceUnit {
            platform: "linux".into(),
            config: PathBuf::from("/a/b.toml"),
        })
    );
    assert!(matches!(parse_cli(["xiaomihub", "--version"], None).unwrap(), CliAction::Print(s) if s.contains("xiaomihub")));
    assert!(parse_cli(["xiaomihub", "unknown"], None).is_err());

    let flt = RustLogFilter::parse("info,xiaomihub::ble=trace,xiaomihub=debug,hyper=warn");
    assert!(flt.allows("xiaomihub::ble::mesh", tracing::Level::TRACE));
    assert!(flt.allows("xiaomihub::primary", tracing::Level::DEBUG));
    assert!(!flt.allows("xiaomihub::primary", tracing::Level::TRACE));
    assert!(!flt.allows("hyper::proto", tracing::Level::INFO));
    assert!(flt.allows("hyper::proto", tracing::Level::WARN));
    assert!(flt.allows("other_crate", tracing::Level::INFO));
    assert!(!flt.allows("other_crate", tracing::Level::DEBUG));

    let tgt_only = RustLogFilter::parse("xiaomihub=debug");
    assert!(tgt_only.allows("xiaomihub::bus", tracing::Level::DEBUG));
    assert!(!tgt_only.allows("other", tracing::Level::INFO));
    assert!(tgt_only.allows("other", tracing::Level::ERROR));
}
