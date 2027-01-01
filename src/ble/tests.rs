use super::*;
use crate::crypto::aes128_ccm_encrypt;

#[test]
fn mibeacon_ccm_and_seq_block_dedup() {
    let key = *b"0123456789abcdef";
    let mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mut nonce = [0u8; 12];
    nonce[0..6].copy_from_slice(&mac);
    nonce[6..8].copy_from_slice(&0x038fu16.to_le_bytes());
    nonce[8] = 7;
    nonce[9..12].copy_from_slice(&[1, 0, 0]);
    let pt = &[0x01, 0x10, 0x02, 0xfa, 0x00];
    let (ct, tag) = aes128_ccm_encrypt(&key, &nonce, &[0x11], pt, 4).unwrap();
    let mic4: [u8; 4] = tag.try_into().unwrap();
    let dec = decrypt_mibeacon_payload(&key, &mac, 0x038f, 7, &[1, 0, 0], &ct, &mic4).unwrap();
    assert_eq!(dec, pt);

    let mut dedup = BoundedDedup::new(64, Duration::from_secs(60));
    let now = Instant::now();
    assert!(dedup.check_and_insert((1u32, 10u32, 0x0005u16), now));
    assert!(!dedup.check_and_insert((1u32, 10u32, 0x0005u16), now));

    let mut seqs = SeqAllocator::new(1);
    let (_, p) = seqs.next();
    assert!(p.is_none());
    let frame = encode_miot_mesh_frame(2, 1, 1, 42);
    assert_eq!(frame, [0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x2a, 0x00]);
}

#[test]
fn bounded_dedup_full_capacity_hit_before_eviction() {
    let mut dedup = BoundedDedup::new(16, Duration::from_secs(60));
    let now = Instant::now();
    for i in 0u32..16 {
        assert!(dedup.check_and_insert(i, now));
    }
    // Immediate repeat of oldest key while full must still be rejected as duplicate.
    assert!(!dedup.check_and_insert(0, now));
    // Genuinely new key evicts oldest (`0`), after which `0` is accepted again.
    assert!(dedup.check_and_insert(16, now));
    assert!(dedup.check_and_insert(0, now));

    // Repeated refreshes of a hot key after its TTL expires while long-TTL entries remain
    // must never cause premature eviction below `cap` or unbounded `order` growth.
    let mut dedup2 = BoundedDedup::new(16, Duration::from_secs(10));
    let t0 = Instant::now();
    for i in 0u32..15 {
        assert!(dedup2.check_and_insert(i, t0 + Duration::from_secs(5)));
    }
    // Insert key 99 at t0, then re-insert at t0+11s (key 99 expired, keys 0..15 still alive at 6s old).
    let mut d3 = BoundedDedup::new(16, Duration::from_secs(10));
    assert!(d3.check_and_insert(99, t0));
    for i in 0u32..15 {
        assert!(d3.check_and_insert(i, t0 + Duration::from_secs(5)));
    }
    assert!(d3.check_and_insert(99, t0 + Duration::from_secs(11)));
    // All 15 keys (0..15) + key 99 = 16 live keys must still be retained!
    for i in 0u32..15 {
        assert!(!d3.check_and_insert(i, t0 + Duration::from_secs(11)));
    }
}

#[test]
fn mesh_seq_store_boundaries_fail_closed_and_24bit_ceiling() {
    let dir = std::env::temp_dir().join(format!("xh_seq_test_{}_{}", std::process::id(), 1));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mesh_seq.json");

    {
        let mut st = MeshSeqStore::open(path.clone(), 5);
        let s0 = st.reserve(1).unwrap();
        assert_eq!(s0, 1);
        assert_eq!(st.persisted_end(), 1 + MESH_SEQ_BLOCK);

        // Consume across MESH_SEQ_BLOCK boundary; persisted_end stays strictly ahead.
        for _ in 0..(MESH_SEQ_BLOCK + 50) {
            let s = st.reserve(1).unwrap();
            assert!(s < st.persisted_end());
        }
        assert_eq!(st.next_seq(), 2 + MESH_SEQ_BLOCK + 50);
        assert_eq!(st.persisted_end(), 1 + 2 * MESH_SEQ_BLOCK);
    }

    // Re-open after simulated restart: must never reuse < persisted_end (1 + 2 * MESH_SEQ_BLOCK).
    {
        let st2 = MeshSeqStore::open(path.clone(), 5);
        assert_eq!(st2.next_seq(), 1 + 2 * MESH_SEQ_BLOCK);
        assert_eq!(st2.iv_index(), 5);
    }

    // Write failure: parent path is an existing regular file so atomic_write_bytes fails.
    let bad_parent = dir.join("not_a_dir");
    std::fs::write(&bad_parent, b"blocker").unwrap();
    let bad_path = bad_parent.join("mesh_seq.json");
    let mut bad_st = MeshSeqStore::open(bad_path, 5);
    assert!(bad_st.reserve(1).is_err());
    assert_eq!(bad_st.next_seq(), 1);
    assert_eq!(bad_st.persisted_end(), 1);

    // 24-bit ceiling and IV advance reset.
    let ceil_path = dir.join("ceil_seq.json");
    std::fs::write(
        &ceil_path,
        format!(r#"{{"seq":{},"iv_index":5}}"#, MESH_SEQ_MAX - 1),
    )
    .unwrap();
    let mut cst = MeshSeqStore::open(ceil_path, 5);
    assert_eq!(cst.reserve(2).unwrap(), MESH_SEQ_MAX - 1);
    assert!(cst.reserve(1).is_err());
    cst.sync_iv_index(6).unwrap();
    assert_eq!(cst.iv_index(), 6);
    assert_eq!(cst.reserve(1).unwrap(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mesh_seq_store_corrupt_file_pauses_without_overwrite() {
    let dir = std::env::temp_dir().join(format!("xh_seq_corrupt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mesh_seq.json");

    {
        let mut st = MeshSeqStore::open(path.clone(), 5);
        for _ in 0..(MESH_SEQ_BLOCK + 1) {
            let _ = st.reserve(1).unwrap();
        }
        assert_eq!(st.persisted_end(), 1 + 2 * MESH_SEQ_BLOCK);
    }

    // Simulate corrupted seq file with same IV: store must pause WITHOUT overwriting or resetting to 1!
    let corrupt_bytes = br#"{"seq":"corrupted"#;
    std::fs::write(&path, corrupt_bytes).unwrap();
    let mut st_bad = MeshSeqStore::open(path.clone(), 5);
    assert!(st_bad.is_corrupted());
    assert!(st_bad.reserve(1).is_err());
    assert!(st_bad.sync_iv_index(6).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), corrupt_bytes);

    // Recovering from a trusted floor persists a new block and resumes monotonically.
    let floor = 1 + 2 * MESH_SEQ_BLOCK;
    st_bad.recover_from_trusted_floor(floor, 5).unwrap();
    assert!(!st_bad.is_corrupted());
    assert_eq!(st_bad.reserve(1).unwrap(), floor);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hot_toggle_ble_mesh_while_esphome_active() {
    let dir = std::env::temp_dir().join(format!("xh_ble_hot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = dir.clone();
    cfg.features = crate::config::FeatureFlags::minimal();
    cfg.features.esphome_proxies = true;
    cfg.features.ble_mesh = false;

    let store = Arc::new(HubStore::open(&dir).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link = UniHomeLinkHub::new();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let stats = BleStats::new();
    let mcb = MeshCommandBus::new();

    let sup = crate::supervisor::Supervisor::new(CancellationToken::new());
    let (c2, b2, s2, r2, l2, st2, m2) = (
        Arc::clone(&cfg_rw),
        Arc::clone(&bus),
        Arc::clone(&store),
        Arc::clone(&role),
        Arc::clone(&link),
        Arc::clone(&stats),
        Arc::clone(&mcb),
    );
    sup.register_versioned(
        "ble_gateway",
        |f| f.ble_gateway || f.ble_mesh || f.esphome_proxies || f.host_ble,
        features_bitmask,
        move |tok| {
            run_ble_engine(
                Arc::clone(&c2),
                Arc::clone(&b2),
                Arc::clone(&s2),
                Arc::clone(&r2),
                Arc::clone(&l2),
                Arc::clone(&st2),
                Arc::clone(&m2),
                tok,
            )
        },
    )
    .await;

    let mut flags = cfg_rw.read().unwrap().features.clone();
    sup.reconcile(&flags).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let r1 = bus
        .call_rpc(
            "local/ble/meshWrite",
            br#"{"did":"demo","siid":2,"piid":1,"value":true}"#.to_vec(),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&r1).contains("-4004"));

    // Enable ble_mesh while esphome_proxies stays enabled: Supervisor must restart & reach -4001!
    flags.ble_mesh = true;
    cfg_rw.write().unwrap().features = flags.clone();
    sup.reconcile(&flags).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let r2 = bus
        .call_rpc(
            "local/ble/meshWrite",
            br#"{"did":"demo","siid":2,"piid":1,"value":true}"#.to_vec(),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
    let s_r2 = String::from_utf8_lossy(&r2);
    assert!(
        s_r2.contains("-4001"),
        "expected -4001 after enabling ble_mesh, got {s_r2}"
    );

    sup.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn esphome_backoff_exponential_jitter_auth_cap_and_reset() {
    assert!(is_esphome_auth_error("Noise handshake failed: invalid PSK"));
    assert!(is_esphome_auth_error("Authentication error"));
    assert!(!is_esphome_auth_error("connection refused"));

    assert!(!should_reset_esphome_backoff(false, Duration::from_secs(5)));
    assert!(should_reset_esphome_backoff(true, Duration::from_secs(1)));
    assert!(should_reset_esphome_backoff(false, Duration::from_secs(30)));

    // Normal errors ramp 5s -> 10s -> 20s -> 40s -> capped at 60s (±20% jitter).
    let d1 = esphome_reconnect_delay(1, false, 1);
    let d2 = esphome_reconnect_delay(2, false, 1);
    let d5 = esphome_reconnect_delay(5, false, 1);
    assert!((4_000..=6_000).contains(&d1.as_millis()));
    assert!((8_000..=12_000).contains(&d2.as_millis()));
    assert!((48_000..=72_000).contains(&d5.as_millis()));

    // Auth/Noise errors use higher backoff capped at 300s (±20% jitter).
    let a1 = esphome_reconnect_delay(1, true, 7);
    let a6 = esphome_reconnect_delay(6, true, 7);
    assert!((24_000..=36_000).contains(&a1.as_millis()));
    assert!((240_000..=360_000).contains(&a6.as_millis()));

    // Different seeds spread reconnect delays to avoid lockstep storms.
    let spread: std::collections::HashSet<u128> = (0u64..16)
        .map(|s| esphome_reconnect_delay(2, false, s * 97).as_millis())
        .collect();
    assert!(spread.len() > 1);
}

#[test]
fn linux_hci_retries_only_on_eintr() {
    assert!(linux_hci::should_retry_hci_io_err(
        std::io::ErrorKind::Interrupted
    ));
    assert!(!linux_hci::should_retry_hci_io_err(
        std::io::ErrorKind::WouldBlock
    ));
    assert!(!linux_hci::should_retry_hci_io_err(
        std::io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn mibeacon_replay_persistence_roundtrip_bounded_and_corrupt_fail_closed() {
    let dir = std::env::temp_dir().join(format!("xh_mibeacon_state_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mibeacon_replay.json");
    let snapshot = MiBeaconReplaySnapshot {
        entries: vec![MiBeaconReplayEntry {
            mac: 0x1122_3344_5566,
            max_counter: 42,
            window_mask: 0b101,
            last_seen_ms: 9_000,
        }],
    };

    persist_mibeacon_replay(&path, &snapshot).unwrap();
    assert_eq!(load_mibeacon_replay(&path).unwrap(), Some(snapshot));

    std::fs::write(&path, vec![b'x'; MIBEACON_REPLAY_FILE_MAX as usize + 1]).unwrap();
    assert!(load_mibeacon_replay(&path).is_err());
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        MIBEACON_REPLAY_FILE_MAX + 1
    );

    let corrupt = br#"{"version":2,"entries":[]}"#;
    std::fs::write(&path, corrupt).unwrap();
    assert!(load_mibeacon_replay(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reset_pending_suppresses_only_action_eids() {
    let action = [1u8];
    let temperature = 234i16.to_le_bytes();
    let mut objs = vec![(0x560C, &action[..]), (0x1004, &temperature[..])];
    suppress_reset_pending_actions(&mut objs, true);
    assert_eq!(objs, vec![(0x1004, &temperature[..])]);

    let mut unchanged = vec![(0x560C, &action[..]), (0x1004, &temperature[..])];
    suppress_reset_pending_actions(&mut unchanged, false);
    assert_eq!(unchanged.len(), 2);
}
