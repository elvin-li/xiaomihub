use super::*;
use crate::ble::mesh_health::HealthState;
use crate::ble::SeqAllocator;
use crate::crypto::aes128_cmac;

#[test]
fn mesh_network_proxy_config_and_access_roundtrip() {
    let netkey = *b"0123456789abcdef";
    let appkey = *b"fedcba9876543210";
    let keys = MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0001);

    // Proxy Blacklist config
    let proxy_chunks = build_proxy_blacklist_filter(&keys, 42, 23).unwrap();
    assert_eq!(proxy_chunks.len(), 1);
    let mut sar = ProxySarAssembler::default();
    let (mtype, raw_cfg) = sar.feed(&proxy_chunks[0]).unwrap();
    assert_eq!(mtype, PROXY_MSG_CONFIG);
    let dec_cfg = decrypt_network_pdu(&keys, &raw_cfg, true).unwrap();
    assert_eq!(
        dec_cfg.transport_pdu,
        &[PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST]
    );

    // Xiaomi 0x038F Set + Decode (segmented if long + unsegmented)
    let mut dec_state = MeshDecoderState::new(MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0022));
    let mut seqs = SeqAllocator::new(100);
    let set_pdu = encode_xiaomi_set(2, 1, &Value::Bool(true), 7, true).unwrap();
    assert_eq!(&set_pdu[..5], &[0xC3, 0x8F, 0x03, 2, 1]);
    let chunks = build_access_tx_chunks(&keys, 0x0022, &set_pdu, &mut seqs, 7, 23).unwrap();
    assert!(!chunks.is_empty());

    // Simulate status notification from node 0x0022 -> decrypt in dec_state
    let status_access = vec![0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 7, 1];
    let mut node_seqs = SeqAllocator::new(10);
    let node_keys = MeshKeySet::new(netkey, appkey, 0x0000_0005, 0x0022);
    let rx_chunks =
        build_access_tx_chunks(&node_keys, 0x0001, &status_access, &mut node_seqs, 5, 20).unwrap();
    let mut events = Vec::new();
    for c in &rx_chunks {
        events.extend(dec_state.ingest_proxy_chunk(c));
    }
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].src, 0x0022);
    assert_eq!(events[0].props[0].0, 2);
    assert_eq!(events[0].props[0].1, 1);
    assert_eq!(events[0].props[0].2, MeshValue::Bool(true));

    // SIG OnOff / Lightness / CTL roundtrip decode
    let ev_onoff = decode_access_pdu(0x0033, &[0x82, 0x04, 1]).unwrap();
    assert_eq!(ev_onoff.props[0], (2, 1, MeshValue::Bool(true)));
    let ev_ctl = decode_access_pdu(0x0033, &[0x82, 0x60, 0xFF, 0x7F, 0xA0, 0x0F]).unwrap();
    assert_eq!(ev_ctl.props[0].0, 2);
    assert_eq!(ev_ctl.props[1], (2, 3, MeshValue::Int(4000)));
}

#[test]
fn mesh_secure_beacon_iv_update_and_segmentation() {
    let netkey = *b"0123456789abcdef";
    let appkey = *b"fedcba9876543210";
    let mut keys = MeshKeySet::new(netkey, appkey, 10, 0x0001);

    let mut beacon = vec![0x01u8, 0x00];
    beacon.extend_from_slice(&keys.network_id);
    beacon.extend_from_slice(&12u32.to_be_bytes());
    let auth = aes128_cmac(&keys.beacon_key, &beacon[1..14]);
    beacon.extend_from_slice(&auth[..8]);
    assert_eq!(keys.verify_and_apply_beacon(&beacon), Some(12));
    assert_eq!(keys.iv_index, 12);

    // Long segmented access message (> 15B encrypted)
    let mut rx_state = MeshDecoderState::new(MeshKeySet::new(netkey, appkey, 12, 0x0001));
    let sender_keys = MeshKeySet::new(netkey, appkey, 12, 0x0044);
    let mut seqs = SeqAllocator::new(1);
    let long_status = vec![
        0xC5, 0x8F, 0x03, 3, 2, 0x2A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let sar_chunks =
        build_access_tx_chunks(&sender_keys, 0x0001, &long_status, &mut seqs, 7, 23).unwrap();
    assert!(sar_chunks.len() >= 2);
    let mut out = Vec::new();
    for c in &sar_chunks {
        out.extend(rx_state.ingest_proxy_chunk(c));
    }
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].src, 0x0044);
}

#[tokio::test]
async fn send_sar_chunks_rejects_partial_failure() {
    let pkts = vec![vec![1, 2], vec![3, 4], vec![5, 6]];
    let mut calls = 0usize;
    let res = send_sar_chunks(&pkts, |_pkt| {
        calls += 1;
        let cur = calls;
        async move {
            if cur == 2 {
                bail!("simulated GATT write error");
            }
            Ok(())
        }
    })
    .await;
    assert!(res.is_err());
    assert_eq!(calls, 2);

    let ok_res = send_sar_chunks(&pkts, |_pkt| async { Ok(()) }).await;
    assert_eq!(ok_res.unwrap(), 3);
}

#[tokio::test]
async fn expired_mesh_command_dropped_and_non_numeric_set_rejected() {
    // Unsupported string value must return Err instead of silently encoding 0.
    assert!(encode_xiaomi_set(2, 1, &json!("fixture"), 42, true).is_err());

    // Saturated queue + caller timeout must mark envelope expired so late dequeue drops it.
    let bus = MeshCommandBus::new();
    let (tx, mut rx) = mpsc::channel(1);
    bus.attach(Some(tx));
    // Occupy channel with 1 message.
    let b1 = Arc::clone(&bus);
    tokio::spawn(async move {
        let _ = b1
            .dispatch_with_timeout(
                MeshOp::Get {
                    did: "d1".into(),
                    siid: 2,
                    piid: 1,
                },
                Duration::from_millis(200),
            )
            .await;
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let res = bus
        .dispatch_with_timeout(
            MeshOp::Get {
                did: "d2".into(),
                siid: 2,
                piid: 1,
            },
            Duration::from_millis(25),
        )
        .await;
    assert!(res.is_err());

    // Drain channel; if first/second arrives after expiry, remaining queued expired command is marked expired.
    tokio::time::sleep(Duration::from_millis(220)).await;
    let first = rx.recv().await.unwrap();
    assert!(first.is_expired());
}

#[tokio::test]
async fn mesh_adv_0x2a_and_0x2b_publish_state_and_advance_iv() {
    let dir = std::env::temp_dir().join(format!("xh_mesh_adv_pub_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(HubStore::open(&dir).unwrap());
    let netkey_hex = "30313233343536373839616263646566";
    let appkey_hex = "66656463626139383736353433323130";
    let okeys_json = json!({
        "mesh_netkey": netkey_hex,
        "mesh_appkey": appkey_hex,
        "mesh_iv_index": 10,
        "mesh_devices": [{
            "did": "mesh_lamp_1",
            "mac": "AA:BB:CC:DD:EE:22",
            "pri_address": 34,
            "sig": false
        }]
    });
    std::fs::create_dir_all(dir.join("local")).unwrap();
    std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();

    let bus = Arc::new(MipsBus::new());
    let mut iot_rx = bus.subscribe("local/appMsg/notify/iot/#");
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let pool = EsphomeProxyPool::new();
    let mesh_bus = MeshCommandBus::new();
    let (adv_tx, adv_rx) = mpsc::channel(16);
    let tok = CancellationToken::new();

    let mgr = tokio::spawn({
        let d = dir.clone();
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let bs = Arc::clone(&ble_stats);
        let pl = Arc::clone(&pool);
        let mb = Arc::clone(&mesh_bus);
        let t = tok.clone();
        async move {
            run_mesh_proxy_manager(
                d,
                b,
                s,
                r,
                lh,
                bs,
                pl,
                mb,
                adv_rx,
                "auto".into(),
                -85,
                30,
                String::new(),
                false,
                t,
            )
            .await;
        }
    });

    let netkey = *b"0123456789abcdef";
    let appkey = *b"fedcba9876543210";
    let keys10 = MeshKeySet::new(netkey, appkey, 10, 0x0001);

    // 1. Feed AD 0x2B Secure Network Beacon advancing IV index 10 -> 12
    let mut beacon = vec![0x01u8, 0x00];
    beacon.extend_from_slice(&keys10.network_id);
    beacon.extend_from_slice(&12u32.to_be_bytes());
    let auth = aes128_cmac(&keys10.beacon_key, &beacon[1..14]);
    beacon.extend_from_slice(&auth[..8]);
    adv_tx
        .send(MeshAdvCandidate {
            mac: "AA:BB:CC:DD:EE:22".into(),
            rssi: -52,
            local_name: String::new(),
            svc_data_16: vec![(AD_UUID_MESH_BEACON, beacon)],
            seen_at: Instant::now(),
        })
        .await
        .unwrap();

    let seq_path = dir.join("local/mesh_seq.json");
    let saved_seq: Value = {
        let mut found = None;
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(&seq_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if val["iv_index"] == 12 {
                        found = Some(val);
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("local/mesh_seq.json should advance iv_index to 12")
    };
    assert_eq!(saved_seq["iv_index"], 12);

    // 2. Feed AD 0x2A encrypted Mesh Network PDU from node 0x0022 (siid=2, piid=1, val=true)
    let node_keys12 = MeshKeySet::new(netkey, appkey, 12, 0x0022);
    let status_access = vec![0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 7, 1];
    let enc_acc =
        encrypt_access_payload(&appkey, 12, 55, 0x0022, 0x0001, &status_access, 0).unwrap();
    let mut lt = vec![0x40 | (node_keys12.aid & 0x3F)];
    lt.extend_from_slice(&enc_acc);
    let raw_net =
        encrypt_network_pdu(&node_keys12, false, 5, 55, 0x0022, 0x0001, &lt, false).unwrap();

    adv_tx
        .send(MeshAdvCandidate {
            mac: String::new(),
            rssi: -50,
            local_name: String::new(),
            svc_data_16: vec![(AD_UUID_MESH_MESSAGE, raw_net)],
            seen_at: Instant::now(),
        })
        .await
        .unwrap();

    let bus_msg = tokio::time::timeout(Duration::from_secs(2), iot_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*bus_msg.topic, "local/appMsg/notify/iot/mesh_lamp_1");
    let ev_json: Value = serde_json::from_slice(&bus_msg.payload).unwrap();
    assert_eq!(ev_json["siid"], 2);
    assert_eq!(ev_json["piid"], 1);
    assert_eq!(ev_json["value"], true);

    let snap = link_hub.snapshot_devices_json();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0]["did"], "mesh_lamp_1");
    assert_eq!(snap[0]["props"]["2.1"], true);
    assert!(ble_stats.mesh_rx_pdus.load(Ordering::Relaxed) >= 1);
    assert!(ble_stats.mesh_events_sent.load(Ordering::Relaxed) >= 1);

    tok.cancel();
    let _ = mgr.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn device_index_skips_zero_unicast_blt_and_wifi_overrides() {
    let dir = std::env::temp_dir().join(format!("xh_mesh_idx_filter_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("local")).unwrap();
    let okeys_json = json!({
        "mesh_devices": [
            { "did": "mesh_ok", "mac": "AA:BB:CC:00:00:01", "pri_address": 16, "model": "lemesh.light.wy0c15" },
            { "did": "mesh_zero", "mac": "AA:BB:CC:00:00:02", "pri_address": 0, "model": "lemesh.light.wy0c15" },
            { "did": "blt.3.skip", "mac": "AA:BB:CC:00:00:03", "pri_address": 17, "model": "miaomiaoce.sensor_ht.t2" },
            { "did": "wifi_1", "mac": "AA:BB:CC:00:00:04", "pri_address": 18, "model": "jdjz.light.grf2" },
            { "did": "wifi_2", "mac": "AA:BB:CC:00:00:05", "pri_address": 19, "model": "xiaomi.light.lamp34" }
        ]
    });
    std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();
    let store = HubStore::open(&dir).unwrap();
    let idx = MeshDeviceIndex::load(&store);
    assert_eq!(idx.by_did.len(), 1);
    assert!(idx.by_did.contains_key("mesh_ok"));
    assert!(!idx.by_did.contains_key("mesh_zero"));
    assert!(!idx.by_did.contains_key("blt.3.skip"));
    assert!(!idx.by_did.contains_key("wifi_1"));
    assert!(!idx.by_did.contains_key("wifi_2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sig_tx_lightness_ctl_rgb_and_multi_element_routing() {
    let sw3 = MeshDeviceEntry {
        did: "sw3".into(),
        unicast: 0x0030,
        ele_num: 3,
        mac: "AA:BB:CC:00:00:10".into(),
        use_sig: true,
        model: "isa.switch.kg03hl".into(),
        category: "switch".into(),
    };
    // Key 1 -> 0x0030, Key 2 -> 0x0031, Key 3 -> 0x0032
    let (dst1, pdu1) =
        encode_mesh_set_for_entry(Some(&sw3), 2, 1, &json!(true), 5, true, 0).unwrap();
    assert_eq!((dst1, pdu1), (0x0030, vec![0x82, 0x02, 1, 5]));
    let (dst2, pdu2) =
        encode_mesh_set_for_entry(Some(&sw3), 3, 1, &json!(false), 6, true, 0).unwrap();
    assert_eq!((dst2, pdu2), (0x0031, vec![0x82, 0x02, 0, 6]));
    let (dst3, pdu3) = encode_mesh_set_for_entry(Some(&sw3), 4, 1, &json!(1), 7, false, 0).unwrap();
    assert_eq!((dst3, pdu3), (0x0032, vec![0x82, 0x03, 1, 7]));

    // Standard 16-bit SIG light vs wy0* 0..100 percentage SIG light
    let std_light = MeshDeviceEntry {
        did: "lamp_std".into(),
        unicast: 0x0040,
        ele_num: 2,
        mac: "AA:BB:CC:00:00:20".into(),
        use_sig: true,
        model: "yeelink.light.mbulb3".into(),
        category: "cct_light".into(),
    };
    let (dst_l, pdu_l) =
        encode_mesh_set_for_entry(Some(&std_light), 2, 2, &json!(100), 8, true, 0).unwrap();
    assert_eq!((dst_l, pdu_l), (0x0040, vec![0x82, 0x4C, 0xFF, 0xFF, 8]));

    // Learned secondary element (+1) for CTL Temp 0x8264
    let (dst_ct, pdu_ct) =
        encode_mesh_set_for_entry(Some(&std_light), 2, 3, &json!(4000), 9, true, 1).unwrap();
    assert_eq!(
        (dst_ct, pdu_ct),
        (0x0041, vec![0x82, 0x64, 0xA0, 0x0F, 0, 0, 9])
    );

    let wy_light = MeshDeviceEntry {
        did: "lamp_wy".into(),
        unicast: 0x0050,
        ele_num: 1,
        mac: "AA:BB:CC:00:00:30".into(),
        use_sig: true,
        model: "lemesh.light.wy0c15".into(),
        category: "light".into(),
    };
    let (dst_wy, pdu_wy) =
        encode_mesh_set_for_entry(Some(&wy_light), 2, 2, &json!(42), 10, true, 0).unwrap();
    assert_eq!((dst_wy, pdu_wy), (0x0050, vec![0x82, 0x4C, 42, 0, 10]));
}

#[test]
fn proxy_candidate_rejects_empty_mac_and_applies_backoff_fallback() {
    assert!(!should_accept_proxy_cand("", -40, -85, "", "", ""));
    assert!(should_accept_proxy_cand(
        "AA:BB:CC:DD:EE:01",
        -50,
        -85,
        "",
        "",
        ""
    ));
    assert!(!should_accept_proxy_cand(
        "AA:BB:CC:DD:EE:01",
        -90,
        -85,
        "",
        "",
        ""
    ));
    assert!(!should_accept_proxy_cand(
        "AA:BB:CC:DD:EE:01",
        -50,
        -85,
        "living",
        "LIVING",
        "bedroom"
    ));
    assert!(should_accept_proxy_cand(
        "AA:BB:CC:DD:EE:01",
        -50,
        -85,
        "EE:01",
        "EE:01",
        ""
    ));

    let t0 = Instant::now();
    let mut cands = HashMap::new();
    // Even if an empty MAC somehow appeared in the map, selection ignores it.
    cands.insert(String::new(), (-20, t0));
    cands.insert("AA:BB:CC:DD:EE:01".to_string(), (-45, t0));
    cands.insert("AA:BB:CC:DD:EE:02".to_string(), (-58, t0));
    let mut backoff = HashMap::new();

    assert_eq!(
        select_best_proxy_candidate(&cands, &backoff, t0),
        Some(("AA:BB:CC:DD:EE:01".to_string(), -45))
    );

    // First failure puts highest-RSSI proxy on cooldown; selection falls back to next-best.
    let cd1 = record_proxy_connect_failure(
        &mut backoff,
        "AA:BB:CC:DD:EE:01",
        Duration::from_secs(10),
        t0,
    );
    assert_eq!(cd1, Duration::from_secs(10));
    assert_eq!(
        select_best_proxy_candidate(&cands, &backoff, t0 + Duration::from_secs(1)),
        Some(("AA:BB:CC:DD:EE:02".to_string(), -58))
    );

    // Exponential backoff caps at PROXY_MAX_BACKOFF_SECS.
    let cd2 = record_proxy_connect_failure(
        &mut backoff,
        "AA:BB:CC:DD:EE:01",
        Duration::from_secs(10),
        t0,
    );
    assert_eq!(cd2, Duration::from_secs(20));
    let mut cd_last = cd2;
    for _ in 0..8 {
        cd_last = record_proxy_connect_failure(
            &mut backoff,
            "AA:BB:CC:DD:EE:01",
            Duration::from_secs(10),
            t0,
        );
    }
    assert_eq!(cd_last, Duration::from_secs(PROXY_MAX_BACKOFF_SECS));

    // When both proxies are cooling down, next_proxy_connect_delay waits for soonest cooldown.
    let _ = record_proxy_connect_failure(
        &mut backoff,
        "AA:BB:CC:DD:EE:02",
        Duration::from_secs(10),
        t0,
    );
    assert_eq!(select_best_proxy_candidate(&cands, &backoff, t0), None);
    let wait = next_proxy_connect_delay(&cands, &backoff, Some(t0), Duration::from_secs(10), t0);
    assert!(
        wait == Some(Duration::from_secs(10))
            || wait.is_some_and(|w| w >= Duration::from_secs(9) && w <= Duration::from_secs(10))
    );

    // After cooldown expires, candidate is eligible again.
    assert_eq!(
        select_best_proxy_candidate(
            &cands,
            &backoff,
            t0 + Duration::from_secs(PROXY_MAX_BACKOFF_SECS)
        ),
        Some(("AA:BB:CC:DD:EE:01".to_string(), -45))
    );
}

#[tokio::test]
async fn drop_active_conn_clears_probe_inflight_and_records_proxy_disconnected() {
    let cfg = HealthMonitorConfig {
        startup_grace_min_s: 0.0,
        probe_max_retries: 2,
        ..Default::default()
    };
    let t0 = Instant::now();
    let mut tracker = MeshHealthTracker::new(cfg);
    tracker.register("lamp_p", PowerSource::Mains, t0, true);
    tracker.register_probe_candidate("lamp_p", 2, 1, true);
    tracker.submit_suspect_evidence("lamp_p", "silence_timeout", t0, None);
    let (gen, tr) = {
        let rec = tracker.records.get_mut("lamp_p").unwrap();
        rec.probe_inflight = true;
        (rec.generation, rec.last_trusted)
    };

    let ble_stats = BleStats::new();
    ble_stats
        .mesh_proxy_connected
        .store(true, Ordering::Relaxed);
    let mut lifeguard = LifeguardObserver::default();
    lifeguard.proxy_connected = true;
    let mut active_conn = None;
    let mut active_probe = Some(("lamp_p".to_string(), t0, gen, tr, (2, 1), true));

    drop_active_conn(
        &mut active_conn,
        &ble_stats,
        &mut tracker,
        &mut lifeguard,
        &mut active_probe,
    )
    .await;

    assert!(!ble_stats.mesh_proxy_connected.load(Ordering::Relaxed));
    assert!(!lifeguard.proxy_connected);
    assert!(active_probe.is_none());
    let rec = &tracker.records["lamp_p"];
    assert!(!rec.probe_inflight);
    assert_eq!(rec.state, HealthState::Suspect);
    assert_eq!(rec.retry_count, 0);
}

#[tokio::test]
async fn adv_rx_does_not_mask_stalled_gatt_rx_in_lifeguard() {
    let dir = std::env::temp_dir().join(format!("xh_mesh_adv_lg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("local")).unwrap();
    let okeys_json = json!({
        "mesh_netkey": "30313233343536373839616263646566",
        "mesh_appkey": "66656463626139383736353433323130",
        "mesh_iv_index": 1,
        "mesh_devices": [{
            "did": "mesh_lg_1",
            "mac": "AA:BB:CC:DD:EE:99",
            "pri_address": 40,
            "sig": false
        }]
    });
    std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();

    let mut lg = LifeguardObserver::default();
    let t0 = Instant::now();
    lg.proxy_connected = true;
    lg.record_rx(t0);
    assert!(lg.is_rx_healthy(t0 + Duration::from_secs(10), 120.0, true));
    // Without subsequent GATT 0x2ADE RX, health becomes false after stale timeout.
    assert!(!lg.is_rx_healthy(t0 + Duration::from_secs(125), 120.0, true));

    // Verify empty-MAC 0x1828 candidate sent to run_mesh_proxy_manager is NOT counted in mesh_proxy_count.
    let store = Arc::new(HubStore::open(&dir).unwrap());
    let bus = Arc::new(MipsBus::new());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let pool = EsphomeProxyPool::new();
    let mesh_bus = MeshCommandBus::new();
    let (adv_tx, adv_rx) = mpsc::channel(16);
    let tok = CancellationToken::new();

    let mgr = tokio::spawn(run_mesh_proxy_manager(
        dir.clone(),
        bus,
        store,
        role,
        link_hub,
        Arc::clone(&ble_stats),
        pool,
        mesh_bus,
        adv_rx,
        "auto".into(),
        -85,
        10,
        String::new(),
        false,
        tok.clone(),
    ));

    let keys = MeshKeySet::new(*b"0123456789abcdef", *b"fedcba9876543210", 1, 0x0001);
    let mut proxy_sd = vec![0x00u8];
    proxy_sd.extend_from_slice(&keys.network_id);
    adv_tx
        .send(MeshAdvCandidate {
            mac: String::new(),
            rssi: -30,
            local_name: String::new(),
            svc_data_16: vec![(SVC_MESH_PROXY, proxy_sd)],
            seen_at: Instant::now(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(ble_stats.mesh_proxy_count.load(Ordering::Relaxed), 0);

    tok.cancel();
    let _ = mgr.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn send_sar_chunks_timed_aborts_stalled_gatt_write() {
    let pkts = vec![vec![0x01u8, 0x02]];
    let start = Instant::now();
    let res = send_sar_chunks_timed(&pkts, Duration::from_millis(40), |_p| async {
        std::future::pending::<Result<()>>().await
    })
    .await;
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("timed out"));
    assert!(start.elapsed() < Duration::from_secs(1));

    let ok_res = send_sar_chunks_timed(&pkts, Duration::from_secs(1), |_p| async { Ok(()) }).await;
    assert_eq!(ok_res.unwrap(), 1);
}

#[tokio::test]
async fn mesh_proxy_manager_honors_configured_uni_address_for_0x2a_rx() {
    let dir = std::env::temp_dir().join(format!("xh_mesh_uni_addr_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(HubStore::open(&dir).unwrap());
    let netkey_hex = "30313233343536373839616263646566";
    let appkey_hex = "66656463626139383736353433323130";
    let okeys_json = json!({
        "mesh_netkey": netkey_hex,
        "mesh_appkey": appkey_hex,
        "mesh_iv_index": 0,
        "uni_address": 32767,
        "mesh_devices": [{
            "did": "mesh_lamp_uni",
            "mac": "AA:BB:CC:DD:EE:33",
            "pri_address": 35,
            "sig": false
        }]
    });
    std::fs::create_dir_all(dir.join("local")).unwrap();
    std::fs::write(dir.join("local/offline-keys.json"), okeys_json.to_string()).unwrap();

    let bus = Arc::new(MipsBus::new());
    let mut iot_rx = bus.subscribe("local/appMsg/notify/iot/#");
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let pool = EsphomeProxyPool::new();
    let mesh_bus = MeshCommandBus::new();
    let (adv_tx, adv_rx) = mpsc::channel(16);
    let tok = CancellationToken::new();

    let mgr = tokio::spawn(run_mesh_proxy_manager(
        dir.clone(),
        Arc::clone(&bus),
        Arc::clone(&store),
        Arc::clone(&role),
        Arc::clone(&link_hub),
        Arc::clone(&ble_stats),
        Arc::clone(&pool),
        Arc::clone(&mesh_bus),
        adv_rx,
        "parallel".into(),
        -85,
        30,
        String::new(),
        false,
        tok.clone(),
    ));

    let netkey = *b"0123456789abcdef";
    let appkey = *b"fedcba9876543210";
    let node_keys = MeshKeySet::new(netkey, appkey, 0, 0x0023);
    let status_access = vec![0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 9, 1];
    // Status addressed specifically to configured uni_address 0x7FFF (32767)
    let enc_acc =
        encrypt_access_payload(&appkey, 0, 11, 0x0023, 0x7FFF, &status_access, 0).unwrap();
    let mut lt = vec![0x40 | (node_keys.aid & 0x3F)];
    lt.extend_from_slice(&enc_acc);
    let raw_net =
        encrypt_network_pdu(&node_keys, false, 5, 11, 0x0023, 0x7FFF, &lt, false).unwrap();

    adv_tx
        .send(MeshAdvCandidate {
            mac: String::new(),
            rssi: -48,
            local_name: String::new(),
            svc_data_16: vec![(AD_UUID_MESH_MESSAGE, raw_net)],
            seen_at: Instant::now(),
        })
        .await
        .unwrap();

    let bus_msg = tokio::time::timeout(Duration::from_secs(2), iot_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*bus_msg.topic, "local/appMsg/notify/iot/mesh_lamp_uni");
    assert_eq!(ble_stats.mesh_events_sent.load(Ordering::Relaxed), 1);

    tok.cancel();
    let _ = mgr.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mesh_envelope_propagates_proxy_deadline_and_cancellation() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(2);
    let env = MeshCmdEnvelope {
        op: MeshOp::Get {
            did: "mesh.test".into(),
            siid: 2,
            piid: 1,
        },
        deadline,
        cancelled: Arc::clone(&cancelled),
        reply: None,
    };
    let options = env.proxy_options();
    assert_eq!(options.deadline, Some(deadline));
    assert!(Arc::ptr_eq(options.cancelled.as_ref().unwrap(), &cancelled));
}

#[test]
fn mesh_rpl_persistence_roundtrip_and_corruption_fail_closed() {
    let dir = std::env::temp_dir().join(format!("xh_rpl_state_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mesh_rpl.json");
    let snapshot = MeshRplSnapshot {
        entries: vec![
            MeshRplEntry {
                src: 0x22,
                iv_index: 7,
                seq: 100,
            },
            MeshRplEntry {
                src: 0x23,
                iv_index: 8,
                seq: 200,
            },
        ],
    };

    persist_mesh_rpl(&path, &snapshot).unwrap();
    assert_eq!(load_mesh_rpl(&path).unwrap(), Some(snapshot));

    let corrupt = br#"{"version":1,"entries":["#;
    std::fs::write(&path, corrupt).unwrap();
    assert!(load_mesh_rpl(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adv_segmentation_tracks_missing_pdus_and_builds_inbound_ack() {
    let netkey = *b"0123456789abcdef";
    let appkey = *b"fedcba9876543210";
    let sender = MeshKeySet::new(netkey, appkey, 9, 0x0022);
    let receiver = MeshKeySet::new(netkey, appkey, 9, 0x0001);
    let mut seqs = SeqAllocator::new(10);
    let access = vec![
        0xC5, 0x8F, 0x03, 2, 1, 1, 0, 0, 0, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let tx = build_access_network_pdus(&sender, 0x0001, &access, &mut seqs, 7).unwrap();
    assert!(tx.network_pdus.len() > 1);
    assert!(tx
        .network_pdus
        .iter()
        .all(|pdu| pdu.len() <= ADV_NETWORK_PDU_MAX_LEN));

    let mut tracker = SegmentTxTracker::new(4, 2, 1_000);
    tracker.track(&tx, 0);
    let seq_zero = tx.seq_zero.unwrap();
    let missing = tracker.acknowledge(
        &SegmentAck {
            src: 0x0001,
            dst: 0x0022,
            seq_zero,
            block_ack: 1,
            obo: false,
        },
        1,
    );
    assert_eq!(missing.len(), tx.network_pdus.len() - 1);

    let mut decoder = MeshDecoderState::new(receiver.clone());
    for pdu in &tx.network_pdus {
        let _ = decoder.ingest_network_pdu(pdu);
    }
    let pending = decoder.drain_pending_segment_acks();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].src, 0x0001);
    assert_eq!(pending[0].dst, 0x0022);
    let ack_pdu = build_valid_segment_ack_network_pdu(&receiver, &pending[0], 100, 7).unwrap();
    let mut sender_decoder = MeshDecoderState::new(sender);
    assert!(sender_decoder.ingest_network_pdu(&ack_pdu).is_empty());
    assert_eq!(sender_decoder.drain_received_segment_acks(), pending);
}
