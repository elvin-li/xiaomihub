use super::*;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn invalid_hello_closes_cleanly_and_guard_prevents_refcount_leak() {
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(4096);
    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let hub_c = Arc::clone(&hub);
        let role_c = Arc::clone(&role);
        let tok_c = tok.clone();
        async move {
            serve_link_client(srv, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
        }
    });
    // Send FT_PING instead of FT_HELLO with a HELLO-shaped list -> must reject & close!
    let bad_hello = encode_frame(
        FT_PING,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(1),
            LinkVal::Str("bad".into()),
            LinkVal::Bytes(vec![0x11; 16]),
        ])),
    )
    .unwrap();
    cli.write_all(&bad_hello).await.unwrap();
    let mut buf = Vec::new();
    cli.read_to_end(&mut buf).await.unwrap();
    let (ft, _, _, _) = try_decode_frame(&buf, PRE_AUTH_MAX_FRAME).unwrap().unwrap();
    assert_eq!(ft, FT_ERROR);
    assert!(h.await.unwrap().is_ok());
    assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
    assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);

    // Now connect properly, subscribe, then drop client mid-session -> counts must return to 0!
    let (mut cli2, srv2) = tokio::io::duplex(4096);
    let h2 = tokio::spawn({
        let hub_c = Arc::clone(&hub);
        let role_c = Arc::clone(&role);
        let tok_c = tok.clone();
        async move {
            serve_link_client(srv2, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
        }
    });
    cli2.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("ok".into()), LinkVal::Bytes(vec![0x11; 16])]))).unwrap()).await.unwrap();
    cli2.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
    cli2.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(hub.clients_count.load(Ordering::Relaxed), 1);
    assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 1);
    cli2.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();
    let _ = h2.await;
    assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
    assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn lagged_subscriber_disconnects_cleanly_for_resync() {
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(4096);
    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let hub_c = Arc::clone(&hub);
        let role_c = Arc::clone(&role);
        let tok_c = tok.clone();
        async move {
            serve_link_client(srv, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
        }
    });
    cli.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("ok".into()), LinkVal::Bytes(vec![0x22; 16])]))).unwrap()).await.unwrap();
    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
    cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 1);

    // Overflow the broadcast channel without draining `cli`
    for i in 0..(LINK_BROADCAST_CAP as i64 + 200) {
        hub.publish_mibeacon(
            "blt.3.lag",
            2038,
            -50,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Int(i))],
        );
    }
    assert!(tokio::time::timeout(Duration::from_secs(2), h).await.unwrap().is_ok());
    assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
    assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);
}

#[test]
fn piid_action_broadcasts_without_dedup_and_is_excluded_from_snapshots() {
    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_PRIMARY);
    let mut rx = hub.broadcast_tx.subscribe();
    hub.subscribed_count.store(1, Ordering::Relaxed);

    for _ in 0..2 {
        hub.publish_mibeacon(
            "blt.3.btn",
            2038,
            -55,
            &[
                (SENSOR_SIID, PIID_BATTERY, LinkVal::Int(88)),
                (SENSOR_SIID, PIID_ACTION, LinkVal::Str("single".into())),
            ],
        );
    }

    let mut action_pushes = 0usize;
    let mut battery_pushes = 0usize;
    while let Ok(frame) = rx.try_recv() {
        if let Ok(Some((ft, _, Some(body), _))) = try_decode_frame(&frame, MAX_FRAME) {
            if ft == FT_PROPS {
                if let Some(items) = body.as_list() {
                    for item in items {
                        if let Some(arr) = item.as_list() {
                            if arr.len() >= 4 {
                                let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                                let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                                if siid == SENSOR_SIID && piid == PIID_ACTION {
                                    action_pushes += 1;
                                } else if siid == SENSOR_SIID && piid == PIID_BATTERY {
                                    battery_pushes += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(action_pushes, 2, "repeated PIID_ACTION must push every time");
    assert_eq!(battery_pushes, 1, "stateful PIID_BATTERY should still dedup");

    let snap = hub.build_sub_snapshot(&role);
    let LinkVal::Map(snap_entries) = &snap else {
        panic!("expected LinkVal::Map for snapshot");
    };
    let snap_props = snap_entries
        .iter()
        .find(|(k, _)| k == "props")
        .and_then(|(_, v)| v.as_list())
        .expect("snapshot props list");
    let mut has_battery = false;
    let mut has_action = false;
    for item in snap_props {
        if let Some(arr) = item.as_list() {
            let siid = arr[1].as_i64().unwrap_or(-1) as u32;
            let piid = arr[2].as_i64().unwrap_or(-1) as u32;
            if siid == SENSOR_SIID && piid == PIID_BATTERY {
                has_battery = true;
            }
            if siid == SENSOR_SIID && piid == PIID_ACTION {
                has_action = true;
            }
        }
    }
    assert!(has_battery);
    assert!(!has_action, "PIID_ACTION must not persist into SUB snapshot");

    let devs = hub.snapshot_devices_json();
    let props_obj = devs[0]["props"].as_object().unwrap();
    assert_eq!(props_obj.get("90.3").and_then(|v| v.as_i64()), Some(88));
    assert!(!props_obj.contains_key("90.10"));
}

#[test]
fn raw_siid0_event_eid_pushes_every_time_and_prop_eid_persists() {
    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_PRIMARY);
    let mut rx = hub.broadcast_tx.subscribe();
    hub.subscribed_count.store(1, Ordering::Relaxed);

    for _ in 0..2 {
        hub.publish_mibeacon(
            "blt.3.raw",
            2001,
            -52,
            &[
                (0, 0x560C, LinkVal::Str("01".into())),
                (0, 0x5413, LinkVal::Str("01".into())),
            ],
        );
    }

    let mut btn_pushes = 0usize;
    let mut occ_pushes = 0usize;
    while let Ok(raw) = rx.try_recv() {
        if let Ok(Some((ft, _, Some(LinkVal::List(items)), _))) = try_decode_frame(&raw, MAX_FRAME) {
            if ft == FT_PROPS {
                for rec in items {
                    if let Some(arr) = rec.as_list() {
                        if arr.len() >= 4 {
                            let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                            let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                            if (siid, piid) == (0, 0x560C) {
                                btn_pushes += 1;
                            } else if (siid, piid) == (0, 0x5413) {
                                occ_pushes += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(btn_pushes, 2, "raw event EID 0x560C must push every time");
    assert_eq!(occ_pushes, 1, "raw stateful EID 0x5413 should dedup");

    let snap = hub.build_sub_snapshot(&role);
    let LinkVal::Map(snap_entries) = &snap else {
        panic!("expected LinkVal::Map for snapshot");
    };
    let snap_props = snap_entries
        .iter()
        .find(|(k, _)| k == "props")
        .and_then(|(_, v)| v.as_list())
        .expect("snapshot props list");
    let mut has_btn = false;
    let mut has_occ = false;
    for item in snap_props {
        if let Some(arr) = item.as_list() {
            let siid = arr[1].as_i64().unwrap_or(-1) as u32;
            let piid = arr[2].as_i64().unwrap_or(-1) as u32;
            if (siid, piid) == (0, 0x560C) {
                has_btn = true;
            }
            if (siid, piid) == (0, 0x5413) {
                has_occ = true;
            }
        }
    }
    assert!(!has_btn, "raw event EID 0x560C must not persist in SUB snapshot");
    assert!(has_occ, "raw stateful EID 0x5413 must persist in SUB snapshot");
}

fn drain_avail_frames(rx: &mut broadcast::Receiver<Bytes>) -> Vec<(i64, bool)> {
    let mut out = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        if let Ok(Some((ft, _, Some(body), _))) = try_decode_frame(&frame, MAX_FRAME) {
            if ft == FT_AVAIL {
                if let Some(items) = body.as_list() {
                    for item in items {
                        if let Some(arr) = item.as_list() {
                            if arr.len() >= 2 {
                                if let (Some(r), LinkVal::Bool(on)) = (arr[0].as_i64(), &arr[1]) {
                                    out.push((r, *on));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn seed_from_store_preserves_offline_ble_status_and_live_heard_state() {
    let dir = std::env::temp_dir().join(format!(
        "xiaomihub_unihome_link_seed_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = crate::store::HubStore::open(&dir).expect("open HubStore");
    store
        .upsert_device(&crate::store::DeviceRecord {
            did: "blt.3.off".into(),
            dev_name: "Offline Sensor".into(),
            connect_type: "6".into(),
            pdid: "1371".into(),
            model: "miaomiaoce.sensor_ht.t2".into(),
            online: "false".into(),
            ..Default::default()
        })
        .expect("upsert offline");
    store
        .upsert_device(&crate::store::DeviceRecord {
            did: "blt.3.on".into(),
            dev_name: "Online Sensor".into(),
            connect_type: "6".into(),
            pdid: "1371".into(),
            model: "miaomiaoce.sensor_ht.t2".into(),
            online: "true".into(),
            ..Default::default()
        })
        .expect("upsert online");
    store
        .upsert_device(&crate::store::DeviceRecord {
            did: "blt.3.reheard".into(),
            dev_name: "Reheard Sensor".into(),
            connect_type: "6".into(),
            pdid: "1371".into(),
            model: "miaomiaoce.sensor_ht.t2".into(),
            online: "0".into(),
            ..Default::default()
        })
        .expect("upsert reheard");
    let keys = crate::store::OfflineKeys {
        ble_devices: vec![
            crate::store::OfflineBleKey {
                did: "blt.3.off".into(),
                pdid: 1371,
                name: "Offline Sensor".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                ..Default::default()
            },
            crate::store::OfflineBleKey {
                did: "blt.3.on".into(),
                pdid: 1371,
                name: "Online Sensor".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                ..Default::default()
            },
            crate::store::OfflineBleKey {
                did: "blt.3.keyonly".into(),
                pdid: 2038,
                name: "KeyOnly Sensor".into(),
                model: "yeelink.light.nl1".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    store.save_offline_keys(&keys).expect("save offline keys");

    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_PRIMARY);
    // Simulate live BLE reading already heard before re-seed
    hub.publish_mibeacon(
        "blt.3.reheard",
        1371,
        -55,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.5))],
    );

    hub.seed_from_store(&store, &role);

    let g = hub.table.read().unwrap();
    let is_online = |did: &str| g.by_did.get(did).map(|&i| g.devices[i].online);
    assert_eq!(is_online("blt.3.off"), Some(false));
    assert_eq!(is_online("blt.3.on"), Some(true));
    assert_eq!(is_online("blt.3.keyonly"), Some(false));
    assert_eq!(is_online("blt.3.reheard"), Some(true));
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_from_offline_broadcasts_ft_avail_once_for_ble_and_mesh() {
    let dir = std::env::temp_dir().join(format!(
        "xiaomihub_unihome_link_avail_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = crate::store::HubStore::open(&dir).expect("open HubStore");
    store
        .upsert_device(&crate::store::DeviceRecord {
            did: "blt.3.rec".into(),
            dev_name: "Recover BLE".into(),
            connect_type: "6".into(),
            pdid: "1371".into(),
            model: "miaomiaoce.sensor_ht.t2".into(),
            online: "false".into(),
            ..Default::default()
        })
        .unwrap();
    store
        .upsert_device(&crate::store::DeviceRecord {
            did: "mesh.rec.1".into(),
            dev_name: "Recover Mesh".into(),
            connect_type: "16".into(),
            pdid: "100".into(),
            model: "yeelink.light.mesh1".into(),
            online: "false".into(),
            ..Default::default()
        })
        .unwrap();

    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_PRIMARY);
    hub.seed_from_store(&store, &role);

    let mut rx = hub.broadcast_tx.subscribe();
    hub.subscribed_count.store(1, Ordering::Relaxed);

    hub.publish_mibeacon(
        "blt.3.rec",
        1371,
        -60,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(22.0))],
    );
    let avail_ble = drain_avail_frames(&mut rx);
    assert_eq!(avail_ble.len(), 1);
    assert!(avail_ble[0].1);

    // Second packet when already online must not re-emit FT_AVAIL
    hub.publish_mibeacon(
        "blt.3.rec",
        1371,
        -59,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(22.1))],
    );
    assert!(drain_avail_frames(&mut rx).is_empty());

    hub.publish_mesh_props("mesh.rec.1", &[(2, 1, LinkVal::Bool(true))]);
    let avail_mesh = drain_avail_frames(&mut rx);
    assert_eq!(avail_mesh.len(), 1);
    assert!(avail_mesh[0].1);

    // Second mesh update when already online must not re-emit FT_AVAIL
    hub.publish_mesh_props("mesh.rec.1", &[(2, 1, LinkVal::Bool(false))]);
    assert!(drain_avail_frames(&mut rx).is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unix_require_auth_with_empty_key_fails_closed() {
    let (srv, mut cli) = tokio::io::duplex(4096);
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let task = tokio::spawn(serve_link_client(
        srv,
        true,
        hub,
        role,
        Vec::new(),
        true,
        false,
        "test-hub".into(),
        CancellationToken::new(),
    ));

    let hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("unihome".into()),
            LinkVal::Bytes(vec![7u8; NONCE_LEN]),
        ])),
    )
    .unwrap();
    cli.write_all(&hello).await.unwrap();

    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (ft, _, body, _) = try_decode_frame(&buf[..n], PRE_AUTH_MAX_FRAME).unwrap().unwrap();
    assert_eq!(ft, FT_ERROR);
    let arr = body.unwrap();
    assert_eq!(arr.as_list().unwrap()[0].as_i64(), Some(E_AUTH));
    let _ = task.await;
}

async fn read_one_plain_frame<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
            buf.drain(..used);
            return (ft, seq, body);
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read err");
        assert!(n > 0, "unexpected EOF");
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_one_auth_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    s2c_key: &[u8; 32],
    last_seq: &mut u64,
) -> (u8, u64, Option<LinkVal>) {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((payload, used)) = try_decode_raw_frame(buf, MAX_FRAME + MAC_OVERHEAD).unwrap() {
            let payload_owned = payload.to_vec();
            buf.drain(..used);
            let (new_seq, inner) = unwrap_auth_frame(s2c_key, MAC_DIR_S2C, *last_seq, &payload_owned).unwrap();
            *last_seq = new_seq;
            return decode_frame_inner(inner).unwrap();
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read err");
        assert!(n > 0, "unexpected EOF");
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[tokio::test]
async fn link01_frame_auth_handshake_roundtrip_and_broadcast_framing() {
    let key = b"super-secret-link-key-012345".to_vec();
    let cnonce = [0x42u8; NONCE_LEN];
    let hub = UniHomeLinkHub::new();
    hub.publish_mibeacon(
        "blt.3.fa",
        1371,
        -55,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(23.5))],
    );
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(16384);
    let tok = CancellationToken::new();
    let task = tokio::spawn(serve_link_client(
        srv,
        false,
        Arc::clone(&hub),
        role,
        key.clone(),
        false,
        false,
        "test-hub".into(),
        tok.clone(),
    ));

    let hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("unihome".into()),
            LinkVal::Bytes(cnonce.to_vec()),
            LinkVal::Int(FEATURE_FRAME_AUTH as i64),
        ])),
    )
    .unwrap();
    cli.write_all(&hello).await.unwrap();

    let mut rx = Vec::new();
    let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_WELCOME);
    let w = body.unwrap();
    let w_arr = w.as_list().unwrap();
    assert_eq!(w_arr.len(), 6, "WELCOME must have 6 elements");
    let snonce = w_arr[2].as_bytes().unwrap().to_vec();
    assert_eq!(w_arr[3], LinkVal::Bool(true));
    let sproof = w_arr[4].as_bytes().unwrap();
    assert_eq!(w_arr[5].as_i64(), Some(FEATURE_FRAME_AUTH as i64));
    assert_eq!(
        sproof,
        &link_server_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH)
    );
    // Feature-bound proof must differ from legacy un-featured proof
    assert_ne!(sproof, &link_server_proof(&key, &cnonce, &snonce));

    let cproof = link_client_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH);
    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Bytes(cproof.to_vec())]))).unwrap())
        .await
        .unwrap();

    let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_READY);
    assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(FEATURE_FRAME_AUTH as i64));

    let (c2s_key, s2c_key) = derive_session_mac_keys(&key, &cnonce, &snonce);
    let mut rx_seq = 0u64;
    let mut tx_seq = 0u64;

    let mut send_auth = |ftype: u8, seq: u64, b: Option<&LinkVal>| {
        tx_seq += 1;
        let raw = encode_frame(ftype, seq, b).unwrap();
        let inner = strip_frame_length(&raw).unwrap();
        wrap_auth_frame(&c2s_key, MAC_DIR_C2S, tx_seq, inner).unwrap()
    };

    // SUB
    cli.write_all(&send_auth(FT_SUB, 1, None)).await.unwrap();
    let (ft, sq, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
    assert_eq!(ft, FT_RESULT);
    assert_eq!(sq, 1);
    assert!(body.is_some());

    // GET
    let get_req = LinkVal::List(vec![LinkVal::List(vec![
        LinkVal::Int(0),
        LinkVal::Int(SENSOR_SIID as i64),
        LinkVal::Int(PIID_TEMPERATURE as i64),
    ])]);
    cli.write_all(&send_auth(FT_GET, 2, Some(&get_req))).await.unwrap();
    let (ft, sq, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
    assert_eq!(ft, FT_RESULT);
    assert_eq!(sq, 2);
    assert_eq!(
        body.unwrap().as_list().unwrap()[0].as_list().unwrap()[0],
        LinkVal::Float(23.5)
    );

    // PING
    cli.write_all(&send_auth(FT_PING, 3, None)).await.unwrap();
    let (ft, sq, _) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
    assert_eq!(ft, FT_PONG);
    assert_eq!(sq, 3);

    // Broadcast must also be wrapped with MAC_DIR_S2C & monotonic seq!
    hub.publish_mibeacon(
        "blt.3.fa",
        1371,
        -50,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.0))],
    );
    let (ft, _, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
    assert_eq!(ft, FT_PROPS);
    assert!(body.is_some());
    assert_eq!(rx_seq, 4);

    tok.cancel();
    let _ = task.await;
}

#[tokio::test]
async fn link01_keyed_tcp_rejects_downgrade_unless_opted_in() {
    let key = b"downgrade-test-key".to_vec();
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(4096);
    let task = tokio::spawn(serve_link_client(
        srv,
        false,
        hub,
        role,
        key,
        false,
        false,
        "test-hub".into(),
        CancellationToken::new(),
    ));
    // 3-element HELLO (no FEATURE_FRAME_AUTH) on keyed TCP must be rejected with E_AUTH
    let downgrade_hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("mitm".into()),
            LinkVal::Bytes(vec![0x55; NONCE_LEN]),
        ])),
    )
    .unwrap();
    cli.write_all(&downgrade_hello).await.unwrap();
    let mut rx = Vec::new();
    let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_ERROR);
    assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(E_AUTH));
    let _ = task.await;
}

#[tokio::test]
async fn link01_rejects_tampered_mac_and_replayed_seq() {
    let key = b"mac-tamper-key".to_vec();
    let cnonce = [0x33u8; NONCE_LEN];
    for tamper_mode in ["mac", "replay"] {
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(8192);
        let task = tokio::spawn(serve_link_client(
            srv,
            false,
            hub,
            role,
            key.clone(),
            false,
            false,
            "test-hub".into(),
            CancellationToken::new(),
        ));
        let hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(LINK_VERSION as i64),
                LinkVal::Str("u".into()),
                LinkVal::Bytes(cnonce.to_vec()),
                LinkVal::Int(FEATURE_FRAME_AUTH as i64),
            ])),
        )
        .unwrap();
        cli.write_all(&hello).await.unwrap();
        let mut rx = Vec::new();
        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_WELCOME);
        let snonce = body.unwrap().as_list().unwrap()[2].as_bytes().unwrap().to_vec();
        let cproof = link_client_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH);
        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Bytes(cproof.to_vec())]))).unwrap())
            .await
            .unwrap();
        let (ft, _, _) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_READY);

        let (c2s_key, s2c_key) = derive_session_mac_keys(&key, &cnonce, &snonce);
        let raw_ping = encode_frame(FT_PING, 1, None).unwrap();
        let inner = strip_frame_length(&raw_ping).unwrap();

        if tamper_mode == "mac" {
            let mut bad = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, inner).unwrap();
            let last = bad.len() - 1;
            bad[last] ^= 0xFF;
            cli.write_all(&bad).await.unwrap();
            let res = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
            assert!(res.unwrap().is_err(), "tampered MAC must abort session");
        } else {
            let f1 = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 2, inner).unwrap();
            cli.write_all(&f1).await.unwrap();
            let mut rx_seq = 0u64;
            let (ft, _, _) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
            assert_eq!(ft, FT_PONG);
            // Replayed / out-of-order seq=1 after seq=2 must be rejected
            let f_replay = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, inner).unwrap();
            cli.write_all(&f_replay).await.unwrap();
            let res = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
            assert!(res.unwrap().is_err(), "out-of-order/replayed seq must abort session");
        }
    }
}

#[tokio::test]
async fn link01_unkeyed_unix_socket_stays_compatible() {
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(4096);
    let task = tokio::spawn(serve_link_client(
        srv,
        true,
        hub,
        role,
        Vec::new(),
        false,
        false,
        "unix-hub".into(),
        CancellationToken::new(),
    ));
    let hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("local".into()),
            LinkVal::Bytes(vec![0x11; NONCE_LEN]),
        ])),
    )
    .unwrap();
    cli.write_all(&hello).await.unwrap();
    let mut rx = Vec::new();
    let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_WELCOME);
    let w = body.unwrap();
    let w_arr = w.as_list().unwrap();
    assert_eq!(w_arr[3], LinkVal::Bool(false));
    assert_eq!(w_arr[5].as_i64(), Some(0));

    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap())
        .await
        .unwrap();
    let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_READY);
    assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(0));

    cli.write_all(&encode_frame(FT_PING, 9, None).unwrap()).await.unwrap();
    let (ft, sq, _) = read_one_plain_frame(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_PONG);
    assert_eq!(sq, 9);

    cli.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();
    assert!(task.await.unwrap().is_ok());
}

#[test]
fn sub_snapshot_exports_local_hub_self_identity_and_role() {
    let hub = UniHomeLinkHub::new();
    hub.set_hub_identity(HubSelfIdentity {
        did: "123456789".into(),
        model: "xiaomi.router.rd08".into(),
        mac: "02:00:00:00:00:01".into(),
        name: "rd08_minet_0001".into(),
        room: "TestRoom".into(),
    });
    let rs = HubRoleState::new(crate::secondary::ROLE_SECONDARY);
    let snap = hub.build_sub_snapshot(&rs).to_json();
    assert_eq!(snap["bridge_online"], serde_json::json!(true));
    assert_eq!(snap["hub_did"], serde_json::json!("123456789"));
    assert_eq!(snap["hub_model"], serde_json::json!("xiaomi.router.rd08"));
    assert_eq!(snap["hub_mac"], serde_json::json!("02:00:00:00:00:01"));
    assert_eq!(snap["hub_name"], serde_json::json!("rd08_minet_0001"));
    assert_eq!(snap["hub_room"], serde_json::json!("TestRoom"));
    assert_eq!(snap["hub_role"], serde_json::json!("secondary"));
}
