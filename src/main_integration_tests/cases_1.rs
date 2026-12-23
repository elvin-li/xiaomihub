#![allow(unused_imports)]
use super::*;


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unihome_link_v1_binary_protocol_and_python_interop() {
    let root = temp_test_dir("linkv1");
    let port = free_tcp_port();
    let store = Arc::new(HubStore::open(&root).unwrap());
    for i in 1..=2 {
        store
            .upsert_device(&DeviceRecord {
                did: format!("blt.3.d{i}"),
                roomid: "1".into(),
                dev_name: format!("Sensor {i}"),
                connect_type: "6".into(),
                pdid: "1371".into(),
                mac: format!("00:11:22:33:44:0{i}"),
                room_name: "Hall".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                online: "1".into(),
                homeid: "1".into(),
                ..Default::default()
            })
            .unwrap();
    }
    let mut cfg = NativeConfig::default();
    cfg.ports.unihome_link_tcp = port;
    cfg.ports.unihome_link_sock = root.join("link.sock");
    cfg.unihome_link.key = String::new();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let link_hub = UniHomeLinkHub::new();
    let tok = CancellationToken::new();

    let task = tokio::spawn({
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let t = tok.clone();
        async move {
            let _ = run_unihome_link(cfg_rw, b, s, r, lh, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut rx_buf = Vec::new();
    async fn next_link_frame(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
                buf.drain(..used);
                return (ft, seq, body);
            }
            let n = s.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    // HELLO -> WELCOME
    let hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(1),
            LinkVal::Str("test-client".into()),
            LinkVal::Bytes(vec![0x11; 16]),
        ])),
    )
    .unwrap();
    cli.write_all(&hello).await.unwrap();
    let (ft, _, wbody) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_WELCOME);
    assert_eq!(wbody.unwrap().as_list().unwrap()[0].as_i64(), Some(1));

    // AUTH -> READY
    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap())
        .await
        .unwrap();
    let (ft, _, _) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_READY);

    // SUB -> RESULT snapshot with 2 seeded BLE devices
    cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
    let (ft, seq, rbody) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!((ft, seq), (FT_RESULT, 1));
    let j = rbody.unwrap().to_json();
    assert_eq!(j["bridge_online"], true);
    assert_eq!(j["devices"].as_array().unwrap().len(), 2);

    // Push MiBeacon -> PROPS live broadcast
    link_hub.publish_mibeacon(
        "blt.3.d1",
        1371,
        -58,
        &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.5))],
    );
    let (ft, _, pbody) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_PROPS);
    assert!(pbody.unwrap().to_json().to_string().contains("24.5"));

    // GET cached prop -> [24.5, 0]
    cli.write_all(
        &encode_frame(
            FT_GET,
            2,
            Some(&LinkVal::List(vec![LinkVal::List(vec![
                LinkVal::Str("blt.3.d1".into()),
                LinkVal::Int(SENSOR_SIID as i64),
                LinkVal::Int(PIID_TEMPERATURE as i64),
            ])])),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let (ft, seq, gbody) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!((ft, seq), (FT_RESULT, 2));
    assert_eq!(gbody.unwrap().to_json()[0][1], 0);

    // SET on Secondary -> ERR_READONLY (-4003)
    cli.write_all(
        &encode_frame(
            FT_SET,
            3,
            Some(&LinkVal::List(vec![LinkVal::List(vec![
                LinkVal::Str("blt.3.d1".into()),
                LinkVal::Int(2),
                LinkVal::Int(1),
                LinkVal::Bool(true),
            ])])),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let (ft, seq, sbody) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!((ft, seq), (FT_RESULT, 3));
    assert_eq!(sbody.unwrap().to_json()[0], ERR_READONLY);

    // PING -> PONG
    cli.write_all(&encode_frame(FT_PING, 4, None).unwrap()).await.unwrap();
    let (ft, seq, _) = next_link_frame(&mut cli, &mut rx_buf).await;
    assert_eq!((ft, seq), (FT_PONG, 4));
    cli.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();

    // Python lib/unihome_link.py wire interoperability test if available
    let py_dir_opt = std::env::var_os("XIAOMIHUB_PY_LIB")
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("lib");
            p.join("unihome_link.py").is_file().then_some(p)
        })
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib");
            p.join("unihome_link.py").is_file().then_some(p)
        });
    if let Some(py_dir) = py_dir_opt {
        let py_dir_str = py_dir.to_string_lossy().into_owned();
        let py_script = format!(
            "import os, sys, socket\nsys.path.insert(0, sys.argv[1])\nimport unihome_link as ul\ns = socket.create_connection(('127.0.0.1', {port}), timeout=3)\ndec = ul.FrameDecoder()\ns.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, 'py-it', os.urandom(16)]))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(4096))\nassert frames[0][0] == ul.WELCOME\ns.sendall(ul.encode_frame(ul.AUTH, 0, [None]))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(4096))\nassert frames[0][0] == ul.READY\ns.sendall(ul.encode_frame(ul.SUB, 9, None))\nframes = []\nwhile not frames:\n    frames = dec.feed(s.recv(65536))\nassert frames[0][0] == ul.RESULT and len(frames[0][2]['devices']) == 2\ns.close()\n"
        );
        let st = std::process::Command::new("python3")
            .args(["-c", &py_script, &py_dir_str])
            .status()
            .unwrap();
        assert!(st.success(), "Python lib/unihome_link.py interop failed");
    } else {
        eprintln!("SKIPPED: Python lib/unihome_link.py interop (not found)");
    }

    tok.cancel();
    let _ = task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn unihome_link_role_switch_preserves_metadata_and_updates_writable() {
    let root = temp_test_dir("link_role");
    let store = Arc::new(HubStore::open(&root).unwrap());
    store
        .upsert_device(&DeviceRecord {
            did: "mesh.d1".into(),
            dev_name: "Fixture".into(),
            connect_type: "16".into(),
            pdid: "3169".into(),
            model: "demo.light".into(),
            online: "1".into(),
            ..Default::default()
        })
        .unwrap();

    let port = free_tcp_port();
    let mut cfg = NativeConfig::default();
    cfg.ports.unihome_link_tcp = port;
    cfg.ports.unihome_link_sock = PathBuf::new();
    cfg.unihome_link.key = String::new();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let link_hub = UniHomeLinkHub::new();
    let tok = CancellationToken::new();

    let task = tokio::spawn({
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let t = tok.clone();
        async move {
            let _ = run_unihome_link(cfg_rw, b, s, r, lh, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut rx_buf = Vec::new();
    async fn next_f(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
                buf.drain(..used);
                return (ft, seq, body);
            }
            let n = s.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    cli.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("rtest".into()), LinkVal::Bytes(vec![0x22; 16])]))).unwrap()).await.unwrap();
    assert_eq!(next_f(&mut cli, &mut rx_buf).await.0, FT_WELCOME);
    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
    assert_eq!(next_f(&mut cli, &mut rx_buf).await.0, FT_READY);
    cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
    let (ft, _, snap) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_RESULT);
    let j = snap.unwrap().to_json();
    assert_eq!(j["devices"][0][2], "demo.light");
    assert_eq!(j["devices"][0][3], "Fixture");
    assert_eq!(j["devices"][0][6]["writable"], false);

    // Secondary SET -> ERR_READONLY (-4003)
    cli.write_all(&encode_frame(FT_SET, 2, Some(&LinkVal::List(vec![LinkVal::List(vec![LinkVal::Str("mesh.d1".into()), LinkVal::Int(2), LinkVal::Int(1), LinkVal::Bool(true)])]))).unwrap()).await.unwrap();
    let (_, _, sres1) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(sres1.unwrap().to_json()[0], ERR_READONLY);

    // Promote Secondary -> Primary via bus selfRoleChange: must broadcast FT_DEVICES with writable=true
    role.set(ROLE_PRIMARY);
    bus.publish("local/central/selfRoleChange", br#"{"role":1,"source":"failover"}"#.to_vec());
    let (ft, _, devs_bcast) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_DEVICES);
    assert_eq!(devs_bcast.unwrap().to_json()[0][6]["writable"], true);

    // SET as Primary without mesh bus -> ERR_UNREADABLE (-4001), NEVER 0 or ERR_READONLY
    cli.write_all(&encode_frame(FT_SET, 3, Some(&LinkVal::List(vec![LinkVal::List(vec![LinkVal::Str("mesh.d1".into()), LinkVal::Int(2), LinkVal::Int(1), LinkVal::Bool(true)])]))).unwrap()).await.unwrap();
    let (_, _, sres2) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(sres2.unwrap().to_json()[0], ERR_UNREADABLE);

    // Step back to Secondary + push Mesh property update -> metadata & writable=false preserved!
    role.set(ROLE_SECONDARY);
    bus.publish("local/central/selfRoleChange", br#"{"role":2,"source":"abdicate"}"#.to_vec());
    let (ft, _, devs_bcast2) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_DEVICES);
    assert_eq!(devs_bcast2.unwrap().to_json()[0][6]["writable"], false);

    link_hub.publish_mesh_props("mesh.d1", &[(2, 1, LinkVal::Bool(false))]);
    let (ft, _, _) = next_f(&mut cli, &mut rx_buf).await;
    assert_eq!(ft, FT_PROPS);
    let snap_after = link_hub.snapshot_devices_json();
    assert_eq!(snap_after[0]["name"], "Fixture");
    assert_eq!(snap_after[0]["model"], "demo.light");
    assert_eq!(snap_after[0]["writable"], false);

    tok.cancel();
    let _ = task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ble_mesh_guard_and_jsonz_dir_automation_integration() {
    let sec = HubRoleState::new(ROLE_SECONDARY);
    let pri = HubRoleState::new(ROLE_PRIMARY);
    assert!(!ble::mesh_writes_allowed("auto", &sec));
    assert!(ble::mesh_writes_allowed("auto", &pri));
    assert!(ble::mesh_writes_allowed("parallel", &sec));

    let frame = ble::encode_miot_mesh_frame(2, 1, 1, 42);
    assert_eq!(frame, [2, 1, 1, 0, 0, 0, 42, 0]);

    let dir = temp_test_dir("jsonz");
    let raw_json = br#"{"id":"g_dir","nodes":[
        {"id":"n1","type":"property","props":{"did":"777","siid":2,"piid":1},"outputs":{"output":["n2.input"]}},
        {"id":"n2","type":"legacyNumberLogic","props":{"operator":"bool","v1":true},"outputs":{"next":["n3.trigger"]}},
        {"id":"n3","type":"legacyRPC","props":{"method":"set_properties","did":"888"}}
    ]}"#;
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw_json).unwrap();
    let defl = enc.finish().unwrap();
    let mut wire = (raw_json.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&defl);
    std::fs::write(dir.join("rule1.jsonz"), &wire).unwrap();

    let graphs = load_graphs_from_dir(&dir);
    assert_eq!(graphs.len(), 1);
    let engine = AutomationEngine::new(graphs);
    let bus = MipsBus::new();
    let mut rx = bus.subscribe("local/appMsg/rpcReq");

    let acts = engine.on_property_change("777", 2, 1, &serde_json::Value::Bool(true), 1700000000);
    assert_eq!(acts.len(), 1);
    for (_gid, act) in acts {
        bus.publish("local/appMsg/rpcReq", act.to_string().into_bytes());
    }
    let msg = rx.try_recv().unwrap();
    assert!(String::from_utf8_lossy(&msg.payload).contains("\"888\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_failover_promotion_and_abdication_roundtrip() {
    let root = temp_test_dir("failover");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000001", "123456789");

    let p_mqtt = free_tcp_port();
    let sec_mqtt = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456789".into();
    pri_cfg.identity.uid = "1000000001".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = 0;
    pri_cfg.features.primary_automation = false;

    let mut sec_cfg = NativeConfig::default();
    sec_cfg.identity.did = "987654321".into();
    sec_cfg.identity.uid = "1000000001".into();
    sec_cfg.identity.priority = "160.0.0".into();
    sec_cfg.core.production_host = "127.0.0.1".into();
    sec_cfg.core.production_did = "123456789".into();
    sec_cfg.core.production_port = p_mqtt;
    sec_cfg.core.failover_timeout_secs = 2;
    sec_cfg.core.offline_floor = false;
    sec_cfg.core.data_dir = sec_data.clone();
    sec_cfg.core.identity_dir = id_dir.clone();
    sec_cfg.ports.central_mqtt_tls = sec_mqtt;
    sec_cfg.ports.filesync_tls_psk = 0;
    sec_cfg.features.primary_failover = true;
    sec_cfg.features.primary_automation = false;

    // 1. Start Primary
    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();
    let pri_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg.clone()));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 2. Start Secondary + lazy Primary failover listener
    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    let sec_bus = Arc::new(MipsBus::new());
    let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
    let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let peers = PeerDiscoveryStore::new();
    let sec_tok = CancellationToken::new();
    let sec_cfg_rw = Arc::new(RwLock::new(sec_cfg));

    let sec_task = tokio::spawn({
        let c = Arc::clone(&sec_cfg_rw);
        let b = Arc::clone(&sec_bus);
        let p = Arc::clone(&sec_props);
        let s = Arc::clone(&sec_store);
        let r = Arc::clone(&sec_role);
        let pd = Arc::clone(&peers);
        let t = sec_tok.clone();
        async move { let _ = run_secondary_hub(c, b, p, s, r, pd, t).await; }
    });
    let failover_task = tokio::spawn({
        let c = Arc::clone(&sec_cfg_rw);
        let b = Arc::clone(&sec_bus);
        let s = Arc::clone(&sec_store);
        let r = Arc::clone(&sec_role);
        let t = sec_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });

    let mut is_sec = false;
    for _ in 0..30 {
        if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
            && sec_role.get() == ROLE_SECONDARY
        {
            is_sec = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(is_sec, "secondary failed to connect initially");

    // 3. Simulate Primary outage -> Secondary must promote to ROLE_PRIMARY
    pri_tok.cancel();
    let _ = pri_task.await;
    let mut promoted = false;
    for _ in 0..60 {
        if sec_role.get() == ROLE_PRIMARY {
            promoted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(promoted, "secondary did not promote to Primary after Primary outage");

    // 4. Open raw TCP listener on Primary port (accepts TCP, drops without mTLS/MQTT):
    // Secondary MUST NOT abdicate prematurely on TCP-only reachability!
    let fake_listener = tokio::net::TcpListener::bind(("127.0.0.1", p_mqtt)).await.unwrap();
    let fake_tok = CancellationToken::new();
    let fake_task = tokio::spawn({
        let ft = fake_tok.clone();
        async move {
            loop {
                tokio::select! {
                    _ = ft.cancelled() => break,
                    res = fake_listener.accept() => {
                        if let Ok((sock, _)) = res {
                            drop(sock);
                        }
                    }
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(2400)).await;
    assert_eq!(sec_role.get(), ROLE_PRIMARY, "abdicated on broken non-mTLS TCP peer!");
    fake_tok.cancel();
    let _ = fake_task.await;

    // 5. Restart real higher-priority Primary on p_mqtt -> Secondary must AUTOMATICALLY abdicate!
    let pri2_tok = CancellationToken::new();
    let pri2_task = tokio::spawn({
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri2_tok.clone();
        async move { let _ = run_primary_failover(c, b, s, r, t).await; }
    });
    let mut abdicated = false;
    for _ in 0..60 {
        if sec_role.get() == ROLE_SECONDARY
            && sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
        {
            abdicated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(abdicated, "secondary failed to automatically abdicate after real Primary recovery");

    pri2_tok.cancel();
    sec_tok.cancel();
    let _ = pri2_task.await;
    let _ = sec_task.await;
    let _ = failover_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn filesync_graphs_create_update_delete_and_corrupt_rollback() {
    let root = temp_test_dir("fs_graphs");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000002", "123456790");

    let p_mqtt = free_tcp_port();
    let p_fs = free_tcp_port();
    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456790".into();
    pri_cfg.identity.uid = "1000000002".into();
    pri_cfg.identity.miot_key = "0123456789abcdef".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = p_fs;
    pri_cfg.features.primary_automation = false;

    let make_jsonz = |id: &str| -> Vec<u8> {
        let raw = format!(
            r#"{{"id":"{id}","nodes":[{{"id":"1","type":"property","props":{{"did":"d1","siid":2,"piid":1}},"outputs":{{"output":["2.in"]}}}},{{"id":"2","type":"legacyRPC","props":{{"method":"{id}"}}}}]}}"#
        );
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw.as_bytes()).unwrap();
        let defl = enc.finish().unwrap();
        let mut wire = (raw.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&defl);
        wire
    };

    let pri_cloud = pri_data.join("share/custom/automation/cloudGraphs");
    std::fs::create_dir_all(&pri_cloud).unwrap();
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_jsonz("rule_a_v1")).unwrap();
    std::fs::write(pri_cloud.join("rule_b.jsonz"), make_jsonz("rule_b_v1")).unwrap();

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
    wait_tcp_ready(p_fs).await;

    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    let n1 = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(n1, 2);

    let sec_cloud = sec_data.join("share/custom/automation/cloudGraphs");
    let sec_local = sec_data.join("share/custom/autoLocal/graphs");
    let eng = AutomationEngine::new(load_graphs_from_dir(&sec_cloud));
    assert_eq!(eng.graph_count(), 2);

    // Update rule_a and delete rule_b on Primary -> Secondary reflects update + deletion on reload.
    std::fs::write(pri_cloud.join("rule_a.jsonz"), make_jsonz("rule_a_v2")).unwrap();
    std::fs::remove_file(pri_cloud.join("rule_b.jsonz")).unwrap();
    sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(eng.reload_from_dirs(&[&sec_cloud, &sec_local]).unwrap(), 1);
    let acts = eng.on_property_change("d1", 2, 1, &serde_json::Value::Bool(true), 100);
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].1["method"], "rule_a_v2");

    // Corrupt SHA-256 response must fail cleanly AND preserve Secondary's valid rule_a_v2.
    let bad_port = free_tcp_port();
    let bad_listener = tokio::net::TcpListener::bind(("127.0.0.1", bad_port)).await.unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = bad_listener.accept().await {
            if let Ok((mut sess, _)) = crate::tls_psk::PskSession::accept(tcp, |_| Some(b"0123456789abcdef".to_vec())).await {
                let _ = sess.read_app_chunk(1024).await;
                let bad_body = serde_json::json!({
                    "config": {},
                    "files": [{
                        "dir": "cloudGraphs",
                        "name": "rule_a.jsonz",
                        "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                        "data_b64": "AAAA"
                    }]
                })
                .to_string()
                .into_bytes();
                let _ = sess.write_all_app(&bad_body).await;
                sess.close().await;
            }
        }
    });
    assert!(sync_filesync_psk("127.0.0.1", bad_port, "DID=test", b"0123456789abcdef", &sec_store).await.is_err());
    assert_eq!(eng.reload_from_dirs(&[&sec_cloud, &sec_local]).unwrap(), 1);

    pri_tok.cancel();
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}
