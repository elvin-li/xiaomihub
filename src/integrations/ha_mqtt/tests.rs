use super::*;
use crate::store::DeviceRecord;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[tokio::test]
async fn ha_mqtt_discovery_publish_and_inbound_mesh_set() {
    let root = std::env::temp_dir().join(format!("xh_hamqtt_{}", std::process::id()));
    let store = Arc::new(HubStore::open(&root).unwrap());
    store
        .upsert_device(&DeviceRecord {
            did: "mesh.dev.1".into(),
            dev_name: "Hall Light".into(),
            connect_type: "16".into(),
            pdid: "3169".into(),
            model: "yeelink.light.mesh".into(),
            online: "1".into(),
            ..Default::default()
        })
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let seen_topics = Arc::new(RwLock::new(Vec::<(String, String)>::new()));
    let seen_c = Arc::clone(&seen_topics);
    let node_id = anonymize_node_id("mesh.dev.1");
    let cmd_topic = format!("xiaomihub/mesh/{node_id}/set");

    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut sent_cmd = false;
        for _ in 0..10 {
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            while let Some((pkt, used)) = decode_mqtt_packet(&buf).unwrap() {
                buf.drain(..used);
                match pkt {
                    MqttPacket::Connect { .. } => {
                        s.write_all(&encode_mqtt_packet(&MqttPacket::ConnAck { code: 0 }).unwrap())
                            .await
                            .unwrap();
                    }
                    MqttPacket::Subscribe { packet_id, .. } => {
                        s.write_all(
                            &encode_mqtt_packet(&MqttPacket::SubAck {
                                packet_id,
                                codes: vec![0],
                            })
                            .unwrap(),
                        )
                        .await
                        .unwrap();
                    }
                    MqttPacket::Publish { topic, payload, .. } => {
                        seen_c
                            .write()
                            .unwrap()
                            .push((topic, String::from_utf8_lossy(&payload).into_owned()));
                        if !sent_cmd
                            && seen_c
                                .read()
                                .unwrap()
                                .iter()
                                .any(|(t, _)| t.ends_with("/config"))
                        {
                            sent_cmd = true;
                            s.write_all(
                                &encode_mqtt_publish_ex(&cmd_topic, b"ON", 0, None, false).unwrap(),
                            )
                            .await
                            .unwrap();
                        }
                    }
                    _ => {}
                }
            }
        }
    });

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.ha_mqtt.broker_host = "127.0.0.1".into();
    cfg.ha_mqtt.broker_port = port;
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let ha_stats = HaMqttStats::new();
    let mesh_bus = MeshCommandBus::new();
    let (mtx, mut mrx) = mpsc::channel(8);
    mesh_bus.attach(Some(mtx));

    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let st = Arc::clone(&store);
        let mb = Arc::clone(&mesh_bus);
        let hs = Arc::clone(&ha_stats);
        let t = tok.clone();
        async move {
            let _ = run_ha_mqtt_bridge(c, b, st, mb, hs, t).await;
        }
    });

    // Receive dispatched MeshOp::Set from inbound HA MQTT "ON" command
    let env = tokio::time::timeout(Duration::from_secs(3), mrx.recv())
        .await
        .unwrap()
        .unwrap();
    match env.op {
        MeshOp::Set {
            did,
            siid,
            piid,
            value,
            ..
        } => {
            assert_eq!(did, "mesh.dev.1");
            assert_eq!((siid, piid), (2, 1));
            assert_eq!(value, Value::Bool(true));
        }
        _ => panic!("expected MeshOp::Set"),
    }
    if let Some(tx) = env.reply {
        let _ = tx.send(Ok(()));
    }

    // Publish live state event via MipsBus and observe MQTT publish
    bus.publish(
        "local/appMsg/notify/iot/mesh.dev.1",
        br#"{"did":"mesh.dev.1","siid":2,"piid":1,"value":true}"#.to_vec(),
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert!(ha_stats.connected.load(Ordering::Relaxed));
    assert_eq!(ha_stats.commands_rx.load(Ordering::Relaxed), 1);
    assert!(seen_topics
        .read()
        .unwrap()
        .iter()
        .any(|(t, v)| t.ends_with("/availability") && v == "online"));
    assert!(seen_topics
        .read()
        .unwrap()
        .iter()
        .any(|(t, _)| t.contains("/switch/")));
    assert!(seen_topics
        .read()
        .unwrap()
        .iter()
        .any(|(t, v)| t.ends_with("/state") && v.contains("p_2_1")));

    tok.cancel();
    let _ = h.await;
    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ha_mqtt_telemetry_gate_suppresses_ble_jitter_and_passes_discrete_states() {
    let mut gate = mesh_core::telemetry::TelemetryGate::new(64, 60.0);
    // First reading always emits
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        1,
        &json!(23.4),
        0.0
    ));
    // 0.1 C jitter within 60s suppressed
    assert!(!should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        1,
        &json!(23.5),
        12.0
    ));
    // >= 0.15 C change emits immediately
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        1,
        &json!(23.6),
        20.0
    ));
    // RSSI 2 dBm jitter suppressed; 4 dBm shift emits
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        11,
        &json!(-65),
        1.0
    ));
    assert!(!should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        11,
        &json!(-67),
        8.0
    ));
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.ht",
        90,
        11,
        &json!(-70),
        15.0
    ));
    // Discrete binary / Mesh switch states never suppressed
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.door",
        90,
        5,
        &json!(true),
        2.0
    ));
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "blt.3.door",
        90,
        5,
        &json!(true),
        3.0
    ));
    assert!(should_publish_ha_telemetry(
        &mut gate,
        "mesh.lamp",
        2,
        1,
        &json!(true),
        4.0
    ));
}

#[test]
fn ha_mqtt_discovery_republishes_on_metadata_change() {
    let root = std::env::temp_dir().join(format!("xh_hamqtt_meta_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = HubStore::open(&root).unwrap();
    let settings = HaBridgeSettings {
        host: "127.0.0.1".into(),
        port: 1883,
        username: String::new(),
        password: String::new(),
        tls: false,
        discovery_prefix: "homeassistant".into(),
        topic_prefix: "xiaomihub".into(),
    };
    let mut hashes = HashMap::new();
    let mut by_did = HashMap::new();
    let mut by_node = HashMap::new();
    let empty_obs = HashMap::new();

    store
        .upsert_device(&DeviceRecord {
            did: "mesh.meta.1".into(),
            dev_name: "Old Name".into(),
            connect_type: "16".into(),
            pdid: "3169".into(),
            model: "yeelink.light.old".into(),
            online: "1".into(),
            ..Default::default()
        })
        .unwrap();

    let first = collect_discovery_updates(
        &settings,
        &store,
        &empty_obs,
        &mut hashes,
        &mut by_did,
        &mut by_node,
    );
    assert_eq!(first.len(), 1);
    let p1 = String::from_utf8_lossy(&first[0].1);
    assert!(p1.contains("Old Name"));
    assert!(p1.contains("yeelink.light.old"));

    // Unchanged metadata must not re-publish
    let second = collect_discovery_updates(
        &settings,
        &store,
        &empty_obs,
        &mut hashes,
        &mut by_did,
        &mut by_node,
    );
    assert!(second.is_empty());

    // Updated name/model must re-publish retained discovery with new metadata
    store
        .upsert_device(&DeviceRecord {
            did: "mesh.meta.1".into(),
            dev_name: "New Name".into(),
            connect_type: "16".into(),
            pdid: "3169".into(),
            model: "yeelink.light.new".into(),
            online: "1".into(),
            ..Default::default()
        })
        .unwrap();
    let third = collect_discovery_updates(
        &settings,
        &store,
        &empty_obs,
        &mut hashes,
        &mut by_did,
        &mut by_node,
    );
    assert_eq!(third.len(), 1);
    let p3 = String::from_utf8_lossy(&third[0].1);
    assert!(p3.contains("New Name"));
    assert!(p3.contains("yeelink.light.new"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ha_mqtt_capability_driven_ble_and_mesh_discovery() {
    let settings = HaBridgeSettings {
        host: "127.0.0.1".into(),
        port: 1883,
        username: String::new(),
        password: String::new(),
        tls: false,
        discovery_prefix: "homeassistant".into(),
        topic_prefix: "xiaomihub".into(),
    };
    // Door magnet BLE sensor emits ONLY opening + battery + rssi (3 entities, NOT 9)
    let door_dev = HaDeviceMeta {
        did: "blt.3.door1".into(),
        node_id: anonymize_node_id("blt.3.door1"),
        name: "Front Door".into(),
        model: "ISA.MAGNET.DW2HL".into(),
        proto: "ble",
        state_topic: "xiaomihub/ble/xh_1/state".into(),
    };
    let door_msgs = build_discovery_messages(&settings, &door_dev, None);
    assert_eq!(door_msgs.len(), 3);
    assert!(door_msgs
        .iter()
        .any(|(t, _)| t.ends_with("/opening/config")));
    assert!(!door_msgs
        .iter()
        .any(|(t, _)| t.ends_with("/temperature/config")));

    // Mesh dimmer dynamically emits brightness & color_temp once observed
    let mesh_dev = HaDeviceMeta {
        did: "mesh.light.1".into(),
        node_id: anonymize_node_id("mesh.light.1"),
        name: "Ceiling Lamp".into(),
        model: "yeelink.light.ml2".into(),
        proto: "mesh",
        state_topic: "xiaomihub/mesh/xh_2/state".into(),
    };
    let obs: ObservedProps = ["p_2_1", "p_2_2", "p_2_3"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let mesh_msgs = build_discovery_messages(&settings, &mesh_dev, Some(&obs));
    assert_eq!(mesh_msgs.len(), 3);
    assert!(mesh_msgs
        .iter()
        .any(|(t, _)| t.ends_with("/brightness/config")));
    assert!(mesh_msgs
        .iter()
        .any(|(t, _)| t.ends_with("/color_temp/config")));

    // BLE HT+button sensor (linp.sensor_ht.ks2bb) dynamically unlocks Action sensor on p_90_10
    let ks2bb_dev = HaDeviceMeta {
        did: "blt.3.ks2bb".into(),
        node_id: anonymize_node_id("blt.3.ks2bb"),
        name: "Kids Room HT".into(),
        model: "linp.sensor_ht.ks2bb".into(),
        proto: "ble",
        state_topic: "xiaomihub/ble/xh_3/state".into(),
    };
    let ks2bb_base = build_discovery_messages(&settings, &ks2bb_dev, None);
    assert_eq!(ks2bb_base.len(), 4);
    assert!(!ks2bb_base
        .iter()
        .any(|(t, _)| t.ends_with("/action/config")));
    let ks2bb_obs: ObservedProps = ["p_90_10".to_string()].into_iter().collect();
    let ks2bb_with_btn = build_discovery_messages(&settings, &ks2bb_dev, Some(&ks2bb_obs));
    assert_eq!(ks2bb_with_btn.len(), 5);
    assert!(ks2bb_with_btn
        .iter()
        .any(|(t, _)| t.ends_with("/action/config")));
}

#[test]
fn wave2_valid_mqtt_prefix_and_load_fallback() {
    assert!(valid_mqtt_prefix("homeassistant"));
    assert!(valid_mqtt_prefix("xiaomihub"));
    assert!(valid_mqtt_prefix("home/assistant"));
    assert!(!valid_mqtt_prefix(""));
    assert!(!valid_mqtt_prefix("ha/+"));
    assert!(!valid_mqtt_prefix("ha/#"));
    assert!(!valid_mqtt_prefix("/ha"));
    assert!(!valid_mqtt_prefix("ha/"));
    assert!(!valid_mqtt_prefix("ha//sub"));
    assert!(!valid_mqtt_prefix("ha sub"));
    assert!(!valid_mqtt_prefix("ha\0sub"));
    assert!(!valid_mqtt_prefix(&"a".repeat(65)));

    let root = std::env::temp_dir().join(format!("xh_hamqtt_w2_pfx_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::create_dir_all(root.join("local"));
    std::fs::write(
        root.join("local/ha-bridge.json"),
        br#"{"discovery_prefix":"ha/#","topic_prefix":"+evil/topic"}"#,
    )
    .unwrap();
    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.ha_mqtt.discovery_prefix = "bad/+".into();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let loaded = HaBridgeSettings::load(&cfg_rw);
    assert_eq!(loaded.discovery_prefix, "homeassistant");
    assert_eq!(loaded.topic_prefix, "xiaomihub");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wave2_parse_ha_set_payload_rejects_out_of_range_ids() {
    assert!(parse_ha_set_payload("mesh.1", br#"{"siid":2,"piid":1,"value":true}"#).is_some());
    assert!(parse_ha_set_payload("mesh.1", br#"{"siid":258,"piid":1,"value":true}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"siid":2,"piid":257,"value":true}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"siid":0,"piid":1,"value":true}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"siid":2,"piid":0,"value":true}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"action":{"siid":258,"aiid":1}}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"action":{"siid":2,"aiid":256}}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"action":{"siid":0,"aiid":1}}"#).is_none());
    assert!(parse_ha_set_payload("mesh.1", br#"{"action":{"siid":2,"aiid":1}}"#).is_some());
}

#[test]
fn wave5_ha_lag_action_and_retained_state_resync() {
    use std::sync::atomic::AtomicU64;

    let drops = AtomicU64::new(0);
    let mut last = 0u64;
    assert_eq!(
        evaluate_ha_iot_lag(&drops, &mut last),
        (HaLagAction::None, 0)
    );

    drops.store(12, Ordering::Relaxed);
    assert_eq!(
        evaluate_ha_iot_lag(&drops, &mut last),
        (HaLagAction::Resync, 12)
    );
    assert_eq!(last, 12);

    drops.fetch_add(4096, Ordering::Relaxed);
    assert_eq!(
        evaluate_ha_iot_lag(&drops, &mut last),
        (HaLagAction::Reconnect, 4096)
    );

    let mut by_did = HashMap::new();
    by_did.insert(
        "mesh.1".to_string(),
        HaDeviceMeta {
            did: "mesh.1".into(),
            node_id: "xh_1".into(),
            name: "Lamp".into(),
            model: "m".into(),
            proto: "mesh",
            state_topic: "xiaomihub/mesh/xh_1/state".into(),
        },
    );
    let mut cache: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut props = Map::new();
    props.insert("p_2_1".into(), Value::Bool(true));
    cache.insert("mesh.1".into(), props);

    let resync = collect_retained_state_resync(&by_did, &cache, "xiaomihub");
    assert_eq!(resync.len(), 1);
    assert_eq!(resync[0].0, "xiaomihub/mesh/xh_1/state");
    assert_eq!(
        serde_json::from_slice::<Value>(&resync[0].1).unwrap()["p_2_1"],
        true
    );
}

#[test]
fn overflow_recovery_merges_values_that_never_entered_ha_queue() {
    let stats = HaMqttStats::new();
    let recovery = HaOverflowRecovery::new(Arc::clone(&stats));
    let dropped = BusMessage {
        topic: Arc::from("local/appMsg/notify/iot/mesh.1"),
        payload: bytes::Bytes::from_static(br#"{"did":"mesh.1","siid":2,"piid":1,"value":true}"#),
    };
    recovery.on_drop(&dropped);

    let mut cache: HashMap<String, Map<String, Value>> = HashMap::new();
    assert_eq!(recovery.merge_into(&mut cache), 1);
    assert_eq!(cache["mesh.1"]["p_2_1"], Value::Bool(true));
    assert_eq!(stats.events_dropped.load(Ordering::Relaxed), 0);
}

#[test]
fn newer_queued_value_retires_older_overflow_and_events_are_counted() {
    let stats = HaMqttStats::new();
    let recovery = HaOverflowRecovery::new(Arc::clone(&stats));
    let old = BusMessage {
        topic: Arc::from("local/appMsg/notify/iot/mesh.1"),
        payload: bytes::Bytes::from_static(br#"{"did":"mesh.1","siid":2,"piid":1,"value":false}"#),
    };
    recovery.on_drop(&old);
    recovery.on_delivered(
        "local/appMsg/notify/iot/mesh.1",
        &bytes::Bytes::from_static(br#"{"did":"mesh.1","siid":2,"piid":1,"value":true}"#),
    );
    let mut cache = HashMap::new();
    assert_eq!(recovery.merge_into(&mut cache), 0);

    recovery.on_drop(&BusMessage {
        topic: Arc::from("local/appMsg/notify/iot/button.1"),
        payload: bytes::Bytes::from_static(
            br#"{"did":"button.1","siid":2,"eiid":1,"value":"single"}"#,
        ),
    });
    assert_eq!(stats.events_dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn state_reports_skip_spec_and_wifi_origins_and_events() {
    let parse = |s: &str| serde_json::from_str::<IotNotifyMsg<'_>>(s).unwrap().is_state_report();
    assert!(parse(r#"{"did":"d","siid":90,"piid":1,"value":1}"#));
    assert!(!parse(r#"{"did":"d","siid":2,"piid":1,"value":1,"origin":"mibeacon"}"#));
    assert!(!parse(r#"{"did":"d","siid":2,"piid":1,"value":1,"origin":"lanPoll"}"#));
    assert!(!parse(r#"{"did":"d","siid":2,"piid":1,"value":1,"origin":"lanPush"}"#));
    assert!(!parse(r#"{"did":"d","siid":2,"eiid":1,"arguments":[],"type":"event"}"#), "events are not state");
    assert!(!parse(r#"{"siid":2,"piid":1,"value":1}"#));
}
