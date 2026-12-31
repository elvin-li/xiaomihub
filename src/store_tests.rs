use super::*;

#[test]
fn store_roundtrip_wal() {
    let dir = std::env::temp_dir().join(format!("xh_store_{}", std::process::id()));
    let store = HubStore::open(&dir).unwrap();
    store
        .upsert_device(&DeviceRecord {
            did: "1001".into(),
            roomid: "10".into(),
            dev_name: "吸顶灯".into(),
            connect_type: "16".into(),
            pdid: "3169".into(),
            token: "".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            room_name: "客厅".into(),
            urn: "urn:miot-spec-v2:device:light:0000A001:yeelink-lamp:1".into(),
            ..Default::default()
        })
        .unwrap();
    let devs = store.list_devices().unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!(
        devs[0].urn,
        "urn:miot-spec-v2:device:light:0000A001:yeelink-lamp:1"
    );
    assert!(!dir
        .join("share/custom/bt_service/bt_service_rpc.db")
        .exists());
    assert_eq!(store.device_count().unwrap(), 1);
    store
        .hot_set("appMsg", "1001\u{1f602}2.1", r#"{"value":true,"ts":1}"#)
        .unwrap();
    assert!(store
        .hot_get("appMsg", "1001\u{1f602}2.1")
        .unwrap()
        .is_some());
    assert_eq!(
        store
            .hot_set_batch("appMsg", &[("k1", "v1".into()), ("k2", "v2".into())])
            .unwrap(),
        2
    );
    assert_eq!(store.hot_table_counts().get("appMsg").copied(), Some(3));
    store
        .bt_rpc_upsert("miIO.ble", r#"{"a":1}"#, "ok", 5)
        .unwrap();

    let sample = serde_json::json!({
        "ble_devices": [{
            "did": "blt.3.abc",
            "mac": "11:22:33:44:55:66",
            "pdid": 2038,
            "name": "Temp",
            "model": "miaomiaoce.sensor_ht.t2",
            "beaconkey": "00112233445566778899aabbccddeeff",
            "room": "Hall",
            "spec_supported": 1
        }],
        "ble_prods": [],
        "catalog": {},
        "mesh_ctl": {},
        "mesh_devices": [],
        "mesh_rules": []
    });
    std::fs::write(dir.join("local/offline-keys.json"), sample.to_string()).unwrap();
    let loaded = store.load_offline_keys().unwrap();
    assert_eq!(loaded.all_ble_devices().count(), 1);
    assert!(loaded.ble_devices[0].spec_supported);

    // Idempotent updates & row-diff replace must cause 0 SQLite changes.
    let chg_before = store.hot_total_changes();
    assert_eq!(
        store
            .hot_set_batch("appMsg", &[("k1", "v1".into()), ("k2", "v2".into())])
            .unwrap(),
        0
    );
    let mut rep_map = BTreeMap::new();
    rep_map.insert("k1".into(), "v1".into());
    rep_map.insert("k2".into(), "v2".into());
    store.hot_replace_all("config", &rep_map).unwrap();
    let chg_after_set = store.hot_total_changes();
    assert_eq!(chg_after_set - chg_before, 2);
    store.hot_replace_all("config", &rep_map).unwrap();
    assert_eq!(store.hot_total_changes(), chg_after_set);

    let mut patches = BTreeMap::new();
    for (tbl, map) in store.hot_dump_all_tables().unwrap() {
        patches.insert(
            tbl,
            TablePatch {
                replace: Some(map),
                ..Default::default()
            },
        );
    }
    assert_eq!(store.hot_apply_sync2(true, &patches).unwrap(), 0);
    assert_eq!(store.hot_total_changes(), chg_after_set);
    store.checkpoint_truncate();

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn store_enforces_0700_dirs_and_0600_sqlite_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("xh_store_perms_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = HubStore::open(&dir).unwrap();
    store.hot_set("config", "k", "v").unwrap();

    for d in [
        dir.join("share/custom/devInfo"),
        dir.join("local/hotdatasync"),
    ] {
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "dir {} should be 0700", d.display());
    }
    for db in [
        dir.join("share/custom/devInfo/devInfo.db"),
        dir.join("local/hotdatasync/hot_data_v2.db"),
    ] {
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "db {} should be 0600", db.display());
        for suffix in ["-wal", "-shm"] {
            let sib = sqlite_sibling(&db, suffix);
            if sib.exists() {
                let smode = std::fs::metadata(&sib).unwrap().permissions().mode() & 0o777;
                assert_eq!(smode, 0o600, "sibling {} should be 0600", sib.display());
            }
        }
    }
    drop(store);

    // Re-opening after loosening permissions tightens them back.
    let db = dir.join("local/hotdatasync/hot_data_v2.db");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _store2 = HubStore::open(&dir).unwrap();
    assert_eq!(
        std::fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn delete_automation_timers_rolls_back_on_error() {
    let dir = std::env::temp_dir().join(format!("xh_store_timers_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = HubStore::open(&dir).unwrap();
    store.upsert_automation_timer("t1", 100, "{}").unwrap();
    store.upsert_automation_timer("t2", 200, "{}").unwrap();
    {
        let conn = store.hotdata_db.lock().unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_t2 BEFORE DELETE ON \"_automation_timers\"
             WHEN OLD.timer_key = 't2'
             BEGIN SELECT RAISE(ABORT, 'simulated delete error'); END;",
        )
        .unwrap();
    }
    let err = store.delete_automation_timers(&["t1".into(), "t2".into()]);
    assert!(err.is_err());
    // t1 deletion must have rolled back with the failed t2 delete.
    let remaining: Vec<String> = store
        .load_automation_timers()
        .unwrap()
        .into_iter()
        .map(|(k, _, _)| k)
        .collect();
    assert_eq!(remaining, vec!["t1", "t2"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn debug_redacts_secret_fields_in_store_structs() {
    let dev = DeviceRecord {
        did: "1001".into(),
        token: "secret-dev-token".into(),
        ..Default::default()
    };
    let keys = OfflineKeys {
        mesh_netkey: "secret-netkey".into(),
        mesh_appkey: "secret-appkey".into(),
        ble_devices: vec![OfflineBleKey {
            did: "blt.1".into(),
            beaconkey: "secret-beaconkey".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let dev_dbg = format!("{dev:?}");
    let keys_dbg = format!("{keys:?}");
    assert!(!dev_dbg.contains("secret-dev-token"));
    assert!(dev_dbg.contains("<redacted>"));
    for s in ["secret-netkey", "secret-appkey", "secret-beaconkey"] {
        assert!(!keys_dbg.contains(s), "Debug leaked secret: {s}");
    }
    assert!(keys_dbg.contains("<redacted>"));
    assert!(!format!("{:?}", DeviceRecord::default()).contains("<redacted>"));
}

#[test]
fn offline_keys_uni_address_alias_and_default_bounds() {
    let from_alias: OfflineKeys = serde_json::from_str(r#"{"uni_address": 32767}"#).unwrap();
    assert_eq!(from_alias.mesh_uni_address, 32767);
    assert_eq!(from_alias.effective_mesh_uni_address(), 0x7FFF);

    let from_canonical: OfflineKeys = serde_json::from_str(r#"{"mesh_uni_address": 42}"#).unwrap();
    assert_eq!(from_canonical.effective_mesh_uni_address(), 42);

    let def = OfflineKeys::default();
    assert_eq!(def.effective_mesh_uni_address(), 0x0001);

    let out_of_range = OfflineKeys {
        mesh_uni_address: 0x8000,
        ..Default::default()
    };
    assert_eq!(out_of_range.effective_mesh_uni_address(), 0x0001);
}
