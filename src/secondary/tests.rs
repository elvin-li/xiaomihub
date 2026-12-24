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
    let removed_on_err = part_1::finalize_rollback_txn_dir(
        &txn_dir,
        Err(anyhow::anyhow!("simulated ENOSPC during rollback")),
    );
    assert!(!removed_on_err);
    assert!(txn_dir.is_dir());
    assert!(manifest_path.is_file());

    // Successful rollback removes txn_dir cleanly.
    let removed_on_ok = part_1::finalize_rollback_txn_dir(&txn_dir, Ok(()));
    assert!(removed_on_ok);
    assert!(!txn_dir.exists());

    let _ = std::fs::remove_dir_all(&root);
}
