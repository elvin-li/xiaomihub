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
