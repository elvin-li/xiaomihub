use super::*;

#[test]
fn secondary_mqtt_sub_and_publish_allowlists() {
    let peer = "987654321";

    // Allowed subscriptions
    assert!(is_allowed_secondary_sub_filter("master/#", peer));
    assert!(is_allowed_secondary_sub_filter("remote/central/#", peer));
    assert!(is_allowed_secondary_sub_filter("remote/hotDataSync/#", peer));
    assert!(is_allowed_secondary_sub_filter("remote/fileSync/#", peer));
    assert!(is_allowed_secondary_sub_filter("987654321/#", peer));
    assert!(is_allowed_secondary_sub_filter("987654321/hotDataSync/sync2", peer));

    // Rejected subscriptions
    assert!(!is_allowed_secondary_sub_filter("#", peer));
    assert!(!is_allowed_secondary_sub_filter("+/#", peer));
    assert!(!is_allowed_secondary_sub_filter("local/#", peer));
    assert!(!is_allowed_secondary_sub_filter("111111111/hotDataSync/sync2", peer));
    assert!(!is_allowed_secondary_sub_filter("master/#", ""));

    // Allowed publishes
    assert!(is_allowed_secondary_publish_topic("master/hotDataSync/secondaryReady", peer));
    assert!(is_allowed_secondary_publish_topic("987654321/state/ping", peer));

    // Rejected publishes (internal bus injection & spoofing)
    assert!(!is_allowed_secondary_publish_topic("local/central/selfRoleChange", peer));
    assert!(!is_allowed_secondary_publish_topic("local/appMsg/rpcReq", peer));
    assert!(!is_allowed_secondary_publish_topic("local/appMsg/notify/iot/x", peer));
    assert!(!is_allowed_secondary_publish_topic("local/automation/reload", peer));
    assert!(!is_allowed_secondary_publish_topic("local/ot/rpcDown/set_properties", peer));
    assert!(!is_allowed_secondary_publish_topic("remote/hotDataSync/commit", peer));
    assert!(!is_allowed_secondary_publish_topic("remote/central/foo", peer));
    assert!(!is_allowed_secondary_publish_topic("987654321/hotDataSync/sync2", peer));
    assert!(!is_allowed_secondary_publish_topic("111111111/hotDataSync/foo", peer));
    assert!(!is_allowed_secondary_publish_topic("master/other", peer));
    assert!(!is_allowed_secondary_publish_topic("987654321/#", peer));
}

#[test]
fn is_active_primary_fences_role_and_epoch() {
    let rs = HubRoleState::new(ROLE_PRIMARY);
    let ep = rs.epoch();
    assert!(is_active_primary(&rs, ep));

    rs.set(crate::secondary::ROLE_SECONDARY);
    assert!(!is_active_primary(&rs, ep));

    // Rapid flip-flop back to PRIMARY advances epoch so stale Primary handle remains fenced
    rs.set(ROLE_PRIMARY);
    assert!(!is_active_primary(&rs, ep));
    assert!(is_active_primary(&rs, rs.epoch()));
}

#[cfg(unix)]
#[test]
fn filesync_snapshot_rejects_symlinks() {
    let root = std::env::temp_dir().join(format!("xh_fs_sym_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = HubStore::open(&root).unwrap();
    let cloud_dir = root.join("share/custom/automation/cloudGraphs");
    std::fs::create_dir_all(&cloud_dir).unwrap();
    let secret = root.join("secret.txt");
    std::fs::write(&secret, b"TOP_SECRET").unwrap();

    std::os::unix::fs::symlink(&secret, cloud_dir.join("leak.json")).unwrap();
    let snap = collect_filesync_snapshot(&store);
    assert_eq!(snap["ok"], false);
    assert_eq!(snap["complete"], false);
    assert!(snap["files"].is_null());

    // Symlinked rule directory must also be rejected.
    std::fs::remove_dir_all(&cloud_dir).unwrap();
    let real_dir = root.join("outside_dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::os::unix::fs::symlink(&real_dir, &cloud_dir).unwrap();
    let snap2 = collect_filesync_snapshot(&store);
    assert_eq!(snap2["ok"], false);
    assert_eq!(snap2["complete"], false);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn filesync_snapshot_enforces_wire_limit_for_config() {
    let root = std::env::temp_dir().join(format!("xh_fs_wire_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = HubStore::open(&root).unwrap();
    let huge = "A".repeat(MAX_FILESYNC_WIRE_BYTES + 1024);
    store.hot_set("config", "oversized", &huge).unwrap();

    let snap = collect_filesync_snapshot(&store);
    assert_eq!(snap["ok"], false);
    assert_eq!(snap["complete"], false);
    assert!(snap["files"].is_null());
    assert!(snap["error"].as_str().unwrap_or("").contains("12 MiB"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn primary_role_reconcile_and_drop_delta_tracking() {
    use std::sync::atomic::{AtomicU64, Ordering};

    assert_eq!(plan_primary_role_action(true, false), PrimaryRoleAction::Start);
    assert_eq!(plan_primary_role_action(true, true), PrimaryRoleAction::None);
    assert_eq!(plan_primary_role_action(false, true), PrimaryRoleAction::Stop);
    assert_eq!(plan_primary_role_action(false, false), PrimaryRoleAction::None);

    let drops = AtomicU64::new(0);
    let mut last = 0u64;
    assert_eq!(take_role_drop_delta(&drops, &mut last), 0);
    drops.store(4, Ordering::Relaxed);
    assert_eq!(take_role_drop_delta(&drops, &mut last), 4);
    assert_eq!(last, 4);
    assert_eq!(take_role_drop_delta(&drops, &mut last), 0);
}
