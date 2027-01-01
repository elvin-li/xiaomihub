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

#[tokio::test]
async fn primary_mqtt_binds_mtls_cert_cn_to_client_did() {
    use crate::certs::{build_mtls_client_config, issue_device_cert_from_ca_dir};
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let root = std::env::temp_dir().join(format!("xh_mtls_did_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let pri_data = root.join("pri_data");
    let pri_id = root.join("pri_id");
    let sec_id = root.join("sec_id");
    let (ca_pem, pri_crt, pri_key) =
        load_or_generate_central_certs(&pri_data, &pri_id, "1000000001", "123456789").unwrap();
    let (_, sec_crt, sec_key) = issue_device_cert_from_ca_dir(
        &pri_id.join("central_service"),
        &sec_id.join("central_service"),
        "1000000001",
        "987654321",
    )
    .unwrap();

    let srv_cfg = build_mtls_server_config(&ca_pem, &pri_crt, &pri_key).unwrap();
    let cli_cfg = build_mtls_client_config(&ca_pem, &sec_crt, &sec_key).unwrap();
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let store = Arc::new(HubStore::open(&pri_data).unwrap());
    let bus = Arc::new(MipsBus::new());
    let clients: PeerMap = Arc::new(Mutex::new(HashMap::new()));

    async fn try_connect(
        acceptor: TlsAcceptor,
        connector: TlsConnector,
        clients: PeerMap,
        store: Arc<HubStore>,
        bus: Arc<MipsBus>,
        expected_uid: &str,
        claimed_did: &str,
    ) -> Option<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let exp = expected_uid.to_string();
        let srv_tok = cancel.clone();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = handle_primary_mqtt_peer(1, tcp, acceptor, clients, store, bus, exp, srv_tok).await;
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        let conn_wire = encode_mqtt_packet(&MqttPacket::Connect {
            client_id: claimed_did.to_string(),
            keepalive: 15,
            username: None,
            password: None,
        })
        .unwrap();
        let _ = tls.write_all(&conn_wire).await;
        let _ = tls.flush().await;

        let mut buf = [0u8; 64];
        let code = match tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => match decode_mqtt_packet(&buf[..n]).ok().flatten() {
                Some((MqttPacket::ConnAck { code }, _)) => Some(code),
                _ => None,
            },
            _ => None,
        };
        cancel.cancel();
        let _ = srv.await;
        code
    }

    // 1. Spoofed DID (111111111 != cert DID 987654321) -> ConnAck code 5 (Not Authorized).
    let spoof_code = try_connect(
        acceptor.clone(),
        connector.clone(),
        Arc::clone(&clients),
        Arc::clone(&store),
        Arc::clone(&bus),
        "1000000001",
        "111111111",
    )
    .await;
    assert_eq!(spoof_code, Some(5), "spoofed MQTT client_id must be rejected with ConnAck code 5");

    // 2. Empty expected_uid on Primary -> fails closed (no ConnAck / connection closed).
    let empty_uid_code = try_connect(
        acceptor.clone(),
        connector.clone(),
        Arc::clone(&clients),
        Arc::clone(&store),
        Arc::clone(&bus),
        "",
        "987654321",
    )
    .await;
    assert_eq!(empty_uid_code, None, "unconfigured identity.uid must fail closed");

    // 3. Matching DID (987654321 == cert DID 987654321) -> ConnAck code 0 (Accepted).
    let ok_code = try_connect(
        acceptor,
        connector,
        clients,
        store,
        bus,
        "1000000001",
        "987654321",
    )
    .await;
    assert_eq!(ok_code, Some(0), "matching mTLS cert CN and MQTT client_id must succeed");

    let _ = std::fs::remove_dir_all(&root);
}
