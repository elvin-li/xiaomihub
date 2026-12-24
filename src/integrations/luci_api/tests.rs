use super::*;
use std::time::Duration;
use hyper::header::ORIGIN;
use std::net::{IpAddr, Ipv4Addr};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn offline_keys_preserves_metadata_and_offline_qr_honors_floor() {
    let root = std::env::temp_dir().join(format!("xh_luci_w2c_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cfg_path = root.join("config.toml");

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.features = crate::config::FeatureFlags::minimal();
    cfg.features.unihome_link = true;
    cfg.save_atomic(&cfg_path).unwrap();

    let cfg_rw = Arc::new(RwLock::new(cfg.clone()));
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let ha_stats = HaMqttStats::new();
    let geek_state = GeekUiState::new(&root);
    let mesh_bus = MeshCommandBus::new();
    let qr_store = OfflineQrStore::new();
    let throttle = Arc::new(tokio::sync::Mutex::new(LoginThrottle::new()));
    let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
    let sup = Arc::new(Supervisor::new(CancellationToken::new()));
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts_c = Arc::clone(&starts);
    sup.register("unihome_link", |f| f.unihome_link, move |tok| {
        let s = Arc::clone(&starts_c);
        async move {
            s.fetch_add(1, Ordering::Relaxed);
            tok.cancelled().await;
            Ok(())
        }
    })
    .await;
    sup.reconcile(&cfg.features).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(starts.load(Ordering::Relaxed), 1);

    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    let hdrs = HeaderMap::new();

    // 1. POST /api/offline-qr must enforce cfg.core.offline_floor = true -> 403
    let qr_body = br#"{"action":"start","region":"cn"}"#;
    let qr_resp = dispatch_luci_route(
        &hyper::Method::POST,
        "api/offline-qr",
        "",
        false,
        peer,
        &hdrs,
        qr_body,
        18088,
        &cfg_rw,
        &cfg_path,
        &sup,
        &role,
        &store,
        &link_hub,
        &ble_stats,
        &ha_stats,
        &geek_state,
        &mesh_bus,
        &qr_store,
        &throttle,
        &stoks,
    )
    .await
    .unwrap();
    assert_eq!(qr_resp.status(), StatusCode::BAD_REQUEST);

    // 2. POST /api/offline-keys import_json preserves mesh_iv_index/catalog/mesh_ctl/mesh_rules/ble_prods & seeds link_hub
    let imp = serde_json::json!({
        "mesh_iv_index": 42,
        "ble_prods": [{"pdid": 2038}],
        "catalog": {"miaomiaoce.sensor_ht.t2": {"name": "TH"}},
        "mesh_ctl": {"k1": {"siid": 2}},
        "mesh_rules": [{"pdid": 3169}],
        "ble_devices": [{
            "did": "blt.3.imported",
            "mac": "11:22:33:44:55:66",
            "pdid": 2038,
            "name": "ImportedTH",
            "model": "miaomiaoce.sensor_ht.t2",
            "beaconkey": "00112233445566778899aabbccddeeff",
            "room": "Study",
            "spec_supported": true
        }]
    })
    .to_string();
    let save_keys_body = serde_json::json!({ "import_json": imp }).to_string();
    let sk_resp = dispatch_luci_route(
        &hyper::Method::POST,
        "api/offline-keys",
        "",
        false,
        peer,
        &hdrs,
        save_keys_body.as_bytes(),
        18088,
        &cfg_rw,
        &cfg_path,
        &sup,
        &role,
        &store,
        &link_hub,
        &ble_stats,
        &ha_stats,
        &geek_state,
        &mesh_bus,
        &qr_store,
        &throttle,
        &stoks,
    )
    .await
    .unwrap();
    assert_eq!(sk_resp.status(), StatusCode::OK);
    let saved = store.load_offline_keys().unwrap();
    assert_eq!(saved.mesh_iv_index, 42);
    assert_eq!(saved.ble_prods.len(), 1);
    assert!(saved.catalog.contains_key("miaomiaoce.sensor_ht.t2"));
    assert!(saved.mesh_ctl.contains_key("k1"));
    assert_eq!(saved.mesh_rules.len(), 1);
    assert_eq!(link_hub.device_count(), 1);

    // 3. In-place unihome_link edit with enabled=true remaining true triggers supervisor.restart("unihome_link")
    let link_edit = serde_json::json!({"enabled": true, "tcp_port": 18099, "socket_path": ""}).to_string();
    let le_resp = dispatch_luci_route(
        &hyper::Method::POST,
        "api/unihome-link",
        "",
        false,
        peer,
        &hdrs,
        link_edit.as_bytes(),
        18088,
        &cfg_rw,
        &cfg_path,
        &sup,
        &role,
        &store,
        &link_hub,
        &ble_stats,
        &ha_stats,
        &geek_state,
        &mesh_bus,
        &qr_store,
        &throttle,
        &stoks,
    )
    .await
    .unwrap();
    assert_eq!(le_resp.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(starts.load(Ordering::Relaxed), 2);

    // 4. esphome_proxies_text rejects out-of-range port (0 or >65535) with 400 Bad Request
    for bad_line in ["192.168.1.50:0", "192.168.1.50:70000", "192.168.1.50:abc"] {
        let bad_ble = serde_json::json!({
            "enabled": true,
            "esphome_enabled": true,
            "esphome_proxies_text": bad_line
        })
        .to_string();
        let bad_resp = dispatch_luci_route(
            &hyper::Method::POST,
            "api/ble-gateway",
            "",
            false,
            peer,
            &hdrs,
            bad_ble.as_bytes(),
            18088,
            &cfg_rw,
            &cfg_path,
            &sup,
            &role,
            &store,
            &link_hub,
            &ble_stats,
            &ha_stats,
            &geek_state,
            &mesh_bus,
            &qr_store,
            &throttle,
            &stoks,
        )
        .await
        .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    }

    sup.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn lan09_csrf_enforced_even_with_valid_stok_on_loopback() {
    let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
    let tok = stoks.lock().await.issue();
    let loop_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444);

    let mut evil_hdrs = HeaderMap::new();
    evil_hdrs.insert(ORIGIN, hyper::header::HeaderValue::from_static("https://evil.example"));
    let res = deny_identity_write(loop_peer, &tok, &evil_hdrs, 18088, &stoks).await;
    assert_eq!(res.expect("must reject cross-origin even with valid stok").status(), StatusCode::FORBIDDEN);

    let mut same_hdrs = HeaderMap::new();
    same_hdrs.insert(ORIGIN, hyper::header::HeaderValue::from_static("http://127.0.0.1:18088"));
    assert!(deny_identity_write(loop_peer, &tok, &same_hdrs, 18088, &stoks).await.is_none());
}

#[tokio::test]
async fn pkg01_verified_ingress_allowed_and_spoofed_lan_rejected() {
    let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
    let mut ingress_hdrs = HeaderMap::new();
    ingress_hdrs.insert(
        "x-ingress-path",
        hyper::header::HeaderValue::from_static("/api/hassio_ingress/abcDEF_123-xyz"),
    );

    let sup_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 30, 32, 2)), 51000);
    let loop_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51001);
    let lan_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51002);

    // Verified Supervisor peer allowed; loopback without XIAOMIHUB_TRUST_LOOPBACK_INGRESS=1 rejected
    assert!(is_verified_ingress(sup_peer, &ingress_hdrs));
    assert!(deny_identity_write(sup_peer, "", &ingress_hdrs, 18088, &stoks).await.is_none());
    let trust_loop = std::env::var("XIAOMIHUB_TRUST_LOOPBACK_INGRESS").ok().as_deref() == Some("1");
    assert_eq!(is_verified_ingress(loop_peer, &ingress_hdrs), trust_loop);
    if !trust_loop {
        let mut loop_evil = ingress_hdrs.clone();
        loop_evil.insert(ORIGIN, hyper::header::HeaderValue::from_static("https://evil.example"));
        let denied_loop = deny_identity_write(loop_peer, "", &loop_evil, 18088, &stoks)
            .await
            .expect("loopback ingress bypass must be disabled by default");
        assert_eq!(denied_loop.status(), StatusCode::FORBIDDEN);
    }

    // Arbitrary LAN peer spoofing X-Ingress-Path must be rejected!
    assert!(!is_verified_ingress(lan_peer, &ingress_hdrs));
    let denied = deny_identity_write(lan_peer, "", &ingress_hdrs, 18088, &stoks)
        .await
        .expect("spoofed LAN ingress must be rejected");
    assert_eq!(denied.status(), StatusCode::OK);
    // Body carries code=401
    let body = http_body_util::BodyExt::collect(denied.into_body()).await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["code"], 401);

    // Traversal / malformed X-Ingress-Path rejected even from Supervisor IP
    let mut bad_hdrs = HeaderMap::new();
    bad_hdrs.insert(
        "x-ingress-path",
        hyper::header::HeaderValue::from_static("/api/hassio_ingress/../admin"),
    );
    assert!(!is_verified_ingress(sup_peer, &bad_hdrs));
}

#[tokio::test]
async fn wave2_rejects_bad_mqtt_prefix_socket_path_and_miot_ids() {
    let root = std::env::temp_dir().join(format!("xh_luci_w2_val_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::create_dir_all(&root);
    let cfg_path = root.join("config.toml");

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.save_atomic(&cfg_path).unwrap();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let ha_stats = HaMqttStats::new();
    let geek_state = GeekUiState::new(&root);
    let mesh_bus = MeshCommandBus::new();
    let qr_store = OfflineQrStore::new();
    let throttle = Arc::new(tokio::sync::Mutex::new(LoginThrottle::new()));
    let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
    let sup = Arc::new(Supervisor::new(CancellationToken::new()));
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    let hdrs = HeaderMap::new();

    // 1. HA bridge rejects wildcard/slash MQTT prefixes
    for body in [
        r#"{"enabled":false,"discovery_prefix":"ha/#"}"#,
        r#"{"enabled":false,"topic_prefix":"xh/+/bad"}"#,
        r#"{"enabled":false,"topic_prefix":"/leading"}"#,
    ] {
        let resp = dispatch_luci_route(
            &hyper::Method::POST, "api/ha-bridge", "", false, peer, &hdrs, body.as_bytes(),
            18088, &cfg_rw, &cfg_path, &sup, &role, &store, &link_hub, &ble_stats, &ha_stats,
            &geek_state, &mesh_bus, &qr_store, &throttle, &stoks,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body={body}");
    }

    // 2. handle_ha_mesh_cmd rejects out-of-range siid/piid/aiid instead of clamping
    for body in [
        r#"{"did":"mesh.1","siid":258,"piid":1,"value":true}"#,
        r#"{"did":"mesh.1","siid":0,"piid":1,"value":true}"#,
        r#"{"did":"mesh.1","siid":2,"piid":300,"value":true}"#,
        r#"{"did":"mesh.1","siid":2,"aiid":256}"#,
    ] {
        let resp = dispatch_luci_route(
            &hyper::Method::POST, "api/ha-mesh-cmd", "", false, peer, &hdrs, body.as_bytes(),
            18088, &cfg_rw, &cfg_path, &sup, &role, &store, &link_hub, &ble_stats, &ha_stats,
            &geek_state, &mesh_bus, &qr_store, &throttle, &stoks,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body={body}");
    }

    // 3. unihome-link rejects uncontained, relative, traversal, non-.sock, and >88-byte socket_path
    let valid_sock = root.join("link.sock").to_string_lossy().into_owned();
    assert!(self::part_2::valid_unix_socket_path("", &root));
    assert!(self::part_2::valid_unix_socket_path(&valid_sock, &root));
    assert!(self::part_2::valid_unix_socket_path("/tmp/xiaomihub/link.sock", &root));
    let long_sock = format!("/tmp/xiaomihub/{}.sock", "a".repeat(80));
    assert!(long_sock.len() > 88);
    for bad in [
        "/etc/evil.sock",
        "relative.sock",
        "/tmp/xiaomihub/../evil.sock",
        "/tmp/xiaomihub/not_a_socket",
        long_sock.as_str(),
    ] {
        assert!(!self::part_2::valid_unix_socket_path(bad, &root), "should reject {bad}");
        let body = serde_json::json!({"enabled": true, "socket_path": bad}).to_string();
        let resp = dispatch_luci_route(
            &hyper::Method::POST, "api/unihome-link", "", false, peer, &hdrs, body.as_bytes(),
            18088, &cfg_rw, &cfg_path, &sup, &role, &store, &link_hub, &ble_stats, &ha_stats,
            &geek_state, &mesh_bus, &qr_store, &throttle, &stoks,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "bad={bad}");
    }

    sup.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&root);
}
