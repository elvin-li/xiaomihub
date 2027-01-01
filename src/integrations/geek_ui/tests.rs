use super::*;
use crate::http_client::send_http;
use crate::secondary::ROLE_SECONDARY;

#[tokio::test]
async fn geek_ui_passcode_cache_injection_and_websocket_roundtrip() {
    let root = std::env::temp_dir().join(format!("xh_geek_{}", std::process::id()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let mesh_bus = MeshCommandBus::new();
    let geek_state = GeekUiState::new(&root);
    let tok = CancellationToken::new();

    geek_state
        .cache_put("/index.html", "text/html; charset=utf-8", "\"e1\"", b"<html><body><h1>CachedGeek</h1></body></html>".to_vec())
        .await;
    assert_eq!(geek_state.cached_count.load(Ordering::Relaxed), 1);

    let h = tokio::spawn({
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let mb = Arc::clone(&mesh_bus);
        let gs = Arc::clone(&geek_state);
        let t = tok.clone();
        async move {
            let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Disabled auto-login -> /__xh_geek_passcode returns 403
    let r403 = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(r403.status, 403);

    // 2. Enable geek_auto_login -> 200 passcode + injected <script> in cached HTML
    atomic_write_bytes(
        &root.join("local/ble-gateway.json"),
        br#"{"geek_auto_login":true}"#,
        0o600,
    )
    .unwrap();
    let r200 = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(r200.status, 200);
    let pv: Value = serde_json::from_slice(&r200.body).unwrap();
    assert_eq!(pv["passcode"], geek_state.passcode());

    let rhtml = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(rhtml.status, 200);
    assert_eq!(rhtml.header("x-mijia-geek-version"), Some("2.0.0"));
    let txt = String::from_utf8_lossy(&rhtml.body);
    assert!(txt.contains("CachedGeek"));
    assert!(txt.contains("__xh_geek_passcode"));

    // 3. RFC 6455 /centrallinkws/ WebSocket handshake + list_devices exchange
    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ws_req = format!(
        "GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = ws.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("101 Switching Protocols"));

    // Send masked client text frame {"type":"list_devices"}
    let msg = br#"{"type":"list_devices"}"#;
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut cframe = vec![0x81, 0x80 | (msg.len() as u8)];
    cframe.extend_from_slice(&mask);
    for (i, b) in msg.iter().enumerate() {
        cframe.push(b ^ mask[i % 4]);
    }
    ws.write_all(&cframe).await.unwrap();
    let mut got_devs = false;
    for _ in 0..4 {
        if let Ok(Some((_, pl))) = ws_read_frame(&mut ws).await {
            if String::from_utf8_lossy(&pl).contains("devices") {
                got_devs = true;
                break;
            }
        }
    }
    assert!(got_devs);

    // 4. Secondary role serves notice HTML
    role.set(ROLE_SECONDARY);
    let rsec = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&rsec.body).contains("18088/identity"));

    tok.cancel();
    let _ = h.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn ws_frame_parser_rejects_oversized_and_survives_split_with_bus_events() {
    // 1. Oversized 64-bit length frame (> 1 MiB) must be rejected instead of clamped.
    let mut bad = BytesMut::from(&[0x81u8, 0x7F][..]);
    bad.extend_from_slice(&(2u64 * 1024 * 1024).to_be_bytes());
    assert!(try_parse_ws_frame(&mut bad).is_err());

    // 2. Fragmented Upgrade HTTP head + split WS frame interleaved with MipsBus broadcast
    let root = std::env::temp_dir().join(format!("xh_geek_ws_cs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    atomic_write_bytes(&root.join("local/ble-gateway.json"), br#"{"geek_auto_login":true}"#, 0o600).unwrap();

    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let mesh_bus = MeshCommandBus::new();
    let geek_state = GeekUiState::new(&root);
    // Seed cache with invalid header value Content-Type to verify no panic on HeaderValue::from_str.
    geek_state.cache_put("/bad.js", "bad\r\nctype", "\"e2\"", b"console.log(1);".to_vec()).await;

    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let mb = Arc::clone(&mesh_bus);
        let gs = Arc::clone(&geek_state);
        let t = tok.clone();
        async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let r_bad_hdr = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/bad.js"),
        ..Default::default()
    }).await.unwrap();
    assert_eq!(r_bad_hdr.status, 200);
    assert_eq!(r_bad_hdr.header("content-type"), Some("application/javascript; charset=utf-8"));

    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ws.write_all(format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n").as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    ws.write_all(b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    let mut hdr_bytes = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_bytes.ends_with(b"\r\n\r\n") {
        let n = ws.read(&mut b).await.unwrap();
        assert!(n > 0, "unexpected EOF reading WS 101 headers");
        hdr_bytes.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr_bytes).contains("101 Switching Protocols"));
    // Drain welcome frame
    let _ = ws_read_frame(&mut ws).await.unwrap().unwrap();

    // Send first half of a masked WS frame, trigger bus event while server select! wakes, then send second half.
    let msg = br#"{"type":"list_devices"}"#;
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let mut cframe = vec![0x81, 0x80 | (msg.len() as u8)];
    cframe.extend_from_slice(&mask);
    for (i, b) in msg.iter().enumerate() {
        cframe.push(b ^ mask[i % 4]);
    }
    let mid = cframe.len() / 2;
    ws.write_all(&cframe[..mid]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    bus.publish("local/appMsg/notify/iot/d1", br#"{"did":"d1"}"#.to_vec());
    tokio::time::sleep(Duration::from_millis(20)).await;
    ws.write_all(&cframe[mid..]).await.unwrap();

    let mut saw_event = false;
    let mut saw_devs = false;
    for _ in 0..6 {
        if let Ok(Some((_, pl))) = tokio::time::timeout(Duration::from_secs(2), ws_read_frame(&mut ws)).await.unwrap() {
            let s = String::from_utf8_lossy(&pl);
            if s.contains("\"event\"") { saw_event = true; }
            if s.contains("\"devices\"") { saw_devs = true; }
            if saw_event && saw_devs { break; }
        }
    }
    assert!(saw_event && saw_devs, "split WS frame corrupted after bus wakeup: event={saw_event} devs={saw_devs}");

    tok.cancel();
    let _ = h.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn ws_requires_auth_before_bus_subscription_and_locks_out_brute_force() {
    let root = std::env::temp_dir().join(format!("xh_geek_ws_lock_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let mesh_bus = MeshCommandBus::new();
    let geek_state = GeekUiState::new(&root);
    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let mb = Arc::clone(&mesh_bus);
        let gs = Arc::clone(&geek_state);
        let t = tok.clone();
        async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ws.write_all(format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let mut hdr_bytes = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_bytes.ends_with(b"\r\n\r\n") {
        let n = ws.read(&mut b).await.unwrap();
        assert!(n > 0, "unexpected EOF reading WS 101 headers");
        hdr_bytes.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr_bytes).contains("101 Switching Protocols"));
    let _ = ws_read_frame(&mut ws).await.unwrap().unwrap(); // welcome

    // Before auth, WS must NOT have subscribed to local/appMsg/#
    assert!(!bus.has_subscribers("local/appMsg/notify/iot/d1"));

    let send_masked = |ws_msg: &[u8]| {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut f = vec![0x81, 0x80 | (ws_msg.len() as u8)];
        f.extend_from_slice(&mask);
        for (i, b) in ws_msg.iter().enumerate() {
            f.push(b ^ mask[i % 4]);
        }
        f
    };

    for _ in 0..5 {
        ws.write_all(&send_masked(br#"{"type":"auth","passcode":"000000"}"#)).await.unwrap();
        let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&pl).contains("401"));
    }
    // 6th attempt even with real passcode is locked out (429)
    let real = format!(r#"{{"type":"auth","passcode":"{}"}}"#, geek_state.passcode());
    ws.write_all(&send_masked(real.as_bytes())).await.unwrap();
    let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&pl).contains("429"));

    tok.cancel();
    let _ = h.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn geek_passcode_blocks_cross_origin_and_uses_single_use_handoff() {
    let root = std::env::temp_dir().join(format!("xh_geek_lan05_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    atomic_write_bytes(&root.join("local/ble-gateway.json"), br#"{"geek_auto_login":true}"#, 0o600).unwrap();

    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let link_hub = UniHomeLinkHub::new();
    let mesh_bus = MeshCommandBus::new();
    let geek_state = GeekUiState::new(&root);

    // Single-use handoff token verification
    let htok = geek_state.issue_handoff();
    assert!(geek_state.consume_handoff(&htok));
    assert!(!geek_state.consume_handoff(&htok), "handoff token must be single-use");

    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let s = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let mb = Arc::clone(&mesh_bus);
        let gs = Arc::clone(&geek_state);
        let t = tok.clone();
        async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Cross-origin request to /__xh_geek_passcode must be rejected with 403
    let r_cross = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
        headers: vec![("Origin".into(), "https://evil.example".into())],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(r_cross.status, 403);

    // Same-origin header with single-use handoff works once
    let htok2 = geek_state.issue_handoff();
    let r_ok = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
        headers: vec![("X-XH-Geek-Handoff".into(), htok2.clone())],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(r_ok.status, 200);
    // Same-origin check passes for matching Host
    let mut hdrs = hyper::HeaderMap::new();
    hdrs.insert(hyper::header::HOST, HeaderValue::from_str(&format!("192.168.1.10:{port}")).unwrap());
    hdrs.insert(hyper::header::ORIGIN, HeaderValue::from_str(&format!("http://192.168.1.10:{port}")).unwrap());
    assert!(geek_same_origin_ok(&hdrs, port));
    hdrs.insert(hyper::header::ORIGIN, HeaderValue::from_static("https://evil.example"));
    assert!(!geek_same_origin_ok(&hdrs, port));

    tok.cancel();
    let _ = h.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wave2_sanitize_asset_path_blocks_encoded_traversal_and_bad_ext() {
    assert_eq!(sanitize_asset_path("/"), Some("/index.html".into()));
    assert_eq!(sanitize_asset_path("/assets/app-123.js?v=1"), Some("/assets/app-123.js".into()));
    assert_eq!(sanitize_asset_path("/fonts/ui.woff2"), Some("/fonts/ui.woff2".into()));
    assert_eq!(sanitize_asset_path("/%2e%2e/secret.json"), None);
    assert_eq!(sanitize_asset_path("/assets/%2f../a.js"), None);
    assert_eq!(sanitize_asset_path("/assets/a%5cb.js"), None);
    assert_eq!(sanitize_asset_path("/assets/%252e%252e/a.js"), None);
    assert_eq!(sanitize_asset_path("/assets//a.js"), None);
    assert_eq!(sanitize_asset_path("/assets/./a.js"), None);
    assert_eq!(sanitize_asset_path("/assets/a\\b.js"), None);
    assert_eq!(sanitize_asset_path("/assets/bad%zz.js"), None);
    assert_eq!(sanitize_asset_path("/assets/shell.php"), None);
    assert_eq!(sanitize_asset_path("/assets/noext"), None);
}

#[test]
fn wave2_ws_upgrade_path_and_duplicate_headers_rejected() {
    let ok_head = b"GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:18086\r\nUpgrade: websocket\r\n\r\n";
    assert!(is_ws_upgrade_head(ok_head));
    let ok_no_slash = b"GET /centrallinkws?handoff=abc HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    assert!(is_ws_upgrade_head(ok_no_slash));
    let wrong_path = b"GET /other HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    assert!(!is_ws_upgrade_head(wrong_path));
    let prefix_spoof = b"GET /centrallinkws-evil/ HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    assert!(!is_ws_upgrade_head(prefix_spoof));
    let trav = b"GET /centrallinkws/%2e%2e/x HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    assert!(!is_ws_upgrade_head(trav));

    let dup_origin = "Host: 127.0.0.1:18086\r\nOrigin: https://evil.example\r\nOrigin: http://127.0.0.1:18086";
    assert!(parse_ws_headers(dup_origin.lines()).is_err());
    let dup_host = "Host: 127.0.0.1:18086\r\nHost: evil.example";
    assert!(parse_ws_headers(dup_host.lines()).is_err());
    let dup_ref = "Referer: https://evil.example/\r\nReferer: http://127.0.0.1:18086/";
    assert!(parse_ws_headers(dup_ref.lines()).is_err());
    let valid = "Host: 127.0.0.1:18086\r\nOrigin: http://127.0.0.1:18086\r\nSec-WebSocket-Key: abc==";
    assert!(parse_ws_headers(valid.lines()).is_ok());

    let tmp_file = std::env::temp_dir().join(format!("xh_ws_notsock_{}", std::process::id()));
    let _ = std::fs::write(&tmp_file, b"nope");
    assert!(!is_trusted_ws_unix_socket(&tmp_file));
    let _ = std::fs::remove_file(&tmp_file);
}

#[tokio::test]
async fn wave2_ws_blocks_secondary_auth_and_out_of_range_set_property() {
    let root = std::env::temp_dir().join(format!("xh_geek_w2_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let link_hub = UniHomeLinkHub::new();
    let mesh_bus = MeshCommandBus::new();
    let (mtx, mut mrx) = tokio::sync::mpsc::channel(4);
    mesh_bus.attach(Some(mtx));
    let geek_state = GeekUiState::new(&root);
    let code = geek_state.passcode();

    let tok = CancellationToken::new();
    let h = tokio::spawn({
        let (c, b, s, r, lh, mb, gs, t) = (
            Arc::clone(&cfg_rw), Arc::clone(&bus), Arc::clone(&store), Arc::clone(&role),
            Arc::clone(&link_hub), Arc::clone(&mesh_bus), Arc::clone(&geek_state), tok.clone(),
        );
        async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let send_masked = |ws_msg: &[u8]| {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut f = vec![0x81, 0x80 | (ws_msg.len() as u8)];
        f.extend_from_slice(&mask);
        for (i, b) in ws_msg.iter().enumerate() {
            f.push(b ^ mask[i % 4]);
        }
        f
    };

    // 1. Secondary mode must reject auth even with valid passcode
    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ws.write_all(format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let mut hdr_bytes = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_bytes.ends_with(b"\r\n\r\n") {
        let n = ws.read(&mut b).await.unwrap();
        assert!(n > 0, "unexpected EOF reading WS 101 headers");
        hdr_bytes.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr_bytes).contains("101 Switching Protocols"));
    let _ = ws_read_frame(&mut ws).await.unwrap().unwrap(); // welcome
    let auth_msg = format!(r#"{{"type":"auth","passcode":"{code}"}}"#);
    ws.write_all(&send_masked(auth_msg.as_bytes())).await.unwrap();
    let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&pl).contains("403"));
    assert!(!bus.has_subscribers("local/appMsg/notify/iot/d1"));

    // 2. Non-centrallinkws upgrade path is NOT upgraded (no 101)
    let mut tmp = [0u8; 512];
    let mut bad_ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    bad_ws.write_all(format!("GET /not-ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let n = bad_ws.read(&mut tmp).await.unwrap();
    assert!(!String::from_utf8_lossy(&tmp[..n]).contains("101 Switching Protocols"));

    // 3. Switch to Primary, auth, reject empty did and out-of-range siid/piid without dispatching
    role.set(ROLE_PRIMARY);
    ws.write_all(&send_masked(auth_msg.as_bytes())).await.unwrap();
    let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&pl).contains("\"code\":0"));
    for bad in [
        r#"{"type":"set_property","did":"","siid":2,"piid":1,"value":true}"#,
        r#"{"type":"set_property","did":"mesh.1","siid":258,"piid":1,"value":true}"#,
        r#"{"type":"set_property","did":"mesh.1","siid":2,"piid":257,"value":true}"#,
        r#"{"type":"set_property","did":"mesh.1","siid":0,"piid":1,"value":true}"#,
    ] {
        ws.write_all(&send_masked(bad.as_bytes())).await.unwrap();
        let (_, rpl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&rpl).contains("-4001"));
    }
    assert!(mrx.try_recv().is_err());

    tok.cancel();
    let _ = h.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn extract_query_param_strips_fragment_and_handles_missing() {
    assert_eq!(
        extract_query_param("a=1&xh_handoff=tok123#section2", "xh_handoff"),
        Some("tok123")
    );
    assert_eq!(extract_query_param("xh_handoff=#frag", "xh_handoff"), None);
    assert_eq!(extract_query_param("other=1#xh_handoff=bad", "xh_handoff"), None);
}

#[test]
fn handoff_always_injects_one_shot_consumer_even_when_auto_login_is_off() {
    assert!(!should_inject_auto_login(false, ""));
    assert!(should_inject_auto_login(true, ""));
    assert!(should_inject_auto_login(false, "xh_handoff=secret"));
    assert!(!should_inject_auto_login(false, "xh_handoff=#fragment"));

    // Early token stripper must appear inside <head> BEFORE any subresource tag.
    let html = b"<!DOCTYPE html><html><head><link rel=\"stylesheet\" href=\"/app.css\"><script src=\"/app.js\"></script></head><body><h1>Hi</h1></body></html>";
    let injected = String::from_utf8(inject_auto_login(html)).unwrap();
    let strip_pos = injected.find("history.replaceState").expect("missing early replaceState");
    let link_pos = injected.find("/app.css").expect("missing subresource link");
    assert!(
        strip_pos < link_pos,
        "xh_handoff stripper must run before <head> subresources"
    );
}

#[tokio::test]
async fn handoff_http_get_injects_consumer_and_no_referrer_when_auto_login_disabled() {
    let (root, port, tok, task) = start_ws_test_server("handoff_off").await;
    // Explicitly disable persistent geek_auto_login.
    atomic_write_bytes(
        &root.join("local/ble-gateway.json"),
        br#"{"geek_auto_login":false}"#,
        0o600,
    )
    .unwrap();

    let resp = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/?xh_handoff=deadbeef"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    let body = String::from_utf8_lossy(&resp.body);
    assert!(body.contains("__xh_geek_passcode"), "handoff consumer must be injected");
    assert!(body.contains("__xhGeekHandoff"), "early head handoff stripper must be injected");

    let plain = send_http(HttpRequest {
        url: &format!("http://127.0.0.1:{port}/"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(plain.status, 200);
    assert_eq!(plain.header("referrer-policy"), None);
    assert!(!String::from_utf8_lossy(&plain.body).contains("__xh_geek_passcode"));

    tok.cancel();
    let _ = task.await;
    let _ = std::fs::remove_dir_all(&root);
}

async fn start_ws_test_server(tag: &str) -> (std::path::PathBuf, u16, CancellationToken, tokio::task::JoinHandle<()>) {
    let root = std::env::temp_dir().join(format!("xh_geek_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.core.offline_floor = true;
    cfg.ports.geek_ui = port;
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&root).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let geek_state = GeekUiState::new(&root);
    let tok = CancellationToken::new();
    let task = tokio::spawn({
        let (t, lh, mb) = (tok.clone(), UniHomeLinkHub::new(), MeshCommandBus::new());
        async move {
            let _ = run_geek_ui_server(cfg_rw, bus, store, role, lh, mb, geek_state, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    (root, port, tok, task)
}

async fn ws_upgrade(port: u16, origin: Option<&str>) -> TcpStream {
    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let origin_hdr = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
    ws.write_all(
        format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{origin_hdr}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        assert!(ws.read(&mut b).await.unwrap() > 0, "unexpected EOF reading WS 101 headers");
        hdr.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
    ws
}

#[tokio::test]
async fn ws_without_origin_gets_welcome_immediately() {
    let (root, port, tok, task) = start_ws_test_server("welcome_fast").await;
    let mut ws = ws_upgrade(port, None).await;
    let started = tokio::time::Instant::now();
    let (op, pl) = tokio::time::timeout(Duration::from_millis(600), ws_read_frame(&mut ws))
        .await
        .expect("welcome must arrive without the central-link sniff delay")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_millis(600));
    assert_eq!(op, 0x1);
    assert_eq!(serde_json::from_slice::<Value>(&pl).unwrap()["type"], "welcome");
    tok.cancel();
    let _ = task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn ws_with_origin_and_protocol_list_never_receives_text_frame() {
    let (root, port, tok, task) = start_ws_test_server("official_no_text").await;
    let mut ws = ws_upgrade(port, Some(&format!("http://127.0.0.1:{port}"))).await;
    // Binary PROTOCOL_LIST (type 1) with a JSON list of protocols, masked client frame.
    let mut msg = vec![central_link::T_PROTOCOL_LIST];
    msg.extend_from_slice(br#"["passcode"]"#);
    let mask = [0x5au8, 0xa5, 0x3c, 0xc3];
    let mut frame = vec![0x82, 0x80 | msg.len() as u8];
    frame.extend_from_slice(&mask);
    frame.extend(msg.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    ws.write_all(&frame).await.unwrap();
    // The very first frame the server sends must be binary SELECTED_PROTOCOL, never text.
    let (op, pl) = tokio::time::timeout(Duration::from_secs(5), ws_read_frame(&mut ws)).await.unwrap().unwrap().unwrap();
    assert_eq!(op, 0x2, "official client throws on text frames");
    assert_eq!(pl.first(), Some(&central_link::T_SELECTED_PROTOCOL));
    tok.cancel();
    let _ = task.await;
    let _ = std::fs::remove_dir_all(&root);
}
