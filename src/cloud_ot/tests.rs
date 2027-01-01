use super::*;

#[test]
fn ots_frame_and_login_sign_roundtrip() {
    let frame = encode_ots_frame(42, OTS_MSG_LOGIN, br#"{"code":1}"#).unwrap();
    let (seq, ty, pl, used) = decode_ots_frame(&frame).unwrap().unwrap();
    assert_eq!(seq, 42);
    assert_eq!(ty, OTS_MSG_LOGIN);
    assert_eq!(pl, br#"{"code":1}"#);
    assert_eq!(used, frame.len());

    let sign = compute_ots_login_sign(b"0123456789abcdef", "dev_rand_32", "cloud_rand_32");
    assert!(!sign.is_empty());
    assert_eq!(resolve_ot_host("cn"), "ots.io.mi.com");
    assert_eq!(resolve_ot_host("de"), "de.ots.io.mi.com");

    let psk_login = encode_ots_psk_login("xiaomi.router.rd08");
    assert_eq!(psk_login.len(), 19);
    assert_eq!(psk_login[0], 18);
    assert_eq!(&psk_login[1..], b"xiaomi.router.rd08");

    let truncated = encode_ots_psk_login("123456789012345678901234567890");
    assert_eq!(truncated.len(), 24);
    assert_eq!(truncated[0], 23);
    assert_eq!(&truncated[1..], b"12345678901234567890123");
}

#[test]
fn miio_udp_0x2131_roundtrip() {
    let tok = *b"0123456789abcdef";
    let payload = br#"{"id":7,"method":"miIO.info","params":{}}"#;
    let wire = encode_miio_udp_packet(200000002, 1700000000, &tok, payload).unwrap();
    let (did, stamp, pt) = decode_miio_udp_packet(&wire, &tok).unwrap();
    assert_eq!(did, 200000002);
    assert_eq!(stamp, 1700000000);
    assert_eq!(pt.unwrap(), payload);
    assert_eq!(resolve_otu_host("cn"), "ot.io.mi.com");
    assert_eq!(resolve_otu_host("de"), "de.ot.io.mi.com");
}

#[tokio::test]
async fn cloud_otu_udp_8053_fallback_roundtrip() {
    let tok = *b"0123456789abcdef";
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = srv.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 32);
        let mut hello_ack = [0u8; 32];
        hello_ack[..2].copy_from_slice(&0x2131u16.to_be_bytes());
        hello_ack[2..4].copy_from_slice(&32u16.to_be_bytes());
        hello_ack[8..12].copy_from_slice(&200000002u32.to_be_bytes());
        hello_ack[12..16].copy_from_slice(&1700000100u32.to_be_bytes());
        srv.send_to(&hello_ack, peer).await.unwrap();

        // Receive _otc.info packet
        let (n2, _) = srv.recv_from(&mut buf).await.unwrap();
        let (_, _, pt) = decode_miio_udp_packet(&buf[..n2], &tok).unwrap();
        let req: Value = serde_json::from_slice(&pt.unwrap()).unwrap();
        assert_eq!(req["method"], "_otc.info");

        // Send downstream RPC local.status and wait for reply
        let rpc = encode_miio_udp_packet(
            200000002,
            1700000105,
            &tok,
            br#"{"id":99,"method":"local.status","params":[]}"#,
        )
        .unwrap();
        srv.send_to(&rpc, peer).await.unwrap();

        let (n3, _) = srv.recv_from(&mut buf).await.unwrap();
        let (_, _, ack_pt) = decode_miio_udp_packet(&buf[..n3], &tok).unwrap();
        let ack: Value = serde_json::from_slice(&ack_pt.unwrap()).unwrap();
        assert_eq!(ack["id"], 99);
        assert!(ack["result"][0]["did"].is_string());
    });

    let bus = Arc::new(MipsBus::new());
    let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
    let (_tx, mut rx) = tokio::sync::mpsc::channel(4);
    let cancel = CancellationToken::new();

    run_otu_session(
        addr,
        200000002,
        &tok,
        "xiaomi.router.rd08",
        "RD08",
        "00:11:22:33:44:55",
        "30313233343536373839616263646566",
        Ipv4Addr::new(127, 0, 0, 1),
        &bus,
        &role,
        &mut rx,
        Duration::from_millis(250),
        cancel,
    )
    .await
    .unwrap();

    srv_task.await.unwrap();
}

#[tokio::test]
async fn cloud_otu_unconfirmed_probe_does_not_mark_connected() {
    let tok = *b"0123456789abcdef";
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = srv.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (_, peer) = srv.recv_from(&mut buf).await.unwrap();
        let mut hello_ack = [0u8; 32];
        hello_ack[..2].copy_from_slice(&0x2131u16.to_be_bytes());
        hello_ack[2..4].copy_from_slice(&32u16.to_be_bytes());
        hello_ack[8..12].copy_from_slice(&200000002u32.to_be_bytes());
        hello_ack[12..16].copy_from_slice(&1700000100u32.to_be_bytes());
        srv.send_to(&hello_ack, peer).await.unwrap();
        // Intentionally ignore subsequent _otc.info request.
        let _ = srv.recv_from(&mut buf).await.unwrap();
    });

    let bus = Arc::new(MipsBus::new());
    let mut status_rx = bus.subscribe("local/ot/cloudStatus");
    let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
    let (_tx, mut rx) = tokio::sync::mpsc::channel(4);

    let res = run_otu_session(
        addr,
        200000002,
        &tok,
        "xiaomi.router.rd08",
        "RD08",
        "00:11:22:33:44:55",
        "30313233343536373839616263646566",
        Ipv4Addr::new(127, 0, 0, 1),
        &bus,
        &role,
        &mut rx,
        Duration::from_millis(180),
        CancellationToken::new(),
    )
    .await;
    assert!(res.is_err());
    assert!(!role.cloud_connected.load(Ordering::Relaxed));
    assert!(status_rx.try_recv().is_err());
    srv_task.await.unwrap();
}

#[test]
fn miio_rpc_response_handles_get_set_action_and_unknown_methods() {
    let ip = Ipv4Addr::new(192, 168, 1, 10);
    let get_req = json!({
        "id": 11,
        "method": "get_properties",
        "params": [
            { "did": "123456789", "siid": 2, "piid": 1 },
            { "siid": 5, "piid": 1 }
        ]
    });
    let get_resp = build_miio_rpc_response(&get_req, "get_properties", json!(1), 123456789, "xiaomi.router.rd08", "", "", "", ip, None, true);
    assert_eq!(get_resp["id"], 11);
    assert_eq!(get_resp["result"][0], json!({ "did": "123456789", "siid": 2, "piid": 1, "code": -4001 }));
    assert_eq!(get_resp["result"][1], json!({ "did": "123456789", "siid": 5, "piid": 1, "code": -4001 }));

    let set_req = json!({
        "id": 12,
        "method": "set_properties",
        "params": [{ "did": "123456789", "siid": 5, "piid": 1, "value": true }]
    });
    let set_resp = build_miio_rpc_response(&set_req, "set_properties", json!(1), 123456789, "xiaomi.router.rd08", "", "", "", ip, None, true);
    assert_eq!(set_resp["id"], 12);
    assert_eq!(set_resp["result"][0]["code"], -4001);

    let act_req = json!({
        "id": 13,
        "method": "action",
        "params": { "did": "123456789", "siid": 7, "aiid": 1, "in": [] }
    });
    let act_resp = build_miio_rpc_response(&act_req, "action", json!(1), 123456789, "xiaomi.router.rd08", "", "", "", ip, None, true);
    assert_eq!(act_resp["result"], json!({ "did": "123456789", "siid": 7, "aiid": 1, "code": -4001, "out": [] }));

    let info_req = json!({ "id": 14, "method": "miIO.info", "params": [] });
    let info_resp = build_miio_rpc_response(&info_req, "miIO.info", json!(1), 123456789, "xiaomi.router.rd08", "abc", "aa:bb", "RD08", ip, None, true);
    assert_eq!(info_resp["result"]["model"], "xiaomi.router.rd08");
    assert_eq!(info_resp["result"]["token"], "abc");
    assert_eq!(info_resp["result"]["netif"]["localIp"], "192.168.1.10");

    let unk_req = json!({ "id": 15, "method": "unknown.cmd", "params": [] });
    let unk_lan = build_miio_rpc_response(&unk_req, "unknown.cmd", json!(1), 123456789, "xiaomi.router.rd08", "", "", "", ip, None, true);
    assert_eq!(unk_lan["error"]["code"], -32601);
    let unk_ot = build_miio_rpc_response(&unk_req, "unknown.cmd", json!(1), 123456789, "xiaomi.router.rd08", "", "", "", ip, None, false);
    assert_eq!(unk_ot["result"], json!(["ok"]));
}

#[tokio::test]
async fn miio_lan_udp_replies_to_get_properties() {
    let tok = *b"0123456789abcdef";
    let tok_hex = "30313233343536373839616263646566".to_string();
    let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(serve_lan_miio_sock(
        srv_sock,
        123456789,
        tok,
        tok_hex,
        "xiaomi.router.rd08".into(),
        Ipv4Addr::new(192, 168, 1, 10),
        cancel.clone(),
    ));

    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req = serde_json::to_vec(&json!({
        "id": 42,
        "method": "get_properties",
        "params": [{ "did": "123456789", "siid": 2, "piid": 1 }]
    }))
    .unwrap();
    let pkt = encode_miio_udp_packet(123456789, unix_now_secs() as u32, &tok, &req).unwrap();
    cli.send_to(&pkt, srv_addr).await.unwrap();

    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (_, _, pt) = decode_miio_udp_packet(&buf[..n], &tok).unwrap();
    let resp: Value = serde_json::from_slice(&pt.unwrap()).unwrap();
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"][0]["did"], "123456789");
    assert_eq!(resp["result"][0]["code"], -4001);

    cancel.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn run_lan_miio_udp_fails_closed_on_empty_or_invalid_token() {
    for bad in ["", "   ", "not-a-valid-hex-token", "001122"] {
        let res = run_lan_miio_udp(
            0,
            "123456789".into(),
            bad.into(),
            "xiaomi.router.rd08".into(),
            Ipv4Addr::new(127, 0, 0, 1),
            CancellationToken::new(),
        )
        .await;
        assert!(res.is_err(), "expected fail-closed error for token={bad:?}");
    }
}

#[test]
fn replay_guard_wrap_safe_and_bounded() {
    let mut g = UdpReplayGuard::new(120, 4);
    assert!(g.check_and_record(100, 100, "id:1".into()));
    assert!(!g.check_and_record(100, 100, "id:1".into()), "duplicate must be rejected");
    assert!(g.check_and_record(u32::MAX - 5, 5, "id:wrap".into()), "wrap-around within window must pass");
    assert!(!g.check_and_record(100, 1000, "id:stale".into()), "stale packet must be rejected");
    assert!(!g.check_and_record(100u32 ^ 0x8000_0000, 100, "id:half".into()));
    // Eviction when exceeding cap
    assert!(g.check_and_record(101, 100, "id:2".into()));
    assert!(g.check_and_record(102, 100, "id:3".into()));
    assert!(g.check_and_record(103, 100, "id:4".into()));
    assert!(g.check_and_record(100, 100, "id:1".into()), "evicted entry may be recorded again");
}

#[tokio::test]
async fn lan_udp_rejects_stale_and_replayed_packets() {
    let tok = *b"0123456789abcdef";
    let tok_hex = "30313233343536373839616263646566".to_string();
    let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(serve_lan_miio_sock(
        srv_sock,
        123456789,
        tok,
        tok_hex,
        "xiaomi.router.rd08".into(),
        Ipv4Addr::new(192, 168, 1, 10),
        cancel.clone(),
    ));

    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];
    let now = unix_now_secs() as u32;

    // 1. Stale packet (> 120s old) must receive NO reply.
    let req_stale = serde_json::to_vec(&json!({ "id": 1, "method": "miIO.info", "params": [] })).unwrap();
    let pkt_stale = encode_miio_udp_packet(123456789, now.wrapping_sub(600), &tok, &req_stale).unwrap();
    cli.send_to(&pkt_stale, srv_addr).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(120), cli.recv_from(&mut buf)).await.is_err());

    // 2. Fresh packet receives reply; exact replay receives NO reply.
    let req_ok = serde_json::to_vec(&json!({ "id": 2, "method": "miIO.info", "params": [] })).unwrap();
    let pkt_ok = encode_miio_udp_packet(123456789, now, &tok, &req_ok).unwrap();
    cli.send_to(&pkt_ok, srv_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(decode_miio_udp_packet(&buf[..n], &tok).is_ok());

    cli.send_to(&pkt_ok, srv_addr).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(120), cli.recv_from(&mut buf)).await.is_err());

    cancel.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn otu_rejects_stale_and_replayed_packets_without_confirming() {
    let tok = *b"0123456789abcdef";
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = srv.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (_, peer) = srv.recv_from(&mut buf).await.unwrap();
        let mut hello_ack = [0u8; 32];
        hello_ack[..2].copy_from_slice(&0x2131u16.to_be_bytes());
        hello_ack[2..4].copy_from_slice(&32u16.to_be_bytes());
        hello_ack[8..12].copy_from_slice(&200000002u32.to_be_bytes());
        hello_ack[12..16].copy_from_slice(&1700000100u32.to_be_bytes());
        srv.send_to(&hello_ack, peer).await.unwrap();

        let _ = srv.recv_from(&mut buf).await.unwrap();
        // Send stale RPC (stamp 500s behind base_stamp) — must NOT confirm or publish.
        let stale_rpc = encode_miio_udp_packet(
            200000002,
            1700000100u32 - 500,
            &tok,
            br#"{"id":7,"method":"local.status","params":[]}"#,
        )
        .unwrap();
        srv.send_to(&stale_rpc, peer).await.unwrap();
    });

    let bus = Arc::new(MipsBus::new());
    let mut rpc_down = bus.subscribe("local/ot/rpcDown/#");
    let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
    let (_tx, mut rx) = tokio::sync::mpsc::channel(4);

    let res = run_otu_session(
        addr,
        200000002,
        &tok,
        "xiaomi.router.rd08",
        "RD08",
        "00:11:22:33:44:55",
        "30313233343536373839616263646566",
        Ipv4Addr::new(127, 0, 0, 1),
        &bus,
        &role,
        &mut rx,
        Duration::from_millis(200),
        CancellationToken::new(),
    )
    .await;
    assert!(res.is_err());
    assert!(!role.cloud_connected.load(Ordering::Relaxed));
    assert!(rpc_down.try_recv().is_err());
    srv_task.await.unwrap();
}

#[tokio::test]
async fn bind_udp_for_peer_matches_family() {
    let v4_sock = bind_udp_for_peer("127.0.0.1:8053".parse().unwrap()).await.unwrap();
    assert!(v4_sock.local_addr().unwrap().is_ipv4());
    if let Ok(v6_sock) = bind_udp_for_peer("[::1]:8053".parse().unwrap()).await {
        assert!(v6_sock.local_addr().unwrap().is_ipv6());
    }
}

#[test]
fn rpc_drop_delta_tracks_and_resets_cleanly() {
    use std::sync::atomic::AtomicU64;

    let drops = AtomicU64::new(0);
    let mut last = 0u64;
    assert_eq!(take_rpc_drop_delta("ots_enter", &drops, &mut last, true), 0);

    drops.store(5, Ordering::Relaxed);
    assert_eq!(take_rpc_drop_delta("offline_standby_exit", &drops, &mut last, false), 5);
    assert_eq!(last, 5);
    // Subsequent active-session check must not re-report standby drops.
    assert_eq!(take_rpc_drop_delta("ots_enter", &drops, &mut last, true), 0);

    drops.fetch_add(3, Ordering::Relaxed);
    assert_eq!(take_rpc_drop_delta("ots_recv", &drops, &mut last, true), 3);
    assert_eq!(last, 8);
}

#[test]
fn jitter_ot_backoff_stays_within_20_percent_and_spreads_seeds() {
    let base = Duration::from_secs(10);
    let mut distinct = std::collections::HashSet::new();
    for seed in 0u64..16 {
        let d = jitter_ot_backoff(base, seed * 131);
        assert!(
            (8_000..=12_000).contains(&d.as_millis()),
            "unexpected jittered backoff: {:?}",
            d
        );
        distinct.insert(d.as_millis());
    }
    assert!(distinct.len() > 4, "expected jitter spread across seeds");
    assert_eq!(jitter_ot_backoff(Duration::ZERO, 42), Duration::ZERO);
}

#[tokio::test]
async fn otu_replies_reach_cloud_rpc_and_requests_reach_rpc_down() {
    let bus = crate::bus::MipsBus::new();
    let mut ack = bus.subscribe("local/ot/rpcAck");
    let mut down = bus.subscribe("local/ot/rpcDown/#");
    let reply = serde_json::json!({"id": 7, "result": {"ok": true}});
    assert_eq!(super::otu_route_rx(&bus, &reply, reply.to_string().as_bytes()), None);
    let req = serde_json::json!({"id": 8, "method": "miIO.info"});
    assert_eq!(super::otu_route_rx(&bus, &req, req.to_string().as_bytes()), Some("miIO.info"));
    assert!(ack.try_recv().is_ok(), "reply not forwarded to rpcAck");
    assert_eq!(&*down.try_recv().unwrap().topic, "local/ot/rpcDown/miIO.info");
}

#[tokio::test]
async fn ots_ignores_kplv_sync_and_rpc_before_login_ack() {
    use tokio::net::TcpListener;

    let psk = *b"0123456789abcdef";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (pre_checked_tx, pre_checked_rx) = tokio::sync::oneshot::channel::<()>();
    let (send_ack_tx, send_ack_rx) = tokio::sync::oneshot::channel::<()>();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let (mut sess, _id) = PskSession::accept(tcp, |_| Some(psk.to_vec())).await.unwrap();

        // Read initial client OTS_MSG_LOGIN frame.
        let mut rx_buf = Vec::new();
        loop {
            let chunk = sess.read_app_chunk(4096).await.unwrap();
            assert!(!chunk.is_empty());
            rx_buf.extend_from_slice(&chunk);
            if let Some((_, mtype, _, used)) = decode_ots_frame(&rx_buf).unwrap() {
                rx_buf.drain(..used);
                assert_eq!(mtype, OTS_MSG_LOGIN);
                break;
            }
        }

        // Send KPLV, SYNC, and RPC_UP BEFORE any login acknowledgement.
        let kplv = encode_ots_frame(1, OTS_MSG_KPLV, &[]).unwrap();
        let sync = encode_ots_frame(2, OTS_MSG_SYNC, &encode_ots_sync_payload(1_700_000_000_000)).unwrap();
        let pre_rpc = encode_ots_frame(
            3,
            OTS_MSG_RPC_UP,
            br#"{"id":77,"method":"local.status","params":[]}"#,
        )
        .unwrap();
        sess.write_all_app(&kplv).await.unwrap();
        sess.write_all_app(&sync).await.unwrap();
        sess.write_all_app(&pre_rpc).await.unwrap();

        // Client must NOT reply with RPC_ACK before login ack.
        let unexpected = tokio::time::timeout(Duration::from_millis(120), sess.read_app_chunk(4096)).await;
        assert!(unexpected.is_err(), "client must not respond to pre-login frames");
        let _ = pre_checked_tx.send(());

        // Now wait for test harness to assert state, then send explicit login ack ([0]).
        let _ = send_ack_rx.await;
        let login_ack = encode_ots_frame(4, OTS_MSG_LOGIN_ACK, &[0u8]).unwrap();
        sess.write_all_app(&login_ack).await.unwrap();

        // Client sends OTS_MSG_SYNC after login ack.
        let mut got_sync = false;
        while !got_sync {
            let chunk = tokio::time::timeout(Duration::from_secs(2), sess.read_app_chunk(4096))
                .await
                .unwrap()
                .unwrap();
            rx_buf.extend_from_slice(&chunk);
            while let Some((_, mtype, _, used)) = decode_ots_frame(&rx_buf).unwrap() {
                rx_buf.drain(..used);
                if mtype == OTS_MSG_SYNC {
                    got_sync = true;
                    break;
                }
            }
        }

        // Send post-login RPC and verify client responds with RPC_ACK.
        let post_rpc = encode_ots_frame(
            5,
            OTS_MSG_RPC_UP,
            br#"{"id":88,"method":"local.status","params":[]}"#,
        )
        .unwrap();
        sess.write_all_app(&post_rpc).await.unwrap();
        let mut got_ack = false;
        while !got_ack {
            let chunk = tokio::time::timeout(Duration::from_secs(2), sess.read_app_chunk(4096))
                .await
                .unwrap()
                .unwrap();
            rx_buf.extend_from_slice(&chunk);
            while let Some((_, mtype, pl, used)) = decode_ots_frame(&rx_buf).unwrap() {
                rx_buf.drain(..used);
                if mtype == OTS_MSG_RPC_ACK {
                    let v: Value = serde_json::from_slice(&pl).unwrap();
                    assert_eq!(v["id"], 88);
                    got_ack = true;
                    break;
                }
            }
        }
        let _ = sess.close().await;
    });

    let bus = Arc::new(MipsBus::new());
    let mut status_rx = bus.subscribe("local/ot/cloudStatus");
    let mut rpc_down = bus.subscribe("local/ot/rpcDown/#");
    let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
    let (_tx, mut up_rx) = tokio::sync::mpsc::channel(4);
    let drops = std::sync::atomic::AtomicU64::new(0);
    let cancel = CancellationToken::new();

    let bus_c = Arc::clone(&bus);
    let role_c = Arc::clone(&role);
    let cancel_c = cancel.clone();
    let cli_task = tokio::spawn(async move {
        let mut last_drops = 0u64;
        run_ots_session_port(
            "127.0.0.1",
            port,
            200000002,
            "DID=200000002",
            &psk,
            "xiaomi.router.rd08",
            "RD08",
            "00:11:22:33:44:55",
            "30313233343536373839616263646566",
            Ipv4Addr::new(127, 0, 0, 1),
            &bus_c,
            &role_c,
            &mut up_rx,
            &drops,
            &mut last_drops,
            cancel_c,
        )
        .await
    });

    pre_checked_rx.await.unwrap();
    assert!(!role.cloud_connected.load(Ordering::Relaxed), "pre-login frames must not mark cloud_connected");
    assert!(status_rx.try_recv().is_err(), "pre-login frames must not emit cloudStatus");
    assert!(rpc_down.try_recv().is_err(), "pre-login RPC must not be dispatched to bus");

    let _ = send_ack_tx.send(());
    let status_msg = tokio::time::timeout(Duration::from_secs(2), status_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&status_msg.payload).contains("cloud_connected"));
    assert!(role.cloud_connected.load(Ordering::Relaxed));

    let rpc_msg = tokio::time::timeout(Duration::from_secs(2), rpc_down.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&rpc_msg.payload).contains("\"id\":88"));

    srv_task.await.unwrap();
    let res = cli_task.await.unwrap().unwrap();
    assert!(res, "post-login session with RPC activity should be marked stable");
}
