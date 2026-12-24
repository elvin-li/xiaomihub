#![allow(unused_imports, dead_code)]
use super::*;
use crate::ble::BleStats;
use crate::bus::MipsBus;
use crate::certs::load_or_generate_central_certs;
use crate::config::{FeatureFlags, NativeConfig};
use crate::integrations::unihome_link::{
    encode_frame, try_decode_frame, LinkVal, UniHomeLinkHub, ERR_READONLY, ERR_UNREADABLE,
    FT_AUTH, FT_BYE, FT_DEVICES, FT_GET, FT_HELLO, FT_PING, FT_PONG, FT_PROPS, FT_READY,
    FT_RESULT, FT_SET, FT_SUB, FT_WELCOME, MAX_FRAME, PIID_TEMPERATURE, SENSOR_SIID,
};
use crate::integrations::{
    check_admin_auth, run_geek_ui, run_unihome_link, run_web_console, LoginThrottle,
};
use crate::mdns::PeerDiscoveryStore;
use crate::primary::automation::{load_graphs_from_dir, AutomationEngine};
use crate::primary::{collect_filesync_snapshot, run_primary_failover};
use crate::props::PropertyStore;
use crate::secondary::{
    run_secondary_hub, sync_filesync_psk, sync_filesync_psk_detailed,
    sync_filesync_psk_with_fault, FileSyncFault, FileSyncOutcome, HubRoleState, ROLE_PRIMARY,
    ROLE_SECONDARY,
};
use crate::store::{DeviceRecord, HubStore, TablePatch};
use crate::supervisor::{ModuleState, Supervisor};
use flate2::{write::DeflateEncoder, Compression};
use hyper::StatusCode;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn free_tcp_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

async fn wait_tcp_ready(port: u16) {
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn make_test_jsonz(id: &str) -> Vec<u8> {
    let raw = format!(
        r#"{{"id":"{id}","nodes":[{{"id":"1","type":"property","props":{{"did":"d1","siid":2,"piid":1}},"outputs":{{"output":["2.in"]}}}},{{"id":"2","type":"legacyRPC","props":{{"method":"{id}"}}}}]}}"#
    );
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw.as_bytes()).unwrap();
    let defl = enc.finish().unwrap();
    let mut wire = (raw.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&defl);
    wire
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xiaomihub_it_{tag}_{ts}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn http_exchange(port: u16, req_bytes: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req_bytes).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let code = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (code, body)
}

#[tokio::test]
async fn primary_secondary_mtls_sync2_and_filesync_roundtrip() {
    let root = temp_test_dir("p2s");
    let pri_data = root.join("pri_data");
    let sec_data = root.join("sec_data");
    let id_dir = root.join("identity");
    let _ = load_or_generate_central_certs(&pri_data, &id_dir, "1000000001", "123456789");

    let p_mqtt = free_tcp_port();
    let p_fs = free_tcp_port();

    let mut pri_cfg = NativeConfig::default();
    pri_cfg.identity.did = "123456789".into();
    pri_cfg.identity.uid = "1000000001".into();
    pri_cfg.identity.mac = "00:11:22:33:44:55".into();
    pri_cfg.identity.miot_key = "0123456789abcdef".into();
    pri_cfg.core.data_dir = pri_data.clone();
    pri_cfg.core.identity_dir = id_dir.clone();
    pri_cfg.ports.central_mqtt_tls = p_mqtt;
    pri_cfg.ports.filesync_tls_psk = p_fs;
    pri_cfg.features.primary_automation = false;

    let mut sec_cfg = NativeConfig::default();
    sec_cfg.identity.did = "987654321".into();
    sec_cfg.identity.uid = "1000000001".into();
    sec_cfg.identity.mac = "00:11:22:33:44:66".into();
    sec_cfg.identity.miot_key = "0123456789abcdef".into();
    sec_cfg.core.production_host = "127.0.0.1".into();
    sec_cfg.core.production_did = "123456789".into();
    sec_cfg.core.offline_floor = false;
    sec_cfg.core.data_dir = sec_data.clone();
    sec_cfg.core.identity_dir = id_dir.clone();
    sec_cfg.ports.central_mqtt_tls = p_mqtt;
    sec_cfg.ports.filesync_tls_psk = p_fs;

    let pri_store = Arc::new(HubStore::open(&pri_data).unwrap());
    pri_store.hot_set("config", "sync_k", "sync_v").unwrap();
    pri_store.hot_set("appMsg", "seed_k", "seed_v").unwrap();
    let pri_bus = Arc::new(MipsBus::new());
    let pri_role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let pri_tok = CancellationToken::new();

    let pri_task = {
        let c = Arc::new(RwLock::new(pri_cfg));
        let b = Arc::clone(&pri_bus);
        let s = Arc::clone(&pri_store);
        let r = Arc::clone(&pri_role);
        let t = pri_tok.clone();
        tokio::spawn(async move {
            let _ = run_primary_failover(c, b, s, r, t).await;
        })
    };

    tokio::time::sleep(Duration::from_millis(150)).await;

    let sec_store = Arc::new(HubStore::open(&sec_data).unwrap());
    let sec_bus = Arc::new(MipsBus::new());
    let sec_props = Arc::new(PropertyStore::new(sec_data.join("persist.json"), &[]));
    let sec_role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let peers = PeerDiscoveryStore::new();
    let sec_tok = CancellationToken::new();

    let sec_task = {
        let c = Arc::new(RwLock::new(sec_cfg));
        let b = Arc::clone(&sec_bus);
        let p = Arc::clone(&sec_props);
        let s = Arc::clone(&sec_store);
        let r = Arc::clone(&sec_role);
        let t = sec_tok.clone();
        tokio::spawn(async move {
            let _ = run_secondary_hub(c, b, p, s, r, peers, t).await;
        })
    };

    let mut connected = false;
    for _ in 0..30 {
        if sec_role.connected_to_primary.load(std::sync::atomic::Ordering::Relaxed)
            && sec_store.hot_get("appMsg", "seed_k").unwrap().as_deref() == Some("seed_v")
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "secondary did not sync initial MIPS sync2 snapshot");

    let resp = pri_bus
        .call_rpc(
            "local/hotDataSync/commit",
            br#"{"clear":false,"data":{"appMsg":{"change":{"k1":"v1"}}}}"#.to_vec(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("ok"));

    let mut synced = false;
    for _ in 0..30 {
        if sec_store.hot_get("appMsg", "k1").unwrap().as_deref() == Some("v1") {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced, "secondary did not receive hotDataSync sync2 delta over mTLS");

    let mut patch_map = BTreeMap::new();
    let dels = TablePatch {
        delete: Some(vec!["seed_k".into()]),
        ..Default::default()
    };
    patch_map.insert("appMsg".to_string(), dels);
    sec_store.hot_apply_sync2(false, &patch_map).unwrap();
    assert!(sec_store.hot_get("appMsg", "seed_k").unwrap().is_none());

    // Wait briefly for startup fileSync if still in flight, then verify idempotent 0-change repeat + fresh delta.
    for _ in 0..20 {
        if sec_store.hot_get("config", "sync_k").unwrap().as_deref() == Some("sync_v") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let chg_before = sec_store.hot_total_changes();
    let fs_noop = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(fs_noop, 0);
    assert_eq!(sec_store.hot_total_changes() - chg_before, 0);
    assert_eq!(sec_store.hot_get("config", "sync_k").unwrap().as_deref(), Some("sync_v"));

    pri_store.hot_set("config", "fs_only_k", "fs_only_v").unwrap();
    let fs_cnt = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(fs_cnt, 1);
    assert_eq!(sec_store.hot_get("config", "fs_only_k").unwrap().as_deref(), Some("fs_only_v"));
    let chg_after = sec_store.hot_total_changes();
    let fs_noop2 = sync_filesync_psk("127.0.0.1", p_fs, "DID=test", b"0123456789abcdef", &sec_store)
        .await
        .unwrap();
    assert_eq!(fs_noop2, 0);
    assert_eq!(sec_store.hot_total_changes() - chg_after, 0);

    sec_tok.cancel();
    pri_tok.cancel();
    let _ = sec_task.await;
    let _ = pri_task.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn web_console_status_hot_toggle_and_auth_guard() {
    let root = temp_test_dir("web");
    let cfg_path = root.join("config.toml");
    let http_port = free_tcp_port();
    let geek_port = free_tcp_port();

    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.join("data");
    cfg.core.identity_dir = root.join("identity");
    cfg.identity.admin_password = "TestStrongPassword!42".into();
    cfg.ports.luci_http = http_port;
    cfg.ports.geek_ui = geek_port;
    cfg.features = FeatureFlags {
        geek_ui: true,
        web_console: true,
        ..FeatureFlags::minimal()
    };
    cfg.save_atomic(&cfg_path).unwrap();

    let cfg_rw = Arc::new(RwLock::new(cfg.clone()));
    let bus = Arc::new(MipsBus::new());
    let store = Arc::new(HubStore::open(&cfg.core.data_dir).unwrap());
    let role = Arc::new(HubRoleState::new(ROLE_SECONDARY));
    let link_hub = UniHomeLinkHub::new();
    let ble_stats = BleStats::new();
    let mesh_bus = crate::ble::mesh_proxy::MeshCommandBus::new();
    let ha_stats = crate::integrations::ha_mqtt::HaMqttStats::new();
    let geek_state = crate::integrations::geek_ui::GeekUiState::new(&cfg.core.data_dir);
    let qr_store = crate::integrations::offline_qr::OfflineQrStore::new();
    let root_tok = CancellationToken::new();
    let sup = Arc::new(Supervisor::new(root_tok.clone()));

    {
        let c = Arc::clone(&cfg_rw);
        let b = Arc::clone(&bus);
        let st = Arc::clone(&store);
        let r = Arc::clone(&role);
        let lh = Arc::clone(&link_hub);
        let mb = Arc::clone(&mesh_bus);
        let gs = Arc::clone(&geek_state);
        sup.register("geek_ui", |f| f.geek_ui, move |t| {
            run_geek_ui(
                Arc::clone(&c),
                Arc::clone(&b),
                Arc::clone(&st),
                Arc::clone(&r),
                Arc::clone(&lh),
                Arc::clone(&mb),
                Arc::clone(&gs),
                t,
            )
        })
        .await;
    }
    {
        let c = Arc::clone(&cfg_rw);
        let cp = cfg_path.clone();
        let s = Arc::clone(&sup);
        let b = Arc::clone(&bus);
        let r = Arc::clone(&role);
        let st = Arc::clone(&store);
        let lh = Arc::clone(&link_hub);
        let bs = Arc::clone(&ble_stats);
        let hs = Arc::clone(&ha_stats);
        let gs = Arc::clone(&geek_state);
        let mb = Arc::clone(&mesh_bus);
        let qr = Arc::clone(&qr_store);
        sup.register("web_console", |f| f.web_console, move |t| {
            run_web_console(
                Arc::clone(&c),
                cp.clone(),
                Arc::clone(&s),
                Arc::clone(&b),
                Arc::clone(&r),
                Arc::clone(&st),
                Arc::clone(&lh),
                Arc::clone(&bs),
                Arc::clone(&hs),
                Arc::clone(&gs),
                Arc::clone(&mb),
                Arc::clone(&qr),
                t,
            )
        })
        .await;
    }
    sup.reconcile(&cfg.features).await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (c1, b1) = http_exchange(
        http_port,
        b"GET /identity HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(c1, 200);
    assert!(b1.contains("Xiaomi Hub \u{7ba1}\u{7406}"));

    // Pre-gzipped /identity when Accept-Encoding: gzip is sent, and Limited 413 on oversized POST
    {
        let mut s = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
        s.write_all(b"GET /identity HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut gz_raw = Vec::new();
        s.read_to_end(&mut gz_raw).await.unwrap();
        let split = gz_raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr_txt = String::from_utf8_lossy(&gz_raw[..split]).to_ascii_lowercase();
        assert!(hdr_txt.contains("content-encoding: gzip"));
        let mut dec = flate2::read::GzDecoder::new(&gz_raw[split + 4..]);
        let mut html = String::new();
        std::io::Read::read_to_string(&mut dec, &mut html).unwrap();
        assert!(html.contains("Xiaomi Hub \u{7ba1}\u{7406}"));

        let too_big = "x".repeat(300 * 1024);
        let big_req = format!(
            "POST /api/features HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            too_big.len(),
            too_big
        );
        let (c_big, _) = http_exchange(http_port, big_req.as_bytes()).await;
        assert_eq!(c_big, 413);
    }

    let (chome, bhome) = http_exchange(
        http_port,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(chome, 200);
    assert!(bhome.contains("/identity"));

    let (cb, bb) = http_exchange(
        http_port,
        b"GET /api/bootstrap HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(cb, 200);
    let boot_json: serde_json::Value = serde_json::from_str(&bb).unwrap();
    assert!(boot_json["identity"].is_object());
    assert!(boot_json["ble"].is_object());
    assert!(boot_json["ha"].is_object());
    assert!(boot_json["link"].is_object());
    assert!(boot_json["offline"].is_object());
    assert!(boot_json["hub_lan"].is_object());

    // Test Xiaoqiang LuCI SHA-256 login -> ;stok=... session + endpoints
    let nonce = "0_1700000000_123456";
    let admin_pw = cfg.identity.admin_password.clone();
    let inner = hex::encode(crate::crypto::sha256_bytes(
        format!("{}{}", admin_pw, crate::integrations::luci_api::XQ_KEY).as_bytes(),
    ));
    let pw_hash = hex::encode(crate::crypto::sha256_bytes(
        format!("{nonce}{inner}").as_bytes(),
    ));
    let bad_login = serde_json::json!({"username":"admin","nonce":nonce,"password":"bad"}).to_string();
    let bad_req = format!(
        "POST /cgi-bin/luci/api/xqsystem/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bad_login.len(),
        bad_login
    );
    let (cl_bad, bl_bad) = http_exchange(http_port, bad_req.as_bytes()).await;
    assert_eq!(cl_bad, 200);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&bl_bad).unwrap()["code"], 401);

    let ok_login = serde_json::json!({"username":"admin","nonce":nonce,"password":pw_hash}).to_string();
    let ok_req = format!(
        "POST /cgi-bin/luci/api/xqsystem/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ok_login.len(),
        ok_login
    );
    let (cl_ok, bl_ok) = http_exchange(http_port, ok_req.as_bytes()).await;
    assert_eq!(cl_ok, 200);
    let tok = serde_json::from_str::<serde_json::Value>(&bl_ok).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!tok.is_empty());

    let ble_body = serde_json::json!({
        "enabled": true,
        "gateway_mode": "auto",
        "local_ble_enabled": false,
        "esphome_enabled": false,
        "esphome_proxies_text": "",
        "rssi_min": -90,
        "keepalive_s": 60,
        "offline_s": 3600,
        "mesh_enabled": false,
        "mesh_prov_enabled": false,
        "mesh_proxy_rssi_min": -85,
        "mesh_reconnect_s": 30,
        "mesh_proxy_filter": ""
    })
    .to_string();
    let ble_req = format!(
        "POST /;stok={}/api/ble-gateway HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        tok,
        ble_body.len(),
        ble_body
    );
    let (cble, bble) = http_exchange(http_port, ble_req.as_bytes()).await;
    assert_eq!(cble, 200);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&bble).unwrap()["rssi_min"], -90);
    assert!(root.join("data/local/ble-gateway.json").is_file());

    let mr_req = format!(
        "POST /;stok={}/api/mesh-reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        tok
    );
    let (cmr, _) = http_exchange(http_port, mr_req.as_bytes()).await;
    assert_eq!(cmr, 200);
    assert!(root.join("data/local/mesh_role.json").is_file());

    let (cg, bg) = http_exchange(
        geek_port,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(cg, 200);
    assert!(bg.contains("18088/identity"));

    // Verify live MIPS bus drop & count telemetry in GET /api/status
    let (_overflow_rx, overflow_drops) = bus.subscribe_tracked("test/status/overflow", 1);
    bus.publish("test/status/overflow", b"first".to_vec());
    bus.publish("test/status/overflow", b"second".to_vec());
    assert_eq!(overflow_drops.load(std::sync::atomic::Ordering::Relaxed), 1);

    let (c2, b2) = http_exchange(
        http_port,
        b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(c2, 200);
    let st_json: serde_json::Value = serde_json::from_str(&b2).unwrap();
    let mods = st_json["modules"].as_array().unwrap();
    assert!(mods.iter().any(|m| m["name"] == "geek_ui" && m["state"] == "running"));
    assert_eq!(st_json["bus"]["dropped_messages"].as_u64(), Some(1));
    assert!(st_json["bus"]["subscribers"].as_u64().unwrap_or(0) >= 1);
    assert!(st_json["bus"]["rpc_handlers"].as_u64().is_some());
    drop(_overflow_rx);

    let body = serde_json::to_string(&FeatureFlags::minimal()).unwrap();
    let req = format!(
        "POST /api/features HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (c3, _) = http_exchange(http_port, req.as_bytes()).await;
    assert_eq!(c3, 200);

    let snap = sup.snapshot();
    let geek_mod = snap.iter().find(|m| m.name == "geek_ui").unwrap();
    assert_eq!(geek_mod.state, ModuleState::Disabled);
    let reloaded = NativeConfig::load(&cfg_path).unwrap();
    assert!(!reloaded.features.geek_ui);

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)), 12345);
    let mut thr = LoginThrottle::new();
    assert!(check_admin_auth(loopback, "", "secret", &mut thr).is_ok());
    assert_eq!(check_admin_auth(remote, "secret", "", &mut thr), Err(StatusCode::UNAUTHORIZED));
    for _ in 0..4 {
        assert_eq!(check_admin_auth(remote, "wrong", "secret", &mut thr), Err(StatusCode::UNAUTHORIZED));
    }
    assert_eq!(
        check_admin_auth(remote, "secret", "secret", &mut thr),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    let mut fresh_thr = LoginThrottle::new();
    assert!(check_admin_auth(remote, "secret", "secret", &mut fresh_thr).is_ok());

    sup.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[path = "main_integration_tests/cases_1.rs"]
mod cases_1;
#[path = "main_integration_tests/cases_2.rs"]
mod cases_2;
