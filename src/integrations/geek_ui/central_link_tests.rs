use super::central_link::*;
use super::ecjpake::test_client::EcjpakeClient;
use super::*;
use crate::primary::geek::clock::{Clock, SystemClock};
use crate::primary::geek::device::UnavailableDeviceIo;
use crate::primary::geek::engine::{Engine, EngineParts};
use crate::primary::geek::hotkv::HotKv;
use crate::primary::geek::logger::RuleLogger;
use crate::primary::geek::storage::Storage;
use crate::primary::geek::GeekEngine;
use crate::secondary::ROLE_SECONDARY;
use crate::store::DeviceRecord;

pub(super) struct Harness {
    pub(super) root: PathBuf,
    pub(super) port: u16,
    #[allow(dead_code)]
    pub(super) bus: Arc<MipsBus>,
    pub(super) store: Arc<HubStore>,
    pub(super) role: Arc<HubRoleState>,
    pub(super) geek: Arc<GeekUiState>,
    /// The engine serving this hub (`None` = geek engine off / not primary).
    pub(super) engine: Option<Arc<GeekEngine>>,
    tok: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

/// Hub with the geek engine running over the same storage layout as production.
pub(super) async fn start(tag: &str) -> Harness {
    start_opts(tag, true, |_| {}).await
}

/// `engine = false` pins "autoLocal not running"; `seed` runs on the empty data dir before the
/// engine starts (to plant files of the previous central link).
pub(super) async fn start_opts(tag: &str, engine: bool, seed: impl FnOnce(&Path)) -> Harness {
    let root = std::env::temp_dir().join(format!("xh_geek_cl_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    seed(&root);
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
    let geek = GeekUiState::new(&root);
    let engine = if engine {
        // Small log files so rotation (and `getLog` paging) is reachable with a few rule events.
        let logger = RuleLogger::with_limits(&crate::primary::geek::runtime::log_dir(&root), 300, 5);
        let e = GeekEngine::new(
            Engine::new(EngineParts {
                clock: SystemClock::shared() as Arc<dyn Clock>,
                storage: Storage::for_data_dir(&root),
                kv: Some(Arc::clone(&store) as Arc<dyn HotKv>),
                logger,
            }),
            Arc::new(UnavailableDeviceIo),
        );
        e.startup(String::new()).await;
        Some(e)
    } else {
        None
    };
    TEST_ENGINES.lock().unwrap().push((root.clone(), engine.clone()));
    let tok = CancellationToken::new();
    let task = tokio::spawn({
        let (c, b, s, r, g, t) = (cfg_rw, Arc::clone(&bus), Arc::clone(&store), Arc::clone(&role), Arc::clone(&geek), tok.clone());
        async move {
            let _ = run_geek_ui_server(c, b, s, r, link_hub, mesh_bus, g, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    Harness { root, port, bus, store, role, geek, engine, tok, task }
}

impl Harness {
    pub(super) async fn stop(self) {
        TEST_ENGINES.lock().unwrap().retain(|(d, _)| *d != self.root);
        self.tok.cancel();
        let _ = self.task.await;
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn masked_binary(payload: &[u8]) -> Vec<u8> {
    let mask = [0x5au8, 0xa5, 0x3c, 0xc3];
    let mut f = vec![0x82];
    if payload.len() < 126 {
        f.push(0x80 | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        f.push(0x80 | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        f.push(0x80 | 127);
        f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

pub(super) async fn ws_open(port: u16) -> TcpStream {
    let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ws.write_all(
        format!(
            "GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        assert!(ws.read(&mut b).await.unwrap() > 0);
        hdr.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
    ws
}

pub(super) async fn send_msg(ws: &mut TcpStream, kind: u8, body: &[u8]) {
    let mut m = vec![kind];
    m.extend_from_slice(body);
    ws.write_all(&masked_binary(&m)).await.unwrap();
}

pub(super) async fn recv_msg(ws: &mut TcpStream) -> Vec<u8> {
    let (op, pl) = tokio::time::timeout(Duration::from_secs(5), ws_read_frame(ws)).await.unwrap().unwrap().unwrap();
    assert_eq!(op, 0x2, "official client throws on text frames");
    pl
}

pub(super) struct Session {
    pub(super) ws: TcpStream,
    send: LinkCipher,
    recv: LinkCipher,
    next_id: u64,
}

impl Session {
    pub(super) async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": format!("/api/{method}"), "params": params});
        let sealed = self.send.encrypt(&compress(&serde_json::to_vec(&req).unwrap()).unwrap()).unwrap();
        send_msg(&mut self.ws, T_DATA, &sealed).await;
        let m = recv_msg(&mut self.ws).await;
        assert_eq!(m[0], T_DATA);
        let resp: Value = serde_json::from_slice(&decompress(&self.recv.decrypt(&m[1..]).unwrap()).unwrap()).unwrap();
        assert_eq!(resp["id"], id);
        resp
    }
}

/// Drive the exact message order of `gateway.js` (`Rr`) up to an established session.
pub(super) async fn handshake(port: u16, passcode: &str) -> std::result::Result<Session, u8> {
    handshake_staged(port, passcode).await.map_err(|(_, kind)| kind)
}

/// Like [`handshake`] but also reports the step (1 = protocol, 2 = round one, 3 = round two, 4 = key exchange) that failed.
pub(super) async fn handshake_staged(port: u16, passcode: &str) -> std::result::Result<Session, (u8, u8)> {
    let mut ws = ws_open(port).await;
    send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_SELECTED_PROTOCOL {
        return Err((1, m[0]));
    }
    let sel: Value = serde_json::from_slice(&m[1..]).unwrap();
    assert_eq!(sel["protocol"], "passcode");

    let mut client = EcjpakeClient::new(passcode);
    send_msg(&mut ws, T_ECJPAKE_ROUND_ONE, &client.write_round_one()).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_ECJPAKE_ROUND_ONE {
        return Err((2, m[0]));
    }
    client.read_round_one(&m[1..]).unwrap();
    send_msg(&mut ws, T_ECJPAKE_ROUND_TWO, &client.write_round_two()).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_ECJPAKE_ROUND_TWO {
        return Err((3, m[0]));
    }
    let key = client.read_round_two(&m[1..]).unwrap();

    let mut kex = LinkCipher::new(&key).unwrap();
    let own = [7u8; 24];
    let send = LinkCipher::new(&own).unwrap();
    let sealed = kex.encrypt(&own).unwrap();
    send_msg(&mut ws, T_SESSION_KEY_EXCHANGE, &sealed).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_SESSION_KEY_EXCHANGE {
        return Err((4, m[0]));
    }
    assert_eq!(&m[1..5], &2u32.to_le_bytes(), "server reused the client's key-exchange nonce");
    let server_keys = kex.decrypt(&m[1..]).unwrap();
    assert_eq!(server_keys.len(), 24);
    Ok(Session { ws, send, recv: LinkCipher::new(&server_keys).unwrap(), next_id: 0 })
}

#[test]
fn cipher_rejects_replay_and_tamper_and_compress_roundtrips() {
    let mut a = LinkCipher::new(&[1u8; 24]).unwrap();
    let mut b = LinkCipher::new(&[1u8; 24]).unwrap();
    let f1 = a.encrypt(b"hello").unwrap();
    assert_eq!(&f1[..4], &1u32.to_le_bytes());
    assert_eq!(b.decrypt(&f1).unwrap(), b"hello");
    assert!(b.decrypt(&f1).is_err(), "replayed counter accepted");
    let mut f2 = a.encrypt(b"world").unwrap();
    f2[5] ^= 1;
    assert!(b.decrypt(&f2).is_err(), "tampered frame accepted");

    let plain = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let z = compress(plain).unwrap();
    assert_eq!(&z[..4], &(plain.len() as u32).to_le_bytes());
    assert_eq!(decompress(&z).unwrap(), plain);
    assert_eq!(crate::primary::automation::decode_jsonz(&z).unwrap(), plain);
}

fn nop_node(id: &str, props: Value) -> Value {
    json!({"id": id, "type": "nop", "props": props, "inputs": {}, "outputs": {}, "cfg": {"version": 1}})
}

fn gcfg(id: &str, enable: bool, name: &str) -> Value {
    json!({"id": id, "enable": enable, "uiType": "test", "userData": {"name": name}})
}

fn code_of(r: &Value) -> (i64, String) {
    (r["error"]["code"].as_i64().unwrap_or(0), r["error"]["message"].as_str().unwrap_or("").to_string())
}

#[tokio::test]
async fn official_passcode_handshake_and_api_roundtrip() {
    let h = start("ok").await;
    h.store
        .upsert_device(&DeviceRecord {
            did: "lumi.1".into(),
            roomid: "r1".into(),
            dev_name: "Lamp".into(),
            room_name: "Living".into(),
            urn: "urn:miot-spec-v2:device:light:0000A001:yeelink-v1:1".into(),
            model: "yeelink.light.v1".into(),
            online: "1".into(),
            ..Default::default()
        })
        .unwrap();
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");

    let d = s.call("getDevList", json!({})).await["result"]["devList"]["lumi.1"].clone();
    assert_eq!(d["online"], true);
    assert_eq!(d["roomName"], "Living");
    assert_eq!(d["roomId"], "r1");
    assert_eq!(d["name"], "Lamp");
    assert_eq!(d["specV2Access"], true);
    assert_eq!(d["specV3Access"], false);
    for k in ["pushAvailable", "online"] {
        assert!(d[k].is_boolean(), "{k}");
    }
    for k in ["model", "modelName", "urn", "icon"] {
        assert!(d[k].is_string(), "{k}");
    }

    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([]));
    let cfg = gcfg("g1", true, "测试");
    let nodes = json!([nop_node("n1", json!({}))]);
    let r = s.call("setGraph", json!({"id": "g1", "nodes": nodes, "cfg": cfg})).await;
    assert_eq!(r["result"], json!({}), "{r}");
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([cfg]));
    // getGraph returns the official `{id, nodes}` (no cfg).
    assert_eq!(s.call("getGraph", json!({"id": "g1"})).await["result"], json!({"id": "g1", "nodes": nodes}));
    let dir = h.root.join("share/custom/autoLocal/graphs");
    assert!(dir.join("g1.jsonz").is_file() && dir.join("g1.cfg").is_file(), "official layout: <id>.jsonz + <id>.cfg");
    assert!(h.engine.as_ref().unwrap().with(|e| e.has_graph("g1")), "enabled graph runs in the engine");

    let off = gcfg("g1", false, "测试");
    assert_eq!(s.call("changeGraphConfig", off.clone()).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([off]));
    assert!(!h.engine.as_ref().unwrap().with(|e| e.has_graph("g1")), "disabled graph stopped");

    let v = json!({"scope": "global", "id": "v1", "type": "number", "value": 3, "userData": {"name": "计数"}});
    assert_eq!(s.call("createVar", v).await["result"], json!({"result": true}));
    assert_eq!(s.call("getVarScopeList", json!({})).await["result"], json!({"scopes": ["global"]}));
    assert_eq!(s.call("getVarList", json!({"scope": "global"})).await["result"]["v1"]["value"], 3);
    assert_eq!(code_of(&s.call("setVarValue", json!({"scope": "global", "id": "v1", "value": "x"})).await), (-10004, "Invalid value type".into()));
    assert_eq!(s.call("setVarValue", json!({"scope": "global", "id": "v1", "value": 9})).await["result"], json!({"value": 9}));
    assert_eq!(s.call("getVarValue", json!({"scope": "global", "id": "v1"})).await["result"], json!({"value": 9}));
    assert_eq!(s.call("getVarConfig", json!({"scope": "global", "id": "v1"})).await["result"], json!({"type": "number", "userData": {"name": "计数"}}));
    assert_eq!(s.call("setVarConfig", json!({"scope": "global", "id": "v1", "userData": {"name": "n2"}})).await["result"], json!({"result": true}));
    assert_eq!(s.call("deleteVar", json!({"scope": "global", "id": "v1"})).await["result"], json!({"result": true}));
    assert_eq!(s.call("getVarScopeList", json!({})).await["result"], json!({"scopes": []}));

    assert_eq!(s.call("deleteGraph", json!({"id": "g1"})).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([]));
    assert!(!dir.join("g1.jsonz").exists() && !dir.join("g1.cfg").exists());
    let nv = s.call("getNodeVersion", json!({})).await["result"].clone();
    assert_eq!((nv["version"].as_str(), nv["nodes"].as_array().map(Vec::len)), (Some("2.0.4"), Some(26)));
    assert_eq!(s.call("noSuchApi", json!({})).await["error"]["code"], -32601);
    h.stop().await;
}

#[tokio::test]
async fn established_session_closes_before_writing_after_demotion() {
    let h = start("demoted_session").await;
    h.store.hot_ensure_table(KV_TABLE).unwrap();
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    h.role.set(ROLE_SECONDARY);
    let req = json!({"jsonrpc":"2.0","id":77,"method":"/api/kvWrite","params":{"key":"late","value":1}});
    let sealed = s.send.encrypt(&compress(&serde_json::to_vec(&req).unwrap()).unwrap()).unwrap();
    send_msg(&mut s.ws, T_DATA, &sealed).await;
    assert_eq!(recv_msg(&mut s.ws).await[0], T_ERROR);
    assert!(h.store.hot_dump(KV_TABLE).unwrap().is_empty(), "secondary session wrote hot data");
    h.stop().await;
}

#[tokio::test]
async fn official_error_codes_and_wrapper_checks() {
    let h = start("errs").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    // autoWebConfig wrappers (-32602), before anything reaches the engine.
    for m in ["getGraph", "setGraph", "deleteGraph", "changeGraphConfig", "getLog", "getVarScopeList", "getVarList", "createVar", "deleteVar", "setVarConfig", "getVarConfig", "setVarValue", "getVarValue", "kvRead", "kvWrite", "kvDelete", "log"] {
        assert_eq!(code_of(&s.call(m, json!(null)).await), (-32602, "Invalid msg".into()), "{m}");
    }
    assert_eq!(code_of(&s.call("getGraph", json!({"id": "a/b"})).await), (-32602, "Invalid id".into()));
    assert_eq!(code_of(&s.call("getGraph", json!({"id": 5})).await), (-32602, "Invalid id".into()));
    assert_eq!(code_of(&s.call("deleteGraph", json!({})).await), (-32602, "Invalid id".into()));
    assert_eq!(code_of(&s.call("getLog", json!({"num": "0"})).await), (-32602, "Invalid num".into()));
    assert_eq!(code_of(&s.call("getLog", json!({})).await), (-32602, "Invalid num".into()));
    // autoLocal validation (-10002 invalid params, -10004 plain errors) passes through unchanged.
    assert_eq!(code_of(&s.call("setGraph", json!({"id": 1})).await), (-10002, "Invalid id".into()));
    assert_eq!(code_of(&s.call("setGraph", json!({"id": "../x", "nodes": [], "cfg": gcfg("../x", true, "x")})).await), (-10002, "Invalid id".into()));
    assert_eq!(code_of(&s.call("setGraph", json!({"id": "g2", "nodes": [], "cfg": gcfg("g3", true, "x")})).await), (-10002, "id and config do not match".into()));
    assert_eq!(code_of(&s.call("setGraph", json!({"id": "g2", "nodes": [{"id": "x"}], "cfg": gcfg("g2", true, "x")})).await), (-10002, "Unsupported node:undefined".into()));
    assert_eq!(code_of(&s.call("getGraph", json!({"id": "zz"})).await), (-10004, "Load file /data/share/custom/autoLocal/graphs/zz.jsonz error: -2".into()));
    assert_eq!(code_of(&s.call("changeGraphConfig", json!({"id": "zz", "enable": true})).await).0, -10004);
    assert_eq!(code_of(&s.call("changeGraphConfig", json!({"id": "zz"})).await), (-10002, "Invalid params".into()));
    assert_eq!(code_of(&s.call("createVar", json!({"scope": "global"})).await), (-10004, "Invalid id".into()));
    assert_eq!(code_of(&s.call("getVarValue", json!({"scope": "global", "id": "nope"})).await), (-10004, "Variable does not exist".into()));
    assert_eq!(code_of(&s.call("getVarList", json!({"scope": "nope"})).await), (-10004, "Scope nope does not exist".into()));
    assert!(!h.root.join("share/custom/autoLocal/graphs/g2.jsonz").exists(), "rejected graph left no file");
    // Backups: same wrapper order as the official service, local store behind it.
    assert_eq!(code_of(&s.call("getBackupList", json!({"from": "usb"})).await), (-32603, "Not supported from".into()));
    assert_eq!(s.call("getBackupList", json!({"from": "fds"})).await["result"], json!([]));
    assert_eq!(code_of(&s.call("createBackup", json!({"from": "fds", "params": {}})).await), (-32602, "Invalid fileName".into()));
    assert_eq!(code_of(&s.call("createBackup", json!({"from": "fds"})).await), (-32602, "Invalid params".into()));
    assert_eq!(code_of(&s.call("loadBackup", json!({"from": "fds", "params": {"did": "1"}})).await), (-32602, "Invalid params item".into()));
    assert_eq!(code_of(&s.call("getBackupProgress", json!({"from": "fds", "params": {"progress_id": "1"}})).await), (-32602, "Invalid params item".into()));
    assert_eq!(code_of(&s.call("getBackupConfig", json!({})).await), (-32603, "Not supported from".into()));
    // Unknown backups: delete is a no-op, the others report a missing file.
    assert_eq!(s.call("deleteBackup", json!({"from": "fds", "params": {"did": "d", "fileName": "f", "ts": "1"}})).await["result"], json!(true));
    let missing = code_of(&s.call("loadBackup", json!({"from": "fds", "params": {"did": "d", "fileName": "f", "ts": "1"}})).await);
    assert_eq!(missing.0, -32603);
    assert!(missing.1.contains("backup file not exist"), "{missing:?}");
    assert_eq!(code_of(&s.call("getBackupProgress", json!({"from": "fds", "params": {"progress_id": 77}})).await).0, -32603);
    h.stop().await;
}

#[tokio::test]
async fn graph_and_var_apis_report_not_ready_without_an_engine_and_write_nothing() {
    let h = start_opts("noeng", false, |_| {}).await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let ready = (-32603, "autoLocal service not ready".to_string());
    let calls: [(&str, Value); 14] = [
        ("getGraphList", json!({})),
        ("getNodeVersion", json!({})),
        ("getGraph", json!({"id": "g1"})),
        ("setGraph", json!({"id": "g1", "nodes": [], "cfg": gcfg("g1", true, "x")})),
        ("deleteGraph", json!({"id": "g1"})),
        ("changeGraphConfig", gcfg("g1", false, "x")),
        ("getLog", json!({"num": 0})),
        ("getVarScopeList", json!({})),
        ("getVarList", json!({"scope": "global"})),
        ("createVar", json!({"scope": "global", "id": "v", "type": "number"})),
        ("deleteVar", json!({"scope": "global", "id": "v"})),
        ("setVarConfig", json!({"scope": "global", "id": "v", "userData": {}})),
        ("getVarConfig", json!({"scope": "global", "id": "v"})),
        ("setVarValue", json!({"scope": "global", "id": "v", "value": 1})),
    ];
    for (m, p) in calls {
        assert_eq!(code_of(&s.call(m, p).await), ready, "{m}");
    }
    assert_eq!(code_of(&s.call("getVarValue", json!({"scope": "global", "id": "v"})).await), ready);
    // Wrapper checks still come first; APIs that do not need the engine keep working.
    assert_eq!(code_of(&s.call("getGraph", json!({"id": "a/b"})).await), (-32602, "Invalid id".into()));
    assert!(s.call("getDevList", json!({})).await["result"]["devList"].is_object());
    assert_eq!(s.call("kvList", json!({})).await["result"], json!([]));
    assert!(!h.root.join("share/custom/autoLocal").exists(), "nothing written while the engine is off");
    h.stop().await;
}

#[tokio::test]
async fn ui_type_is_required_and_change_graph_config_replaces_cfg_wholesale() {
    let h = start("cfg").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let mut no_ui = gcfg("g1", true, "a");
    no_ui.as_object_mut().unwrap().remove("uiType");
    let r = s.call("setGraph", json!({"id": "g1", "nodes": [], "cfg": no_ui})).await;
    assert_eq!(code_of(&r), (-10002, "Invalid config.uiType".into()));
    assert_eq!(code_of(&s.call("setGraph", json!({"id": "g1", "nodes": [], "cfg": {"id": "g1", "enable": true, "uiType": 3}})).await).1, "Invalid config.uiType");
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([]));

    let cfg = json!({"id": "g1", "enable": true, "uiType": "test", "userData": {"name": "a", "note": "keep?"}, "extra": 1});
    assert_eq!(s.call("setGraph", json!({"id": "g1", "nodes": [], "cfg": cfg})).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([cfg]));
    // Only `id` and `enable` are sent: nothing else of the old cfg survives, uiType included.
    let bare = json!({"id": "g1", "enable": false});
    assert_eq!(s.call("changeGraphConfig", bare.clone()).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([bare]));
    h.stop().await;
}

#[tokio::test]
async fn get_log_pages_by_file_index() {
    let h = start("log").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    // Each enable/disable writes one `r` line; the harness rotates files at 300 bytes.
    for i in 0..60 {
        let id = format!("g{i}");
        let r = s.call("setGraph", json!({"id": id, "nodes": [], "cfg": gcfg(&id, true, "x")})).await;
        assert_eq!(r["result"], json!({}), "{r}");
    }
    let cur = s.call("getLog", json!({"num": 0})).await["result"].as_str().unwrap().to_string();
    let older = s.call("getLog", json!({"num": 1})).await["result"].as_str().unwrap().to_string();
    let oldest = s.call("getLog", json!({"num": 4})).await["result"].as_str().unwrap().to_string();
    assert!(cur.contains("|r|g59|{\"enable\":true}\n"), "newest rule event is in file 0: {cur:?}");
    assert!(!older.is_empty() && older != cur && !older.contains("|g59|"), "file 1 holds the previous chunk");
    assert!(oldest.lines().all(|l| l.starts_with("3|") && l.contains("|r|g")), "raw rule lines only: {oldest:?}");
    assert_eq!(s.call("getLog", json!({"num": 5})).await["result"], "", "max_num files are kept, the rest is empty");
    assert_eq!(s.call("getLog", json!({"num": 99})).await["result"], "");
    assert_eq!(s.call("getLog", json!({"num": -1})).await["result"], "");
    assert_eq!(s.call("getLog", json!({"num": 1.5})).await["result"], "");
    h.stop().await;
}

#[tokio::test]
async fn kv_store_limits_and_front_end_apis() {
    let h = start("kv").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    assert_eq!(s.call("kvList", json!({})).await["result"], json!([]));
    assert_eq!(code_of(&s.call("kvRead", json!({"key": "a"})).await), (-32603, "Key not found".into()));
    assert_eq!(s.call("kvWrite", json!({"key": "a", "value": {"x": [1, "二"]}})).await["result"], json!({}));
    assert_eq!(s.call("kvWrite", json!({"key": "b", "value": null})).await["result"], json!({}));
    assert_eq!(s.call("kvRead", json!({"key": "a"})).await["result"], json!({"x": [1, "二"]}));
    assert_eq!(s.call("kvRead", json!({"key": "b"})).await["result"], json!({}), "null result is `{{}}` on the wire");
    assert_eq!(s.call("kvList", json!({})).await["result"], json!(["a", "b"]));
    assert_eq!(s.call("kvDelete", json!({"key": "a"})).await["result"], json!({}));
    assert_eq!(s.call("kvDelete", json!({"key": "a"})).await["result"], json!({}), "deleting a missing key is fine");
    assert_eq!(s.call("kvList", json!({})).await["result"], json!(["b"]));
    // Validation (-32602) and its order: key type, value present, key length, key count, value length.
    assert_eq!(code_of(&s.call("kvRead", json!({"key": 1})).await), (-32602, "Invalid key".into()));
    assert_eq!(code_of(&s.call("kvWrite", json!({"key": "k"})).await), (-32602, "Invalid value".into()));
    assert_eq!(code_of(&s.call("kvWrite", json!({"key": "k".repeat(1001), "value": 1})).await), (-32602, "Key too long (>1000)".into()));
    assert_eq!(s.call("kvWrite", json!({"key": "k".repeat(1000), "value": 1})).await["result"], json!({}));
    assert_eq!(code_of(&s.call("kvWrite", json!({"key": "v", "value": "x".repeat(1000)})).await), (-32602, "Value too long (>1000)".into()), "JSON text is 1002 chars with quotes");
    assert_eq!(s.call("kvWrite", json!({"key": "v", "value": "x".repeat(998)})).await["result"], json!({}), "exactly 1000 chars is allowed");
    let rows: std::collections::BTreeMap<String, String> = (0..1000).map(|i| (format!("bulk{i}"), "1".to_string())).collect();
    h.store.hot_replace_all("autoWebConfig_kvstore", &rows).unwrap();
    assert_eq!(s.call("kvWrite", json!({"key": "n1", "value": 1})).await["result"], json!({}), "1000 keys: one more write passes");
    assert_eq!(code_of(&s.call("kvWrite", json!({"key": "n2", "value": 1})).await), (-32602, "Too many keys (>1000)".into()));
    assert_eq!(s.call("kvDelete", json!({"key": "n1"})).await["result"], json!({}));
    // log / home location
    assert_eq!(s.call("log", json!({"info": "x".repeat(4000)})).await["result"], json!({}));
    assert_eq!(code_of(&s.call("log", json!({"info": 1})).await), (-32602, "Invalid key".into()));
    assert_eq!(s.call("getHomeLocation", json!({})).await["result"], json!({}));
    h.stop().await;
}

#[tokio::test]
async fn dev_list_carries_icon_model_name_known_issue_and_spec_flags() {
    let h = start("dev").await;
    let base = DeviceRecord { roomid: "r".into(), room_name: "Room".into(), online: "0".into(), ..Default::default() };
    h.store
        .upsert_device(&DeviceRecord { did: "a".into(), dev_name: "A".into(), urn: "urn:miot-spec-v2:device:plug:0000A002:chuangmi-m3:1".into(), model: "chuangmi.plug.m3".into(), ..base.clone() })
        .unwrap();
    h.store
        .upsert_device(&DeviceRecord { did: "b".into(), dev_name: "B".into(), urn: "urn:aiot-spec-v3:device:light:0000A001:x-y:1".into(), model: "x.y.z".into(), online: "true".into(), ..base.clone() })
        .unwrap();
    h.store.upsert_device(&DeviceRecord { did: "c".into(), dev_name: "C".into(), model: "no.urn".into(), ..base }).unwrap();
    let db = rusqlite::Connection::open(h.root.join("share/custom/devInfo/devInfo.db")).unwrap();
    db.execute("UPDATE device_v4 SET icon='https://i/a.png', model_name='智能插座' WHERE did='a'", []).unwrap();
    drop(db);
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let l = s.call("getDevList", json!({})).await["result"]["devList"].clone();
    assert_eq!(l["a"]["icon"], "https://i/a.png");
    assert_eq!(l["a"]["modelName"], "智能插座");
    assert_eq!(l["a"]["knownIssue"], json!([{"code": 1, "info": "离线时功能异常"}]));
    assert_eq!((l["a"]["online"].as_bool(), l["a"]["specV2Access"].as_bool(), l["a"]["specV3Access"].as_bool()), (Some(false), Some(true), Some(false)));
    assert_eq!((l["b"]["online"].as_bool(), l["b"]["specV2Access"].as_bool(), l["b"]["specV3Access"].as_bool()), (Some(true), Some(false), Some(true)));
    assert_eq!(l["b"]["modelName"], "x.y.z", "falls back to the model when the hub has no display name");
    assert!(l["b"].get("knownIssue").is_none(), "knownIssue is omitted for models without one");
    assert_eq!(l["b"]["icon"], "");
    assert_eq!((l["c"]["specV2Access"].as_bool(), l["c"]["pushAvailable"].as_bool()), (Some(false), Some(true)), "devices without urn are listed but not usable");
    h.stop().await;
}

/// Bytes the previous central link wrote: `u32le(len) || rawDEFLATE(json)`, no XXH3 trailer.
fn legacy_jsonz(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let plain = serde_json::to_vec(v).unwrap();
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(&plain).unwrap();
    out.extend_from_slice(&enc.finish().unwrap());
    out
}

#[tokio::test]
async fn previous_build_data_is_migrated_once_at_engine_start() {
    let h = start_opts("migr", true, |root| {
        let gd = root.join("share/custom/autoLocal/graphs");
        std::fs::create_dir_all(&gd).unwrap();
        let g = json!({"id": "old1", "nodes": [nop_node("n1", json!({}))], "cfg": {"id": "old1", "enable": true, "userData": {"name": "旧"}}});
        std::fs::write(gd.join("old1.jsonz"), legacy_jsonz(&g)).unwrap();
        let vars = json!({"global": {"c": {"type": "number", "value": 4, "userData": {"name": "c"}}}});
        std::fs::write(root.join("share/custom/autoLocal/geek_vars.json"), serde_json::to_vec(&vars).unwrap()).unwrap();
    })
    .await;
    let al = h.root.join("share/custom/autoLocal");
    assert!(!al.join("geek_vars.json").exists(), "old variable store removed");
    assert!(al.join("graphs/old1.cfg").is_file());
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let list = s.call("getGraphList", json!({})).await["result"].clone();
    assert_eq!(list[0]["id"], "old1");
    assert_eq!(list[0]["userData"]["name"], "旧");
    assert_eq!(list[0]["uiType"], "", "migrated cfg satisfies the official schema");
    assert_eq!(s.call("getGraph", json!({"id": "old1"})).await["result"]["nodes"][0]["id"], "n1");
    assert!(h.engine.as_ref().unwrap().with(|e| e.has_graph("old1")), "migrated enabled graph is running");
    assert_eq!(s.call("getVarValue", json!({"scope": "global", "id": "c"})).await["result"], json!({"value": 4}));
    assert_eq!(s.call("getVarConfig", json!({"scope": "global", "id": "c"})).await["result"]["userData"]["name"], "c");
    h.stop().await;
}

#[test]
fn dag_daemon_never_loads_the_geek_graph_directory_while_the_engine_is_on() {
    let root = std::path::Path::new("/data");
    let on = crate::primary::automation::dag_rule_dirs(root, true);
    assert_eq!(on, vec![root.join("share/custom/automation/cloudGraphs")]);
    let off = crate::primary::automation::dag_rule_dirs(root, false);
    assert_eq!(off.len(), 2);
    assert!(off[1].ends_with("share/custom/autoLocal/graphs"));
    assert!(crate::config::FeatureFlags::default().geek_engine);
    assert!(!crate::config::FeatureFlags::minimal().geek_engine);
}

#[tokio::test]
async fn wrong_passcode_gets_error_frame_and_is_throttled() {
    let h = start("bad").await;
    let real = h.geek.passcode();
    let wrong = if real == "000000" { "111111" } else { "000000" };
    for _ in 0..5 {
        assert_eq!(handshake(h.port, wrong).await.err(), Some(T_ERROR));
    }
    // Locked out: even the right code is refused before the passcode step.
    assert_eq!(handshake(h.port, &real).await.err(), Some(T_ERROR));
    h.stop().await;
}

#[tokio::test]
async fn secondary_refuses_central_link() {
    let h = start("sec").await;
    h.role.set(ROLE_SECONDARY);
    assert_eq!(handshake(h.port, &h.geek.passcode()).await.err(), Some(T_ERROR));
    h.stop().await;
}

#[test]
fn ecjpake_and_codec_reject_garbage_without_panicking() {
    let mut rng = crate::test_rng::XorShift64::new(0x6765_656b);
    let good_r1 = EcjpakeClient::new("123456").write_round_one();
    for _ in 0..300 {
        let m = rng.mutate(&[&good_r1, &[]], 400, &[0, 0x41, 0x04, 0x20, 0xff]);
        let mut srv = super::ecjpake::EcjpakeServer::new("123456").unwrap();
        let _ = srv.read_client_round_one(&m);
        let _ = srv.read_client_round_two(&m);
        let mut c = LinkCipher::new(&[3u8; 24]).unwrap();
        let _ = c.decrypt(&m);
        let _ = decompress(&m);
    }
    // A valid round one followed by a garbage round two must fail, not derive a key.
    let mut srv = super::ecjpake::EcjpakeServer::new("123456").unwrap();
    assert!(srv.read_client_round_one(&good_r1).is_ok());
    assert!(srv.read_client_round_one(&good_r1).is_err(), "round one accepted twice");
    assert!(srv.read_client_round_two(&[0x41; 165]).is_err());
    assert!(srv.session_key().is_none());
    // Off-curve point with valid length is rejected.
    let mut bad = good_r1.clone();
    bad[40] ^= 0x01;
    let mut srv = super::ecjpake::EcjpakeServer::new("123456").unwrap();
    assert!(srv.read_client_round_one(&bad).is_err());
    assert!(super::ecjpake::EcjpakeServer::new("").is_err());
}

#[tokio::test]
async fn parallel_wrong_guesses_cannot_exceed_lockout_budget() {
    let h = start("par").await;
    let real = h.geek.passcode();
    let wrong = if real == "000000" { "111111" } else { "000000" };
    let tries: Vec<_> = (0..12).map(|_| tokio::spawn(handshake_staged(h.port, wrong))).collect();
    let mut guessed = 0;
    for t in tries {
        let Err((stage, kind)) = t.await.unwrap() else {
            panic!("wrong passcode established a session");
        };
        assert_eq!(kind, T_ERROR);
        if stage == 4 {
            guessed += 1;
        }
    }
    assert!(guessed <= 5, "{guessed} parallel guesses were checked, lockout budget is 5");
    // Finish spending the budget one at a time; then even the right code is refused.
    for _ in guessed..5 {
        assert_eq!(handshake(h.port, wrong).await.err(), Some(T_ERROR));
    }
    assert_eq!(handshake(h.port, &real).await.err(), Some(T_ERROR), "IP not locked after parallel guesses");
    h.stop().await;
}

#[tokio::test]
async fn large_graph_and_parallel_sessions_roundtrip() {
    let h = start("big").await;
    let code = h.geek.passcode();
    let (a, b) = tokio::join!(handshake(h.port, &code), handshake(h.port, &code));
    let (mut a, mut b) = (a.expect("session a"), b.expect("session b"));
    // ~300 KB of poorly compressible node data exercises 64-bit WS lengths and big DATA frames.
    let mut rng = crate::test_rng::XorShift64::new(7);
    let nodes: Vec<Value> = (0..1500)
        .map(|i| {
            let mut blob = [0u8; 96];
            rng.fill_bytes(&mut blob);
            nop_node(&format!("n{i}"), json!({"blob": hex::encode(blob)}))
        })
        .collect();
    let cfg = gcfg("big", true, "big");
    let r = a.call("setGraph", json!({"id": "big", "nodes": nodes, "cfg": cfg})).await;
    assert_eq!(r["result"], json!({}), "{}", r["error"]);
    let got = b.call("getGraph", json!({"id": "big"})).await;
    assert_eq!(got["result"]["nodes"].as_array().map(Vec::len), Some(1500));
    assert_eq!(got["result"]["nodes"][1499]["id"], "n1499");
    assert_eq!(a.call("getGraphList", json!({})).await["result"][0]["id"], "big");
    h.stop().await;
}

fn masked_frame(fin: bool, op: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = masked_binary(payload);
    f[0] = if fin { 0x80 } else { 0 } | op;
    f
}

impl Session {
    /// Send one JSON-RPC request split into `parts` WebSocket fragments, as Chromium does for big sends.
    async fn call_fragmented(&mut self, method: &str, params: Value, parts: usize) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": format!("/api/{method}"), "params": params});
        let mut msg = vec![T_DATA];
        msg.extend(self.send.encrypt(&compress(&serde_json::to_vec(&req).unwrap()).unwrap()).unwrap());
        let chunk = msg.len().div_ceil(parts);
        for (i, c) in msg.chunks(chunk).enumerate() {
            let last = (i + 1) * chunk >= msg.len();
            self.ws.write_all(&masked_frame(last, if i == 0 { 0x2 } else { 0x0 }, c)).await.unwrap();
            if i == 0 {
                // A ping between fragments is legal and must not break reassembly.
                self.ws.write_all(&masked_frame(true, 0x9, b"hi")).await.unwrap();
            }
        }
        loop {
            let (op, pl) = tokio::time::timeout(Duration::from_secs(5), ws_read_frame(&mut self.ws)).await.unwrap().unwrap().unwrap();
            if op == 0xA {
                continue;
            }
            assert_eq!(pl[0], T_DATA);
            let resp: Value = serde_json::from_slice(&decompress(&self.recv.decrypt(&pl[1..]).unwrap()).unwrap()).unwrap();
            assert_eq!(resp["id"], id);
            return resp;
        }
    }
}

#[test]
fn ws_assembler_joins_fragments_and_rejects_protocol_errors() {
    let mut a = WsAssembler::default();
    assert_eq!(a.push(0x2, false, b"ab".to_vec()).unwrap(), None);
    assert_eq!(a.push(0x9, true, b"p".to_vec()).unwrap(), Some((0x9, b"p".to_vec())));
    assert_eq!(a.push(0x0, false, b"cd".to_vec()).unwrap(), None);
    assert_eq!(a.push(0x0, true, b"e".to_vec()).unwrap(), Some((0x2, b"abcde".to_vec())));
    assert!(WsAssembler::default().push(0x0, true, vec![1]).is_err(), "orphan continuation accepted");
    let mut b = WsAssembler::default();
    b.push(0x2, false, vec![1]).unwrap();
    assert!(b.push(0x2, true, vec![2]).is_err(), "interleaved data message accepted");
    assert!(WsAssembler::default().push(0x9, false, vec![]).is_err(), "fragmented control frame accepted");
    let mut c = WsAssembler::default();
    c.push(0x2, false, vec![0; 1024]).unwrap();
    let mut over = false;
    for _ in 0..5000 {
        if c.push(0x0, false, vec![0; 1024]).is_err() {
            over = true;
            break;
        }
    }
    assert!(over, "reassembly not bounded");
}

#[tokio::test]
async fn fragmented_large_setgraph_and_invalid_inputs() {
    let h = start("frag").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let mut rng = crate::test_rng::XorShift64::new(11);
    let nodes: Vec<Value> = (0..1200)
        .map(|i| {
            let mut blob = [0u8; 128];
            rng.fill_bytes(&mut blob);
            nop_node(&format!("n{i}"), json!({"blob": hex::encode(blob)}))
        })
        .collect();
    let cfg = gcfg("fr", true, "fr");
    let r = s.call_fragmented("setGraph", json!({"id": "fr", "nodes": nodes, "cfg": cfg}), 3).await;
    assert_eq!(r["result"], json!({}), "{}", r["error"]);
    assert_eq!(s.call("getGraph", json!({"id": "fr"})).await["result"]["nodes"].as_array().map(Vec::len), Some(1200));

    let bad = s.call("setGraph", json!({"id": "bad", "nodes": [1], "cfg": gcfg("bad", true, "x")})).await;
    assert_eq!(bad["error"]["code"], -10002, "{bad}");
    let no_type = s.call("setGraph", json!({"id": "bad", "nodes": [{"id": "x"}], "cfg": gcfg("bad", true, "x")})).await;
    assert!(no_type["error"].is_object());
    assert!(!h.root.join("share/custom/autoLocal/graphs/bad.jsonz").exists());

    let big = "x".repeat(5000);
    let r = s.call("createVar", json!({"scope": "global", "id": "v1", "type": "string", "value": "ok"})).await;
    assert_eq!(r["result"], json!({"result": true}), "{r}");
    let r = s.call("setVarValue", json!({"scope": "global", "id": "v1", "value": big})).await;
    assert_eq!(code_of(&r), (-10004, "String too long (>512)".into()), "oversized var value accepted");
    assert_eq!(s.call("getVarValue", json!({"scope": "global", "id": "v1"})).await["result"], json!({"value": "ok"}));
    h.stop().await;
}

#[test]
fn log_api_has_per_call_and_per_session_bounds() {
    let mut budget = LOG_SESSION_CHARS;
    assert_eq!(take_log_chars(&"x".repeat(LOG_CALL_CHARS + 10), &mut budget).len(), LOG_CALL_CHARS);
    assert_eq!(budget, LOG_SESSION_CHARS - LOG_CALL_CHARS);
    budget = 3;
    assert_eq!(take_log_chars("abcdef", &mut budget), vec!['a', 'b', 'c']);
    assert_eq!(budget, 0);
    assert!(take_log_chars("more", &mut budget).is_empty());
}

#[test]
fn global_preauth_cap_keeps_connection_headroom() {
    let root = std::env::temp_dir().join(format!("xh_geek_slots_{}", std::process::id()));
    let state = GeekUiState::new(&root);
    let mut slots = Vec::new();
    for _ in 0..MAX_PREAUTH_TOTAL {
        slots.push(GlobalPreauthSlot::take(&state).expect("slot below global cap"));
    }
    assert!(GlobalPreauthSlot::take(&state).is_none());
    slots.pop();
    assert!(GlobalPreauthSlot::take(&state).is_some());
    drop(slots);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn preauth_handshakes_are_capped_per_ip() {
    let h = start("preauth").await;
    let mut idle = Vec::new();
    for _ in 0..4 {
        let mut ws = ws_open(h.port).await;
        send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
        assert_eq!(recv_msg(&mut ws).await[0], T_SELECTED_PROTOCOL);
        idle.push(ws);
    }
    let mut fifth = ws_open(h.port).await;
    send_msg(&mut fifth, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
    assert_eq!(recv_msg(&mut fifth).await[0], T_ERROR, "fifth idle handshake from one IP allowed");
    drop(idle);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(handshake(h.port, &h.geek.passcode()).await.is_ok(), "slots not released after close");
    h.stop().await;
}

#[tokio::test]
async fn late_protocol_list_after_sniff_window_still_connects() {
    let h = start("late").await;
    let mut ws = ws_open(h.port).await;
    // Browser (Origin present) that is slower than the sniff window: it gets the legacy welcome
    // text frame first, which the official client ignores after throwing.
    let (op, _) = tokio::time::timeout(Duration::from_secs(3), ws_read_frame(&mut ws)).await.unwrap().unwrap().unwrap();
    assert_eq!(op, 0x1);
    send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
    assert_eq!(recv_msg(&mut ws).await[0], T_SELECTED_PROTOCOL);
    h.stop().await;
}


fn backup_files(root: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root.join("share/custom/autoLocal/backups"))
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".bak")).collect())
        .unwrap_or_default();
    v.sort();
    v
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn backup_page_round_trip_through_the_ui_flow() {
    let h = start("backup").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    let nodes = json!([nop_node("n1", json!({}))]);
    assert_eq!(s.call("setGraph", json!({"id": "g1", "nodes": nodes, "cfg": gcfg("g1", true, "一号")})).await["result"], json!({}));
    let v = json!({"scope": "global", "id": "v1", "type": "number", "value": 3, "userData": {"name": "计数"}});
    assert_eq!(s.call("createVar", v).await["result"], json!({"result": true}));

    // Config defaults (what the page reads to show the "建议开启自动备份" hint).
    let cfg = s.call("getBackupConfig", json!({"from": "fds"})).await["result"].clone();
    assert_eq!(cfg, json!({"autoBackup": false, "autoBackupLimit": 25}));
    assert_eq!(s.call("getBackupList", json!({"from": "fds"})).await["result"], json!([]));

    // 备份至云端: createBackup -> poll progress -> list.
    let id = s.call("createBackup", json!({"from": "fds", "params": {"fileName": "我的备份"}})).await["result"].clone();
    assert!(id.is_number(), "{id}");
    let p = s.call("getBackupProgress", json!({"from": "fds", "params": {"progress_id": id}})).await["result"].clone();
    assert_eq!(p["progress"], 100);
    assert_eq!(p["speed"], 0);
    assert!(p["fileSize"].as_u64().unwrap() > 0);
    let list = s.call("getBackupList", json!({"from": "fds"})).await["result"].clone();
    let e = list[0].clone();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(e["fileName"], "我的备份.bak");
    assert_eq!(e["self"], true);
    for k in ["ts", "did", "deviceName", "modelName"] {
        assert!(e[k].is_string(), "{k}: {e}");
    }
    assert!(e["ts"].as_str().unwrap().parse::<i64>().unwrap() > 1_700_000_000_000, "ts is ms");
    let item = json!({"did": e["did"], "ts": e["ts"], "fileName": e["fileName"]});
    assert_eq!(backup_files(&h.root).len(), 1);

    // 导出: downloadBackup says "already here" (0), generateBackup returns the stored content.
    assert_eq!(s.call("downloadBackup", json!({"from": "fds", "params": item})).await["result"], json!(0));
    let content = s.call("generateBackup", json!({"from": "fds", "params": item})).await["result"].clone();
    assert_eq!(content["version"], 2);
    assert_eq!(content["rules"][0]["id"], "g1");
    assert_eq!(content["rules"][0]["cfg"], gcfg("g1", true, "一号"));
    assert_eq!(content["rules"][0]["nodes"], nodes);
    assert_eq!(content["variables"]["global"]["v1"], json!({"type": "number", "value": 3, "userData": {"name": "计数"}}));

    // 恢复: change everything, loadBackup brings the backed-up state back.
    assert_eq!(s.call("deleteGraph", json!({"id": "g1"})).await["result"], json!({}));
    assert_eq!(s.call("setGraph", json!({"id": "g9", "nodes": nodes, "cfg": gcfg("g9", true, "九号")})).await["result"], json!({}));
    assert_eq!(s.call("setVarValue", json!({"scope": "global", "id": "v1", "value": 8})).await["result"], json!({"value": 8}));
    assert_eq!(s.call("loadBackup", json!({"from": "fds", "params": item})).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([gcfg("g1", true, "一号")]));
    assert_eq!(s.call("getGraph", json!({"id": "g1"})).await["result"], json!({"id": "g1", "nodes": nodes}));
    assert_eq!(s.call("getVarValue", json!({"scope": "global", "id": "v1"})).await["result"], json!({"value": 3}));
    assert!(h.engine.as_ref().unwrap().with(|e| e.has_graph("g1") && !e.has_graph("g9")));

    // Config round trip.
    assert_eq!(s.call("setBackupConfig", json!({"from": "fds", "params": {"autoBackup": true, "autoBackupLimit": 5}})).await["result"], json!({}));
    assert_eq!(s.call("getBackupConfig", json!({"from": "fds"})).await["result"], json!({"autoBackup": true, "autoBackupLimit": 5}));

    // 删除: gone from the list and from disk.
    assert_eq!(s.call("deleteBackup", json!({"from": "fds", "params": item})).await["result"], json!(true));
    assert_eq!(s.call("getBackupList", json!({"from": "fds"})).await["result"], json!([]));
    assert!(backup_files(&h.root).is_empty());
    let gone = code_of(&s.call("generateBackup", json!({"from": "fds", "params": item})).await);
    assert_eq!(gone.0, -32603);
    h.stop().await;
}

#[tokio::test]
async fn manual_backups_keep_25_and_hostile_names_stay_inside_the_store() {
    let h = start("backup_limit").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    for i in 0..27 {
        let r = s.call("createBackup", json!({"from": "fds", "params": {"fileName": format!("b{i:02}")}})).await;
        assert!(r["result"].is_number(), "{r}");
    }
    let list = s.call("getBackupList", json!({"from": "fds"})).await["result"].clone();
    let names: Vec<&str> = list.as_array().unwrap().iter().map(|e| e["fileName"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 25);
    assert!(names.contains(&"b26.bak") && names.contains(&"b02.bak") && !names.contains(&"b01.bak"), "{names:?}");
    assert_eq!(backup_files(&h.root).len(), 25);

    // Names that look like paths are data: stored hex-encoded, never joined into a path.
    let r = s.call("createBackup", json!({"from": "fds", "params": {"fileName": "../../../evil"}})).await;
    assert!(r["result"].is_number(), "{r}");
    assert!(!h.root.parent().unwrap().join("evil.bak").exists());
    assert!(backup_files(&h.root).iter().all(|n| !n.contains('/') && !n.contains("evil")));
    let missing = json!({"did": "../..", "ts": "1", "fileName": "../x"});
    assert_eq!(code_of(&s.call("generateBackup", json!({"from": "fds", "params": missing})).await).0, -32603);
    let long = "x".repeat(200);
    assert_eq!(code_of(&s.call("createBackup", json!({"from": "fds", "params": {"fileName": long}})).await), (-32602, "Invalid fileName".into()));
    h.stop().await;
}

#[tokio::test]
async fn auto_backup_runs_when_a_session_that_changed_rules_closes() {
    let h = start("backup_auto").await;
    let nodes = json!([nop_node("n1", json!({}))]);
    let change = |n: u32| json!({"id": format!("g{n}"), "nodes": nodes, "cfg": gcfg(&format!("g{n}"), true, "x")});
    // Auto backup is off by default: a changing session leaves nothing behind (the change stays pending).
    {
        let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
        s.call("setGraph", change(1)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(backup_files(&h.root).is_empty());

    // Switch it on (limit 2). Like official, the pending change is flagged process-wide, so the
    // session that merely switches it on already ends with a backup.
    {
        let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
        s.call("setBackupConfig", json!({"from": "fds", "params": {"autoBackup": true, "autoBackupLimit": 2}})).await;
    }
    wait_until("first auto backup", || backup_files(&h.root).len() == 1).await;

    // A read-only session changes nothing: no new backup.
    {
        let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
        s.call("getGraphList", json!({})).await;
        s.call("getVarScopeList", json!({})).await;
        s.call("setVarValue", json!({"scope": "x", "id": "y", "value": 1})).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(backup_files(&h.root).len(), 1);

    // Two more changing sessions: the limit of 2 keeps only the newest autos.
    for n in 2..4 {
        let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
        s.call("setGraph", change(n)).await;
        drop(s);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    // The backup is written after the session closed: wait until the newest one holds all three graphs.
    let mut rules = 0;
    for _ in 0..100 {
        let list = s.call("getBackupList", json!({"from": "fds"})).await["result"].clone();
        let list = list.as_array().unwrap();
        assert!(list.len() <= 2, "limit 2: {list:?}");
        assert!(list.iter().all(|e| e["fileName"].as_str().unwrap().starts_with("📄自动备份_")), "{list:?}");
        let newest = list.iter().max_by_key(|e| e["ts"].as_str().unwrap().parse::<i64>().unwrap()).unwrap();
        let item = json!({"did": newest["did"], "ts": newest["ts"], "fileName": newest["fileName"]});
        let content = s.call("generateBackup", json!({"from": "fds", "params": item})).await["result"].clone();
        rules = content["rules"].as_array().unwrap().len();
        if rules == 3 && list.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rules, 3);
    assert_eq!(backup_files(&h.root).len(), 2);
    h.stop().await;
}

#[tokio::test]
async fn home_location_comes_from_the_base_gateway_state() {
    let h = start_opts("home_loc", true, |root| {
        std::fs::create_dir_all(root.join("local")).unwrap();
        std::fs::write(
            root.join("local/basegw_state.json"),
            r#"{"did":"1","homeid":"782","homeLongitude":118.5,"homeLatitude":24.25}"#,
        )
        .unwrap();
    })
    .await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    assert_eq!(s.call("getHomeLocation", json!({})).await["result"], json!({"longitude": 118.5, "latitude": 24.25}));
    h.stop().await;
    let h = start("home_none").await;
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    assert_eq!(s.call("getHomeLocation", json!({})).await["result"], json!({}));
    h.stop().await;
}
