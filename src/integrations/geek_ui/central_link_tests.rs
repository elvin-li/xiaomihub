use super::central_link::*;
use super::ecjpake::test_client::EcjpakeClient;
use super::*;
use crate::secondary::ROLE_SECONDARY;
use crate::store::DeviceRecord;

struct Harness {
    root: PathBuf,
    port: u16,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role: Arc<HubRoleState>,
    geek: Arc<GeekUiState>,
    tok: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

async fn start(tag: &str) -> Harness {
    let root = std::env::temp_dir().join(format!("xh_geek_cl_{tag}_{}", std::process::id()));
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
    let geek = GeekUiState::new(&root);
    let tok = CancellationToken::new();
    let task = tokio::spawn({
        let (c, b, s, r, g, t) = (cfg_rw, Arc::clone(&bus), Arc::clone(&store), Arc::clone(&role), Arc::clone(&geek), tok.clone());
        async move {
            let _ = run_geek_ui_server(c, b, s, r, link_hub, mesh_bus, g, t).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    Harness { root, port, bus, store, role, geek, tok, task }
}

impl Harness {
    async fn stop(self) {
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
    } else {
        f.push(0x80 | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

async fn ws_open(port: u16) -> TcpStream {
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

async fn send_msg(ws: &mut TcpStream, kind: u8, body: &[u8]) {
    let mut m = vec![kind];
    m.extend_from_slice(body);
    ws.write_all(&masked_binary(&m)).await.unwrap();
}

async fn recv_msg(ws: &mut TcpStream) -> Vec<u8> {
    let (op, pl) = tokio::time::timeout(Duration::from_secs(5), ws_read_frame(ws)).await.unwrap().unwrap().unwrap();
    assert_eq!(op, 0x2, "official client throws on text frames");
    pl
}

struct Session {
    ws: TcpStream,
    send: LinkCipher,
    recv: LinkCipher,
    next_id: u64,
}

impl Session {
    async fn call(&mut self, method: &str, params: Value) -> Value {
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
async fn handshake(port: u16, passcode: &str) -> std::result::Result<Session, u8> {
    let mut ws = ws_open(port).await;
    send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_SELECTED_PROTOCOL {
        return Err(m[0]);
    }
    let sel: Value = serde_json::from_slice(&m[1..]).unwrap();
    assert_eq!(sel["protocol"], "passcode");

    let mut client = EcjpakeClient::new(passcode);
    send_msg(&mut ws, T_ECJPAKE_ROUND_ONE, &client.write_round_one()).await;
    let m = recv_msg(&mut ws).await;
    assert_eq!(m[0], T_ECJPAKE_ROUND_ONE);
    client.read_round_one(&m[1..]).unwrap();
    send_msg(&mut ws, T_ECJPAKE_ROUND_TWO, &client.write_round_two()).await;
    let m = recv_msg(&mut ws).await;
    assert_eq!(m[0], T_ECJPAKE_ROUND_TWO);
    let key = client.read_round_two(&m[1..]).unwrap();

    let mut kex = LinkCipher::new(&key).unwrap();
    let own = [7u8; 24];
    let send = LinkCipher::new(&own).unwrap();
    let sealed = kex.encrypt(&own).unwrap();
    send_msg(&mut ws, T_SESSION_KEY_EXCHANGE, &sealed).await;
    let m = recv_msg(&mut ws).await;
    if m[0] != T_SESSION_KEY_EXCHANGE {
        return Err(m[0]);
    }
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

    let devs = s.call("getDevList", json!({})).await;
    let d = &devs["result"]["devList"]["lumi.1"];
    assert_eq!(d["online"], true);
    assert_eq!(d["roomName"], "Living");
    assert_eq!(d["name"], "Lamp");
    for k in ["pushAvailable", "specV2Access"] {
        assert!(d[k].is_boolean());
    }

    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([]));
    let mut reload = h.bus.subscribe("local/automation/reload");
    let cfg = json!({"id": "g1", "enable": true, "userData": {"name": "测试"}});
    let nodes = json!([{"id": "n1", "type": "deviceInput", "props": {}, "inputs": {}, "outputs": {}}]);
    let r = s.call("setGraph", json!({"id": "g1", "nodes": nodes, "cfg": cfg})).await;
    assert_eq!(r["result"], json!({}), "{r}");
    assert!(reload.try_recv().is_ok(), "engine reload not requested");
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([cfg]));
    assert_eq!(s.call("getGraph", json!({"id": "g1"})).await["result"]["nodes"], nodes);
    let dir = h.root.join("share/custom/autoLocal/graphs");
    assert_eq!(crate::primary::automation::load_graphs_from_dir(&dir).len(), 1);

    let off = json!({"id": "g1", "enable": false, "userData": {"name": "测试"}});
    assert_eq!(s.call("changeGraphConfig", off.clone()).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([off]));
    assert!(crate::primary::automation::load_graphs_from_dir(&dir).is_empty(), "disabled rule still loaded");

    assert!(s.call("setGraph", json!({"id": "../x", "nodes": [], "cfg": {"id": "../x", "enable": true}})).await["error"].is_object());
    assert!(s.call("setGraph", json!({"id": "g2", "nodes": [], "cfg": {"id": "g3", "enable": true}})).await["error"].is_object());

    let v = json!({"scope": "Rg1", "id": "v1", "type": "number", "value": 3, "userData": {"name": "计数"}});
    assert_eq!(s.call("createVar", v).await["result"], json!({}));
    assert_eq!(s.call("getVarScopeList", json!({})).await["result"]["scopes"], json!(["global", "Rg1"]));
    assert_eq!(s.call("getVarList", json!({"scope": "Rg1"})).await["result"]["v1"]["value"], 3);
    assert!(s.call("setVarValue", json!({"scope": "Rg1", "id": "v1", "value": "x"})).await["error"].is_object());
    assert_eq!(s.call("setVarValue", json!({"scope": "Rg1", "id": "v1", "value": 9})).await["result"], json!({}));
    assert_eq!(s.call("getVarValue", json!({"scope": "Rg1", "id": "v1"})).await["result"]["value"], 9);
    assert_eq!(s.call("getVarConfig", json!({"scope": "Rg1", "id": "v1"})).await["result"]["type"], "number");

    assert_eq!(s.call("deleteGraph", json!({"id": "g1"})).await["result"], json!({}));
    assert_eq!(s.call("getGraphList", json!({})).await["result"], json!([]));
    assert_eq!(s.call("getVarScopeList", json!({})).await["result"]["scopes"], json!(["global"]));
    assert_eq!(s.call("getLog", json!({"num": 0})).await["result"], "");
    assert!(s.call("getBackupList", json!({"from": "fds"})).await["error"]["message"].is_string());
    assert_eq!(s.call("noSuchApi", json!({})).await["error"]["code"], -32601);
    h.stop().await;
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
