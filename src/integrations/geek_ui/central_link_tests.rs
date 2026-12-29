use super::central_link::*;
use super::ecjpake::test_client::EcjpakeClient;
use super::*;
use crate::secondary::ROLE_SECONDARY;
use crate::store::DeviceRecord;

pub(super) struct Harness {
    pub(super) root: PathBuf,
    pub(super) port: u16,
    pub(super) bus: Arc<MipsBus>,
    pub(super) store: Arc<HubStore>,
    pub(super) role: Arc<HubRoleState>,
    pub(super) geek: Arc<GeekUiState>,
    tok: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

pub(super) async fn start(tag: &str) -> Harness {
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
    pub(super) async fn stop(self) {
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
            json!({"id": format!("n{i}"), "type": "deviceInput", "props": {"blob": hex::encode(blob)}})
        })
        .collect();
    let cfg = json!({"id": "big", "enable": true, "userData": {"name": "big"}});
    let r = a.call("setGraph", json!({"id": "big", "nodes": nodes, "cfg": cfg})).await;
    assert_eq!(r["result"], json!({}), "{}", r["error"]);
    let got = b.call("getGraph", json!({"id": "big"})).await;
    assert_eq!(got["result"]["nodes"].as_array().map(Vec::len), Some(1500));
    assert_eq!(got["result"]["nodes"][1499]["id"], "n1499");
    assert_eq!(a.call("getGraphList", json!({})).await["result"][0]["id"], "big");
    h.stop().await;
}

// ---------------------------------------------------------------------------
// Graph cfg / vars cache
// ---------------------------------------------------------------------------

fn cache_test_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xh_geek_cache_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn graph_with_name(id: &str, name: &str) -> Value {
    json!({"nodes": [], "cfg": {"id": id, "enable": true, "userData": {"name": name}}})
}

/// Wait until freshly written files count as "settled" (cacheable).
fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn names(dir: &Path) -> Vec<String> {
    list_graph_cfgs(dir)
        .unwrap()
        .iter()
        .map(|c| c["userData"]["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn graph_cache_picks_up_external_edit_and_delete() {
    let root = cache_test_dir("graphs");
    let dir = graphs_dir(&root);
    write_graph(&dir, "a", &graph_with_name("a", "first")).unwrap();
    write_graph(&dir, "b", &graph_with_name("b", "other")).unwrap();
    settle();
    assert_eq!(names(&dir), ["first", "other"]);
    assert_eq!(names(&dir), ["first", "other"], "second call is served from the cache");

    // Proof of a cache hit: same inode, same mtime, same length but different bytes stays hidden.
    let pb = dir.join("c.json");
    let plain = serde_json::to_vec(&graph_with_name("c", "AAAA")).unwrap();
    std::fs::write(&pb, &plain).unwrap();
    let mtime = std::fs::metadata(&pb).unwrap().modified().unwrap() - Duration::from_secs(5);
    let set_mtime = |t: std::time::SystemTime| std::fs::File::options().write(true).open(&pb).unwrap().set_modified(t).unwrap();
    set_mtime(mtime);
    assert_eq!(names(&dir), ["first", "other", "AAAA"]);
    std::fs::write(&pb, serde_json::to_vec(&graph_with_name("c", "BBBB")).unwrap()).unwrap();
    set_mtime(mtime);
    assert_eq!(names(&dir)[2], "AAAA", "unchanged signature keeps the cached cfg");
    // A real edit (new mtime, same length) is picked up.
    set_mtime(mtime + Duration::from_secs(2));
    assert_eq!(names(&dir)[2], "BBBB");
    // A fresh same-length in-place edit within the mtime tick is never trusted from the cache.
    std::fs::write(&pb, serde_json::to_vec(&graph_with_name("c", "CCCC")).unwrap()).unwrap();
    assert_eq!(names(&dir)[2], "CCCC");
    std::fs::write(&pb, serde_json::to_vec(&graph_with_name("c", "DDDD")).unwrap()).unwrap();
    assert_eq!(names(&dir)[2], "DDDD");

    // External edit of a compressed graph via the atomic write path.
    write_graph(&dir, "a", &graph_with_name("a", "second-edit")).unwrap();
    assert_eq!(names(&dir)[0], "second-edit");

    // Deleted graphs vanish and their cache entries are dropped.
    std::fs::remove_file(dir.join("a.jsonz")).unwrap();
    std::fs::remove_file(&pb).unwrap();
    assert_eq!(names(&dir), ["other"]);
    assert_eq!(graph_cache_paths(&dir), [dir.join("b.jsonz")]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn graph_cache_is_bounded() {
    let root = cache_test_dir("bound");
    let dir = graphs_dir(&root);
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..(MAX_GRAPHS + 20) {
        write_graph(&dir, &format!("g{i:04}"), &graph_with_name("x", "n")).unwrap();
    }
    settle();
    assert_eq!(list_graph_cfgs(&dir).unwrap().len(), MAX_GRAPHS);
    assert_eq!(list_graph_cfgs(&dir).unwrap().len(), MAX_GRAPHS);
    let n = graph_cache_paths(&dir).len();
    assert!(n <= MAX_GRAPHS, "cache holds {n} entries");
    let _ = std::fs::remove_dir_all(&root);
}

fn var_store(n: usize, tag: &str) -> VarStore {
    let mut scope = serde_json::Map::new();
    for i in 0..n {
        scope.insert(format!("v{i}"), json!({"type": "string", "value": format!("{tag}-{i}"), "userData": {"name": format!("var {i}")}}));
    }
    let mut vs = VarStore::new();
    vs.insert("global".into(), scope);
    vs
}

#[test]
fn vars_cache_follows_external_edits_and_saves() {
    let root = cache_test_dir("vars");
    assert!(load_vars(&root).unwrap().is_empty());
    save_vars(&root, &var_store(3, "one")).unwrap();
    assert_eq!(load_vars(&root).unwrap()["global"]["v1"]["value"], "one-1");
    // save_vars primes the cache, so the first load right after a write already matches.
    let path = vars_path(&root);
    assert!(vars_cached(&path));

    // External atomic replace and external in-place edit are both seen.
    let ext = path.with_extension("tmp");
    std::fs::write(&ext, serde_json::to_vec(&var_store(3, "two")).unwrap()).unwrap();
    std::fs::rename(&ext, &path).unwrap();
    assert_eq!(load_vars(&root).unwrap()["global"]["v1"]["value"], "two-1");
    settle();
    assert_eq!(load_vars(&root).unwrap()["global"]["v1"]["value"], "two-1");
    std::fs::write(&path, serde_json::to_vec(&var_store(3, "six")).unwrap()).unwrap();
    assert_eq!(load_vars(&root).unwrap()["global"]["v1"]["value"], "six-1");
    save_vars(&root, &var_store(4, "sav")).unwrap();
    assert_eq!(load_vars(&root).unwrap()["global"].len(), 4);

    // Removal and corrupt content behave as before the cache.
    std::fs::remove_file(&path).unwrap();
    assert!(load_vars(&root).unwrap().is_empty());
    std::fs::write(&path, b"{not json").unwrap();
    assert!(load_vars(&root).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore = "benchmark; run with --release --ignored --nocapture"]
fn bench_graph_list_and_vars_cache() {
    let root = cache_test_dir("bench");
    let dir = graphs_dir(&root);
    let mut rng = crate::test_rng::XorShift64::new(11);
    for i in 0..200 {
        let nodes: Vec<Value> = (0..25)
            .map(|n| {
                let mut blob = [0u8; 96];
                rng.fill_bytes(&mut blob);
                json!({"id": format!("n{n}"), "props": {"blob": hex::encode(blob)}})
            })
            .collect();
        let id = format!("g{i:03}");
        write_graph(&dir, &id, &json!({"nodes": nodes, "cfg": {"id": id, "enable": true, "userData": {"name": id}}})).unwrap();
    }
    let size = std::fs::metadata(dir.join("g000.jsonz")).unwrap().len();
    settle();
    let t = std::time::Instant::now();
    assert_eq!(list_graph_cfgs(&dir).unwrap().len(), 200);
    eprintln!("graphs: first (cold) call {:.3} ms, file ~{size} B compressed", t.elapsed().as_secs_f64() * 1e3);
    let t = std::time::Instant::now();
    for _ in 0..50 {
        assert_eq!(list_graph_cfgs(&dir).unwrap().len(), 200);
    }
    eprintln!("graphs: warm {:.3} ms/call over 50 calls", t.elapsed().as_secs_f64() * 1e3 / 50.0);

    save_vars(&root, &var_store(500, "bench")).unwrap();
    settle();
    let raw = std::fs::read(vars_path(&root)).unwrap();
    let t = std::time::Instant::now();
    for _ in 0..100 {
        let v: VarStore = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["global"].len(), 500);
    }
    eprintln!("vars: uncached read+parse equivalent {:.4} ms/call over 100 calls", t.elapsed().as_secs_f64() * 1e3 / 100.0);
    let t = std::time::Instant::now();
    for _ in 0..100 {
        assert_eq!(load_vars(&root).unwrap()["global"].len(), 500);
    }
    eprintln!("vars: warm {:.4} ms/call over 100 calls (500 vars)", t.elapsed().as_secs_f64() * 1e3 / 100.0);
    let _ = std::fs::remove_dir_all(&root);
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
            json!({"id": format!("n{i}"), "type": "deviceInput", "props": {"blob": hex::encode(blob)}})
        })
        .collect();
    let cfg = json!({"id": "fr", "enable": true, "userData": {"name": "fr"}});
    let r = s.call_fragmented("setGraph", json!({"id": "fr", "nodes": nodes, "cfg": cfg}), 3).await;
    assert_eq!(r["result"], json!({}), "{}", r["error"]);
    assert_eq!(s.call("getGraph", json!({"id": "fr"})).await["result"]["nodes"].as_array().map(Vec::len), Some(1200));

    let bad = s.call("setGraph", json!({"id": "bad", "nodes": [1], "cfg": {"id": "bad", "enable": true}})).await;
    assert!(bad["error"]["message"].as_str().unwrap().contains("Invalid nodes"), "{bad}");
    let no_type = s.call("setGraph", json!({"id": "bad", "nodes": [{"id": "x"}], "cfg": {"id": "bad", "enable": true}})).await;
    assert!(no_type["error"].is_object());
    assert!(!h.root.join("share/custom/autoLocal/graphs/bad.jsonz").exists());

    let big = "x".repeat(5000);
    let r = s.call("createVar", json!({"scope": "global", "id": "v1", "type": "string", "value": big})).await;
    assert!(r["error"].is_object(), "oversized var value accepted");
    let r = s.call("createVar", json!({"scope": "global", "id": "v1", "type": "string", "value": "ok", "userData": {"name": big}})).await;
    assert!(r["error"].is_object(), "oversized userData accepted");
    h.stop().await;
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
