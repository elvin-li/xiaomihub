use super::miio::{parse_target, LanFuture, LanIo, LanTarget, MiioLan, CODE_OFFLINE};
use super::*;
use crate::ble::mesh_proxy::MeshCmdEnvelope;
use crate::integrations::unihome_link::LinkVal;
use crate::primary::geek::device::{DeviceIo, NativeDeviceIo};
use crate::primary::geek::harness::{node, Harness};
use crate::primary::geek::signal::Val;
use protocols_core::miio::MiioCrypto;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const TOKEN: &str = "00112233445566778899aabbccddeeff";

// ---------------------------------------------------------------------- fakes

struct FakeDir(HashMap<String, DevInfo>);

impl FakeDir {
    fn with(entries: &[(&str, &str, &str, &str)]) -> Arc<Self> {
        Arc::new(Self(
            entries
                .iter()
                .map(|(did, ct, ip, token)| {
                    (did.to_string(), DevInfo { connect_type: ct.to_string(), ip: ip.to_string(), token: token.to_string() })
                })
                .collect(),
        ))
    }
}

impl DeviceDirectory for FakeDir {
    fn lookup(&self, did: &str) -> Option<DevInfo> {
        self.0.get(did).cloned()
    }
}

/// Scripted LAN backend: records `(ip, method, params)` and answers with `reply`.
struct FakeLan {
    calls: Mutex<Vec<(String, &'static str, Value)>>,
    reply: Mutex<Result<Value, NodeError>>,
    n: AtomicUsize,
}

impl FakeLan {
    fn new(reply: Result<Value, NodeError>) -> Arc<Self> {
        Arc::new(Self { calls: Mutex::new(Vec::new()), reply: Mutex::new(reply), n: AtomicUsize::new(0) })
    }

    fn set_reply(&self, r: Result<Value, NodeError>) {
        *self.reply.lock().unwrap() = r;
    }

    fn calls(&self) -> Vec<(String, &'static str, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

impl LanIo for FakeLan {
    fn call(&self, target: LanTarget, method: &'static str, params: Value, _t: Duration) -> LanFuture {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.calls.lock().unwrap().push((target.ip.to_string(), method, params));
        let r = self.reply.lock().unwrap().clone();
        Box::pin(async move { r })
    }
}

/// Mesh bus whose single consumer answers every command with `reply` and reports the ops.
fn mesh_with_responder(reply: Result<(), &'static str>) -> (Arc<MeshCommandBus>, tokio::task::JoinHandle<Vec<MeshOp>>) {
    let bus = MeshCommandBus::new();
    let (tx, mut rx) = mpsc::channel::<MeshCmdEnvelope>(8);
    bus.attach(Some(tx));
    let task = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(env) = rx.recv().await {
            seen.push(env.op.clone());
            if let Some(r) = env.reply {
                let _ = r.send(reply.map_err(|m| anyhow::anyhow!(m)));
            }
        }
        seen
    });
    (bus, task)
}

fn router(mesh: Arc<MeshCommandBus>, link: Arc<UniHomeLinkHub>, dir: Arc<FakeDir>, lan: Arc<FakeLan>) -> Arc<AppMsgRouter> {
    AppMsgRouter::new(mesh, link, Some(dir), lan)
}

fn dir() -> Arc<FakeDir> {
    FakeDir::with(&[
        ("mesh1", "16", "", ""),
        ("ble1", "6", "", ""),
        ("wifi1", "0", "192.168.1.20", TOKEN),
        ("wifi2", "8", "10.0.0.5", TOKEN),
        ("wire1", "12", "192.168.1.21", TOKEN),
        ("wire2", "23", "192.168.1.22", TOKEN),
        ("notoken", "0", "192.168.1.23", ""),
        ("public", "0", "8.8.8.8", TOKEN),
        ("group1", "17", "", ""),
        ("zb1", "3", "", ""),
    ])
}

fn req(did: &str, method: &str, params: Value) -> Vec<u8> {
    json!({"type":"iot","params":{"did":did,"RPC":{"method":method,"params":params},"from":"autoLocal:g1"}}).to_string().into_bytes()
}

async fn rpc(r: &Arc<AppMsgRouter>, payload: Vec<u8>) -> Value {
    r.handle_rpc_req(&payload).await
}

// ---------------------------------------------------------------------- route table

#[tokio::test(flavor = "current_thread")]
async fn connection_types_pick_their_route() {
    let (mesh, task) = mesh_with_responder(Ok(()));
    let lan = FakeLan::new(Ok(json!([{"did":"x","siid":2,"piid":1,"code":0}])));
    let r = router(mesh.clone(), UniHomeLinkHub::new(), dir(), lan.clone());
    let set = |did: &str| DeviceOp::SetProperty { did: did.into(), siid: 2, piid: 1, value: json!(true) };
    // BLE Mesh (16), BLE (6) and an unknown device go to the mesh bus.
    for did in ["mesh1", "ble1", "no-record"] {
        assert!(r.exec(set(did)).await.is_ok(), "{did}");
    }
    assert!(lan.calls().is_empty());
    // Wi-Fi (0), BLE+Wi-Fi (8), wireline (12, 23) go to miIO of their own IP.
    for did in ["wifi1", "wifi2", "wire1", "wire2"] {
        assert!(r.exec(set(did)).await.is_ok(), "{did}");
    }
    let ips: Vec<_> = lan.calls().into_iter().map(|c| c.0).collect();
    assert_eq!(ips, ["192.168.1.20", "10.0.0.5", "192.168.1.21", "192.168.1.22"]);
    mesh.attach(None);
    let seen = task.await.unwrap();
    assert_eq!(seen.len(), 3);
    assert!(matches!(&seen[0], MeshOp::Set { did, .. } if did == "mesh1"));
}

#[tokio::test(flavor = "current_thread")]
async fn unroutable_devices_fail_with_official_codes() {
    let lan = FakeLan::new(Ok(json!([])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let set = |did: &str| DeviceOp::SetProperty { did: did.into(), siid: 2, piid: 1, value: json!(1) };
    for (did, code) in [("notoken", -206_003), ("public", -206_003), ("group1", -206_001), ("zb1", -206_001)] {
        assert_eq!(r.exec(set(did)).await.unwrap_err().code, code, "{did}");
    }
    assert!(lan.calls().is_empty(), "nothing is sent for an unusable route");
    // Over the wire these are error objects, not per-property codes.
    let reply = rpc(&r, req("zb1", "set_properties", json!([{"did":"zb1","siid":2,"piid":1,"value":1}]))).await;
    assert_eq!(reply["error"]["code"], -206_001);
    assert!(reply.get("result").is_none());
}

#[test]
fn lan_targets_must_be_lan_addresses_with_a_hex_token() {
    assert!(parse_target("192.168.1.2", TOKEN).is_some());
    assert!(parse_target(" 172.16.0.9 ", TOKEN).is_some());
    assert!(parse_target("169.254.1.1", TOKEN).is_some());
    for ip in ["8.8.8.8", "0.0.0.0", "224.0.0.1", "255.255.255.255", "", "fe80::1", "host.local"] {
        assert!(parse_target(ip, TOKEN).is_none(), "{ip}");
    }
    for tok in ["", "00", "zz112233445566778899aabbccddeeff", &TOKEN[..30], &format!("{TOKEN}00")] {
        assert!(parse_target("192.168.1.2", tok).is_none(), "{tok}");
    }
    let dbg = format!("{:?}", parse_target("192.168.1.2", TOKEN).unwrap());
    assert!(dbg.contains("REDACTED") && !dbg.contains("0011"), "{dbg}");
}

// ---------------------------------------------------------------------- rpcReq

#[tokio::test(flavor = "current_thread")]
async fn set_properties_replies_with_the_official_result_item() {
    let (mesh, _task) = mesh_with_responder(Ok(()));
    let r = router(mesh, UniHomeLinkHub::new(), dir(), FakeLan::new(Ok(Value::Null)));
    let reply = rpc(&r, req("mesh1", "set_properties", json!([{"did":"mesh1","siid":2,"piid":1,"value":true}]))).await;
    assert_eq!(reply, json!({"result":[{"did":"mesh1","siid":2,"piid":1,"code":0}]}));
    // The RPC id is echoed.
    let body = json!({"type":"iot","params":{"did":"mesh1","RPC":{"id":7,"method":"set_properties","params":[{"did":"mesh1","siid":2,"piid":1,"value":1}]}}});
    assert_eq!(r.handle_rpc_req(body.to_string().as_bytes()).await["id"], 7);
}

#[tokio::test(flavor = "current_thread")]
async fn device_failures_are_per_property_codes() {
    // Offline mesh device: a result item with -704002023, not an error object.
    let (mesh, _t) = mesh_with_responder(Err("device offline"));
    let lan = FakeLan::new(Err(NodeError::with_code(CODE_OFFLINE, "device offline (no miio reply)")));
    let r = router(mesh, UniHomeLinkHub::new(), dir(), lan);
    for did in ["mesh1", "wifi1"] {
        let reply = rpc(&r, req(did, "set_properties", json!([{"did":did,"siid":2,"piid":1,"value":true}]))).await;
        assert_eq!(reply, json!({"result":[{"did":did,"siid":2,"piid":1,"code":-704_002_023}]}), "{did}");
    }
    let reply = rpc(&r, req("mesh1", "action", json!({"did":"mesh1","siid":3,"aiid":1,"in":[]}))).await;
    assert_eq!(reply, json!({"result":{"code":-704_002_023}}));
    let reply = rpc(&r, req("wifi1", "get_properties", json!([{"did":"wifi1","siid":2,"piid":1}]))).await;
    assert_eq!(reply, json!({"result":[{"did":"wifi1","siid":2,"piid":1,"code":-704_002_023}]}));
}

#[tokio::test(flavor = "current_thread")]
async fn batches_return_one_item_per_property_in_order() {
    let (mesh, _t) = mesh_with_responder(Ok(()));
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":2,"code":-4004}])));
    let r = router(mesh, UniHomeLinkHub::new(), dir(), lan.clone());
    let items = json!([
        {"did":"mesh1","siid":2,"piid":1,"value":true},
        {"did":"wifi1","siid":2,"piid":2,"value":9},
        {"did":"zb1","siid":2,"piid":3,"value":1},
        {"did":"mesh1","siid":300,"piid":1,"value":1}
    ]);
    let reply = rpc(&r, req("mesh1", "set_properties", items)).await;
    assert_eq!(
        reply,
        json!({"result":[
            {"did":"mesh1","siid":2,"piid":1,"code":0},
            {"did":"wifi1","siid":2,"piid":2,"code":-4004},
            {"did":"zb1","siid":2,"piid":3,"value":1,"code":-206_001},
            {"did":"mesh1","siid":300,"piid":1,"value":1,"code":-10_002}
        ]})
    );
    // Oversized and empty batches are refused.
    let big: Vec<Value> = (0..65).map(|i| json!({"did":"mesh1","siid":2,"piid":i,"value":1})).collect();
    assert_eq!(rpc(&r, req("mesh1", "set_properties", json!(big))).await["error"]["code"], -10_002);
    assert_eq!(rpc(&r, req("mesh1", "set_properties", json!([]))).await["error"]["code"], -10_002);
}

#[tokio::test(flavor = "current_thread")]
async fn actions_carry_inputs_to_each_route() {
    let (mesh, task) = mesh_with_responder(Ok(()));
    let lan = FakeLan::new(Ok(json!({"code":0,"out":[1]})));
    let r = router(mesh.clone(), UniHomeLinkHub::new(), dir(), lan.clone());
    let ins = json!([{"piid":1,"value":7},{"piid":2,"value":true}]);
    let reply = rpc(&r, req("mesh1", "action", json!({"did":"mesh1","siid":3,"aiid":4,"in":ins}))).await;
    assert_eq!(reply, json!({"result":{"code":0}}));
    let reply = rpc(&r, req("wifi1", "action", json!({"did":"wifi1","siid":3,"aiid":4,"in":ins}))).await;
    assert_eq!(reply, json!({"result":{"code":0,"out":[1]}}));
    let (ip, method, params) = lan.calls().remove(0);
    assert_eq!((ip.as_str(), method), ("192.168.1.20", "action"));
    assert_eq!(params, json!({"did":"wifi1","siid":3,"aiid":4,"in":ins}));
    mesh.attach(None);
    let seen = task.await.unwrap();
    assert!(matches!(&seen[..], [MeshOp::Action { siid: 3, aiid: 4, in_params, .. }] if *in_params == vec![json!(7), json!(true)]));
}

#[tokio::test(flavor = "current_thread")]
async fn bad_requests_get_error_objects() {
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), FakeLan::new(Ok(Value::Null)));
    let code = |v: Value| v["error"]["code"].as_i64().unwrap();
    assert_eq!(code(r.handle_rpc_req(b"not json").await), -10_002);
    assert_eq!(code(r.handle_rpc_req(br#"{"type":"broadcast","params":{}}"#).await), -10_002);
    assert_eq!(code(r.handle_rpc_req(br#"{"type":"iot","params":{"RPC":{"method":"action","params":{}}}}"#).await), -10_002);
    assert_eq!(code(rpc(&r, req("mesh1", "get_properties_v3", json!([{"did":"mesh1","iid":"x"}]))).await), -10_001);
    assert_eq!(code(rpc(&r, req("mesh1", "reboot", json!([]))).await), -10_001);
    assert_eq!(code(rpc(&r, req("mesh1", "set_properties", json!([{"did":"mesh1","siid":2,"piid":1}]))).await), -10_002);
    assert_eq!(code(rpc(&r, req("mesh1", "set_properties", json!([{"did":"mesh1","siid":"2","piid":1,"value":1}]))).await), -10_002);
    assert_eq!(code(rpc(&r, req("mesh1", "action", json!({"did":"mesh1","siid":2}))).await), -10_002);
}

#[tokio::test(flavor = "current_thread")]
async fn the_dag_daemons_flat_payload_is_accepted() {
    let (mesh, task) = mesh_with_responder(Ok(()));
    let r = router(mesh.clone(), UniHomeLinkHub::new(), dir(), FakeLan::new(Ok(Value::Null)));
    let flat = br#"{"method":"set_properties","did":"mesh1","params":[{"did":"mesh1","siid":2,"piid":1,"value":true}]}"#;
    assert_eq!(r.handle_rpc_req(flat).await, json!({"result":[{"did":"mesh1","siid":2,"piid":1,"code":0}]}));
    // A DAG node that is not a device RPC is refused instead of acted on.
    assert_eq!(r.handle_rpc_req(br#"{"method":"dly_fire","did":"mesh1"}"#).await["error"]["code"], -10_001);
    mesh.attach(None);
    assert_eq!(task.await.unwrap().len(), 1);
}

// ---------------------------------------------------------------------- get

#[tokio::test(flavor = "current_thread")]
async fn mesh_get_answers_from_the_link_cache_then_asks_the_mesh() {
    let link = UniHomeLinkHub::new();
    link.publish_mesh_props("mesh1", &[(2, 1, LinkVal::Bool(true))]);
    let (mesh, task) = mesh_with_responder(Ok(()));
    let r = router(mesh.clone(), link, dir(), FakeLan::new(Ok(Value::Null)));
    let get = |siid: u64, piid: u64, skip: bool| {
        json!({"type":"iot","params":{"did":"mesh1","siid":siid,"piid":piid},"options":{"skipCloudGet":skip}}).to_string().into_bytes()
    };
    for skip in [true, false] {
        let reply = r.handle_get(&get(2, 1, skip)).await;
        assert_eq!(reply["value"], true);
        assert!(reply["ts"].as_i64().unwrap() > 0);
    }
    // Cold property: one mesh read, then the failure is reported.
    let reply = r.handle_get(&get(2, 9, true)).await;
    assert_eq!(reply["error"]["code"], -10_001);
    mesh.attach(None);
    let seen = task.await.unwrap();
    assert!(matches!(&seen[..], [MeshOp::Get { did, siid: 2, piid: 9 }] if did == "mesh1"));
}

#[tokio::test(flavor = "current_thread")]
async fn lan_get_reads_live_and_caches_briefly() {
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value":42}])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let get = |skip: bool| json!({"type":"iot","params":{"did":"wifi1","siid":2,"piid":1},"options":{"skipCloudGet":skip}}).to_string().into_bytes();
    assert_eq!(r.handle_get(&get(true)).await["value"], 42);
    // A second read inside the cache window does not touch the device; skipCloudGet changes nothing.
    assert_eq!(r.handle_get(&get(false)).await["value"], 42);
    assert_eq!(lan.calls().len(), 1);
    assert_eq!(lan.calls()[0].1, "get_properties");
    assert_eq!(lan.calls()[0].2, json!([{"did":"wifi1","siid":2,"piid":1}]));
    // Through rpcReq the same read is a result item.
    let reply = rpc(&r, req("wifi1", "get_properties", json!([{"did":"wifi1","siid":2,"piid":1}]))).await;
    assert_eq!(reply, json!({"result":[{"did":"wifi1","siid":2,"piid":1,"code":0,"value":42}]}));
}

#[tokio::test(flavor = "current_thread")]
async fn lan_get_reports_device_codes_and_missing_values() {
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":-4001}])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let reply = rpc(&r, req("wifi1", "get_properties", json!([{"did":"wifi1","siid":2,"piid":1}]))).await;
    assert_eq!(reply["result"][0]["code"], -4001);
    assert!(reply["result"][0].get("value").is_none());
    lan.set_reply(Ok(json!([])));
    let io = NativeDeviceIo::new(r);
    let e = io.call(DeviceOp::GetProperty { did: "wifi1".into(), siid: 2, piid: 1, skip_cloud: true }).await.unwrap_err();
    assert_eq!(e.code, CODE_PROP_UNAVAILABLE);
}

#[tokio::test(flavor = "current_thread")]
async fn get_rejects_bad_payloads() {
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), FakeLan::new(Ok(Value::Null)));
    for body in [
        br#"{"type":"iot","params":{"did":"mesh1","iid":"1.2"}}"#.as_slice(),
        br#"{"type":"iot","params":{"siid":2,"piid":1}}"#,
        br#"{"type":"x","params":{"did":"d","siid":2,"piid":1}}"#,
        b"[]",
    ] {
        assert_eq!(r.handle_get(body).await["error"]["code"], -10_002, "{}", String::from_utf8_lossy(body));
    }
    let routed = br#"{"type":"iot","params":{"did":"zb1","siid":2,"piid":1}}"#;
    assert_eq!(r.handle_get(routed).await["error"]["code"], -206_001);
}

// ---------------------------------------------------------------------- real miIO client

/// Fake miIO device on loopback: answers HELLO and one JSON-RPC per frame through `handler`.
async fn fake_miio_device(
    token: &str,
    handler: impl Fn(&Value) -> Option<Value> + Send + 'static,
) -> (u16, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let crypto = MiioCrypto::new(&hex::decode(token).unwrap()).unwrap();
    let h = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
            if n == 32 {
                let mut hello = [0xFFu8; 32];
                hello[..4].copy_from_slice(&[0x21, 0x31, 0x00, 0x20]);
                hello[4..12].copy_from_slice(&0x1234_5678u64.to_be_bytes());
                hello[12..16].copy_from_slice(&1000u32.to_be_bytes());
                let _ = sock.send_to(&hello, from).await;
                continue;
            }
            let Ok((did, stamp, plain)) = crypto.unpack(&buf[..n]) else { continue };
            assert_eq!(did, 0x1234_5678, "requests carry the device id from HELLO");
            assert!(stamp >= 1000, "requests carry the device stamp");
            let req: Value = serde_json::from_slice(&plain).unwrap();
            if let Some(mut reply) = handler(&req) {
                reply["id"] = req["id"].clone();
                let pkt = crypto.pack(did, stamp + 1, reply.to_string().as_bytes()).unwrap();
                let _ = sock.send_to(&pkt, from).await;
            }
        }
    });
    (port, h)
}

fn target(token: &str) -> LanTarget {
    parse_target("127.0.0.1", token).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn miio_client_speaks_set_get_and_action_to_a_device() {
    let (port, dev) = fake_miio_device(TOKEN, |req| match req["method"].as_str()? {
        "set_properties" => {
            let p = &req["params"][0];
            Some(json!({"result":[{"did":p["did"],"siid":p["siid"],"piid":p["piid"],"code":0}]}))
        }
        "get_properties" => {
            let p = &req["params"][0];
            Some(json!({"result":[{"did":p["did"],"siid":p["siid"],"piid":p["piid"],"code":0,"value":55}]}))
        }
        "action" => Some(json!({"result":{"code":0,"out":[req["params"]["in"][0]["value"]]}})),
        "boom" => Some(json!({"error":{"code":-9999,"message":"user ack timeout"}})),
        _ => None,
    })
    .await;
    let lan = MiioLan::with_port(port);
    let t = Duration::from_secs(3);
    let set = lan.call(target(TOKEN), "set_properties", json!([{"did":"d","siid":2,"piid":1,"value":true}]), t).await.unwrap();
    assert_eq!(set, json!([{"did":"d","siid":2,"piid":1,"code":0}]));
    let get = lan.call(target(TOKEN), "get_properties", json!([{"did":"d","siid":2,"piid":3}]), t).await.unwrap();
    assert_eq!(get[0]["value"], 55);
    let act = lan.call(target(TOKEN), "action", json!({"did":"d","siid":3,"aiid":1,"in":[{"piid":1,"value":8}]}), t).await.unwrap();
    assert_eq!(act, json!({"code":0,"out":[8]}));
    let e = lan.call(target(TOKEN), "boom", json!([]), t).await.unwrap_err();
    assert_eq!((e.code, e.message.as_deref()), (-9999, Some("user ack timeout")));
    dev.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn miio_client_reports_offline_for_silent_and_wrong_token_devices() {
    // Silent device: HELLO is answered, the RPC never is.
    let (port, dev) = fake_miio_device(TOKEN, |_| None).await;
    let lan = MiioLan::with_port(port);
    let e = lan.call(target(TOKEN), "get_properties", json!([]), Duration::from_millis(400)).await.unwrap_err();
    assert_eq!(e.code, CODE_OFFLINE);
    dev.abort();
    // Wrong token: the device cannot decrypt the request and stays silent.
    let (port, dev) = fake_miio_device(TOKEN, |_| Some(json!({"result":[]}))).await;
    let lan = MiioLan::with_port(port);
    let wrong = "ffeeddccbbaa99887766554433221100";
    let e = lan.call(target(wrong), "get_properties", json!([]), Duration::from_millis(400)).await.unwrap_err();
    assert_eq!(e.code, CODE_OFFLINE);
    dev.abort();
    // Nothing listens at all: not even HELLO.
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lan = MiioLan::with_port(dead.local_addr().unwrap().port());
    let t0 = Instant::now();
    let e = lan.call(target(TOKEN), "get_properties", json!([]), Duration::from_millis(300)).await.unwrap_err();
    assert_eq!(e.code, CODE_OFFLINE);
    assert!(t0.elapsed() < Duration::from_secs(2), "the call honours its timeout");
}

#[tokio::test(flavor = "current_thread")]
async fn miio_actions_are_sent_once_and_sets_may_be_resent() {
    let sets = Arc::new(AtomicUsize::new(0));
    let acts = Arc::new(AtomicUsize::new(0));
    let (s2, a2) = (Arc::clone(&sets), Arc::clone(&acts));
    let (port, dev) = fake_miio_device(TOKEN, move |req| {
        match req["method"].as_str()? {
            "set_properties" => s2.fetch_add(1, Ordering::SeqCst),
            _ => a2.fetch_add(1, Ordering::SeqCst),
        };
        None
    })
    .await;
    let lan = MiioLan::with_port(port);
    let _ = lan.call(target(TOKEN), "set_properties", json!([]), Duration::from_millis(500)).await;
    let _ = lan.call(target(TOKEN), "action", json!({}), Duration::from_millis(300)).await;
    assert_eq!(sets.load(Ordering::SeqCst), 2, "an unanswered set is repeated once");
    assert_eq!(acts.load(Ordering::SeqCst), 1, "an unanswered action is never repeated");
    dev.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn router_drives_a_real_miio_device_end_to_end() {
    let (port, dev) = fake_miio_device(TOKEN, |req| match req["method"].as_str()? {
        "set_properties" => Some(json!({"result":[{"did":req["params"][0]["did"],"siid":2,"piid":1,"code":0}]})),
        "get_properties" => Some(json!({"result":[{"did":"lamp","siid":2,"piid":1,"code":0,"value":false}]})),
        _ => None,
    })
    .await;
    let dir = FakeDir::with(&[("lamp", "0", "127.0.0.1", TOKEN)]);
    let r = AppMsgRouter::new(MeshCommandBus::new(), UniHomeLinkHub::new(), Some(dir), MiioLan::with_port(port));
    let reply = rpc(&r, req("lamp", "set_properties", json!([{"did":"lamp","siid":2,"piid":1,"value":true}]))).await;
    assert_eq!(reply, json!({"result":[{"did":"lamp","siid":2,"piid":1,"code":0}]}));
    let reply = r.handle_get(br#"{"type":"iot","params":{"did":"lamp","siid":2,"piid":1},"options":{"skipCloudGet":true}}"#).await;
    assert_eq!(reply["value"], false);
    dev.abort();
}

// ---------------------------------------------------------------------- bus service

async fn start_service(
    bus: &Arc<MipsBus>,
    r: &Arc<AppMsgRouter>,
    fence: Option<(Arc<HubRoleState>, u64)>,
) -> (CancellationToken, tokio::task::JoinHandle<Result<()>>) {
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_appmsg_service_fenced(Arc::clone(bus), Arc::clone(r), fence, cancel.clone()));
    for _ in 0..100 {
        if bus.counts().1 >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    (cancel, task)
}

#[tokio::test(flavor = "current_thread")]
async fn service_answers_rpc_get_and_published_requests() {
    let bus = Arc::new(MipsBus::new());
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value":3}])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let (cancel, task) = start_service(&bus, &r, None).await;

    let set = req("wifi1", "set_properties", json!([{"did":"wifi1","siid":2,"piid":1,"value":1}]));
    let out = bus.call_rpc(TOPIC_RPC_REQ, set, Duration::from_secs(2)).await.unwrap();
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["result"][0]["code"], 0);
    let get = br#"{"type":"iot","params":{"did":"wifi1","siid":2,"piid":1},"options":{"skipCloudGet":true}}"#.to_vec();
    let out = bus.call_rpc(TOPIC_GET, get, Duration::from_secs(2)).await.unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap()["value"], 3);

    // The DAG daemon publishes without waiting for a reply; the request still runs.
    let before = lan.calls().len();
    bus.publish(TOPIC_RPC_REQ, br#"{"method":"set_properties","did":"wifi2","params":[{"did":"wifi2","siid":2,"piid":1,"value":1}]}"#.to_vec());
    for _ in 0..100 {
        if lan.calls().len() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(lan.calls().last().unwrap().0, "10.0.0.5");

    cancel.cancel();
    task.await.unwrap().unwrap();
    assert_eq!(bus.counts().1, 0, "handlers are unregistered on stop");
}

#[tokio::test(flavor = "current_thread")]
async fn published_actions_wait_for_capacity_but_rpc_callers_get_busy() {
    let lan = FakeLan::new(Ok(json!([{ "code": 0 }])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let gate = Arc::new(Semaphore::new(0));
    let mut tasks = JoinSet::new();
    let set = req("wifi1", "set_properties", json!([{"did":"wifi1","siid":2,"piid":1,"value":1}]));

    spawn_request(&mut tasks, &gate, &r, &None, set.clone(), None, false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(lan.calls().is_empty(), "queued publish ran without capacity");

    let (tx, rx) = tokio::sync::oneshot::channel();
    spawn_request(&mut tasks, &gate, &r, &None, set, Some(tx), false);
    let busy: Value = serde_json::from_slice(&rx.await.unwrap()).unwrap();
    assert_eq!(busy["error"]["code"], CODE_BUSY, "RPC caller did not get busy");

    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(1), tasks.join_next()).await.expect("queued action finishes");
    assert_eq!(lan.calls().len(), 1, "queued publish was dropped");
}

#[tokio::test(flavor = "current_thread")]
async fn service_refuses_requests_outside_the_primary_fence() {
    let bus = Arc::new(MipsBus::new());
    let lan = FakeLan::new(Ok(json!([])));
    let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (cancel, task) = start_service(&bus, &r, Some((Arc::clone(&role), role.epoch()))).await;
    role.set(crate::secondary::ROLE_SECONDARY);
    let set = req("wifi1", "set_properties", json!([{"did":"wifi1","siid":2,"piid":1,"value":1}]));
    let out = bus.call_rpc(TOPIC_RPC_REQ, set.clone(), Duration::from_secs(2)).await.unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap()["error"]["message"], "stale primary role");
    bus.publish(TOPIC_RPC_REQ, set);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(lan.calls().is_empty(), "a request after losing the role reaches no device");
    cancel.cancel();
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------- geek engine -> service -> routes

/// Run the device requests the engine queued through `io` and hand the replies back.
async fn pump(h: &mut Harness, io: &Arc<NativeDeviceIo>) {
    for _ in 0..20 {
        let reqs = h.engine.take_device_requests();
        if reqs.is_empty() {
            return;
        }
        for req in reqs {
            let res = io.call(req.op.clone()).await;
            h.engine.complete_device(&req, res);
        }
    }
}

fn output_graph(did: &str) -> Vec<Value> {
    vec![
        node("o", "deviceOutput", json!({"did": did, "siid": 2, "piid": 1, "value": true}), json!({"trigger": null}), json!({"output": []})),
        node("g", "deviceGet", json!({"did": did, "siid": 2, "piid": 1, "dtype": "int", "operator": ">", "v1": 20}), json!({"input": null}), json!({"output": [], "output2": []})),
    ]
}

#[tokio::test(flavor = "current_thread")]
async fn geek_device_output_reaches_the_mesh_and_the_lan_route() {
    let (mesh, task) = mesh_with_responder(Ok(()));
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0}])));
    let io = NativeDeviceIo::new(router(mesh.clone(), UniHomeLinkHub::new(), dir(), lan.clone()));
    for (did, via_lan) in [("mesh1", false), ("wifi1", true)] {
        let mut h = Harness::new();
        h.engine.add_graph(&json!({"id": "g", "nodes": output_graph(did)}), None).unwrap();
        h.take_log();
        h.engine.set_state("g", "o", "trigger", Val::SIGNAL, 0);
        pump(&mut h, &io).await;
        let log = h.log_lines();
        assert!(log.contains(&"|i|g|o|[true]".to_string()), "{did}: {log:?}");
        assert!(log.contains(&"|i|g|o|success".to_string()), "{did}: {log:?}");
        assert_eq!(lan.calls().is_empty(), !via_lan, "{did}");
    }
    assert_eq!(lan.calls()[0].1, "set_properties");
    mesh.attach(None);
    let seen = task.await.unwrap();
    assert!(matches!(&seen[..], [MeshOp::Set { did, siid: 2, piid: 1, ack: true, .. }] if did == "mesh1"));
}

#[tokio::test(flavor = "current_thread")]
async fn geek_device_output_to_an_offline_device_logs_the_official_code() {
    let (mesh, _t) = mesh_with_responder(Err("device offline"));
    let io = NativeDeviceIo::new(router(mesh, UniHomeLinkHub::new(), dir(), FakeLan::new(Ok(Value::Null))));
    let mut h = Harness::new();
    h.engine.add_graph(&json!({"id": "g", "nodes": output_graph("mesh1")}), None).unwrap();
    h.take_log();
    h.engine.set_state("g", "o", "trigger", Val::SIGNAL, 0);
    pump(&mut h, &io).await;
    let log = h.log_lines();
    assert!(log.iter().any(|l| l.starts_with("|e|g|o|-704002023|")), "{log:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn geek_device_get_reads_through_the_lan_route() {
    let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value":25}])));
    let io = NativeDeviceIo::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()));
    let mut h = Harness::new();
    h.engine.add_graph(&json!({"id": "g", "nodes": output_graph("wifi1")}), None).unwrap();
    h.take_log();
    h.engine.set_state("g", "g", "input", Val::SIGNAL, 0);
    pump(&mut h, &io).await;
    let log = h.log_lines();
    assert!(log.contains(&"|i|g|g|25".to_string()), "{log:?}");
    assert_eq!(lan.calls()[0].1, "get_properties");
}

// ---------------------------------------------------------------------- unknown_method

#[tokio::test(flavor = "current_thread")]
async fn legacy_unknown_method_results_are_method_not_found_errors() {
    use super::miio::{is_unknown_method, CODE_METHOD_NOT_FOUND};
    assert!(is_unknown_method(&json!("unknown_method")));
    assert!(is_unknown_method(&json!(["unknown_method"])));
    assert!(!is_unknown_method(&json!(["ok"])));
    assert!(!is_unknown_method(&json!([{"code": 0}])));
    let (port, dev) = fake_miio_device(TOKEN, |req| match req["method"].as_str()? {
        "get_properties" => Some(json!({"result": "unknown_method"})),
        "set_properties" => Some(json!({"result": ["unknown_method"]})),
        "get_status" => Some(json!({"result": [{"state": 8}]})),
        _ => None,
    })
    .await;
    let lan = MiioLan::with_port(port);
    let t = Duration::from_secs(3);
    let e = lan.call(target(TOKEN), "get_properties", json!([{"did":"v","siid":2,"piid":1}]), t).await.unwrap_err();
    assert_eq!((e.code, e.message.as_deref()), (CODE_METHOD_NOT_FOUND, Some("unknown_method")));
    let e = lan.call(target(TOKEN), "set_properties", json!([]), t).await.unwrap_err();
    assert_eq!(e.code, CODE_METHOD_NOT_FOUND);
    assert_eq!(lan.call(target(TOKEN), "get_status", json!([]), t).await.unwrap(), json!([{"state": 8}]));
    // Through the router it is a per-property device code, never a success.
    let dir = FakeDir::with(&[("vac", "0", "127.0.0.1", TOKEN)]);
    let r = AppMsgRouter::new(MeshCommandBus::new(), UniHomeLinkHub::new(), Some(dir), lan);
    let reply = rpc(&r, req("vac", "get_properties", json!([{"did":"vac","siid":2,"piid":1}]))).await;
    assert_eq!(reply["result"][0]["code"], CODE_METHOD_NOT_FOUND, "{reply}");
    dev.abort();
}

// ---------------------------------------------------------------------- LAN poller

mod poller {
    use super::super::miio::CODE_METHOD_NOT_FOUND;
    use super::super::poll::{run_lan_poller, LanPoller, PollConfig, TOPIC_NOTIFY_PREFIX};
    use super::*;
    use tokio::time::Instant as TInstant;

    fn cfg() -> PollConfig {
        PollConfig { timeout: Duration::from_millis(500), ..PollConfig::default() }
    }

    fn keys(k: &[(&str, u32, u32)]) -> Vec<PropKey> {
        k.iter().map(|(d, s, p)| (d.to_string(), *s, *p)).collect()
    }

    fn val(v: Value) -> Result<Value, NodeError> {
        Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value": v}]))
    }

    /// Long enough that any jittered period (interval ± 20 %) has passed.
    fn later(t: TInstant, n: u32) -> TInstant {
        t + Duration::from_secs(13) * n
    }

    #[test]
    fn config_defaults_and_env_overrides() {
        let d = PollConfig::default();
        assert_eq!((d.interval, d.max_devices, d.jitter_pct), (Duration::from_secs(2), 16, 20));
        assert_eq!((d.watchdog, d.backoff_base), (Duration::from_secs(60), Duration::from_secs(10)));
        assert_eq!(PollConfig::from_vars(None, None), Some(d.clone()));
        assert_eq!(PollConfig::from_vars(Some("0"), None), None, "0 turns polling off");
        assert_eq!(PollConfig::from_vars(Some("1"), Some("0")).unwrap().interval, Duration::from_secs(2));
        assert_eq!(PollConfig::from_vars(Some("30"), Some("4")).unwrap().max_devices, 4);
        assert_eq!(PollConfig::from_vars(Some("x"), Some("9999")).unwrap().max_devices, 256);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn first_read_is_a_baseline_and_only_changes_are_published() {
        let lan = FakeLan::new(val(json!(20)));
        let mut p = LanPoller::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()), cfg());
        let k = keys(&[("wifi1", 2, 1)]);
        let t0 = TInstant::now();
        assert!(p.poll_due(&k, t0).await.is_empty(), "baseline");
        assert_eq!(lan.calls()[0].1, "get_properties");
        assert_eq!(lan.calls()[0].2, json!([{"did":"wifi1","siid":2,"piid":1}]));
        // Not due yet: no device traffic.
        assert!(p.poll_due(&k, t0 + Duration::from_secs(1)).await.is_empty());
        assert_eq!(lan.calls().len(), 1);
        // Unchanged value: read, nothing published.
        assert!(p.poll_due(&k, later(t0, 1)).await.is_empty());
        assert_eq!(lan.calls().len(), 2);
        // Changed: the official notify payload.
        lan.set_reply(val(json!(25)));
        let out = p.poll_due(&k, later(t0, 2)).await;
        assert_eq!(out, vec![json!({"did":"wifi1","siid":2,"piid":1,"value":25,"type":"property","origin":"lanPoll"})]);
        // A per-property failure keeps the last value and publishes nothing.
        lan.set_reply(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":-704_030_013}])));
        assert!(p.poll_due(&k, later(t0, 3)).await.is_empty());
        lan.set_reply(val(json!(25)));
        assert!(p.poll_due(&k, later(t0, 4)).await.is_empty(), "same value as before the failed read");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn properties_of_one_device_are_read_in_one_batch() {
        let lan = FakeLan::new(Ok(json!([
            {"did":"wifi1","siid":2,"piid":1,"code":0,"value":true},
            {"did":"wifi1","siid":3,"piid":4,"code":0,"value":7},
        ])));
        let mut p = LanPoller::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()), cfg());
        let k = keys(&[("wifi1", 3, 4), ("wifi1", 2, 1), ("wifi1", 2, 1)]);
        p.poll_due(&k, TInstant::now()).await;
        let calls = lan.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].2, json!([{"did":"wifi1","siid":2,"piid":1},{"did":"wifi1","siid":3,"piid":4}]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn offline_devices_back_off_and_recover() {
        let lan = FakeLan::new(Err(NodeError::with_code(CODE_OFFLINE, "offline")));
        let mut p = LanPoller::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()), cfg());
        let k = keys(&[("wifi1", 2, 1)]);
        let t0 = TInstant::now();
        p.poll_due(&k, t0).await;
        // 1st failure: 20 s ± 20 %, so 13 s later it is still backed off.
        let due1 = p.next_due().unwrap() - t0;
        assert!(due1 >= Duration::from_secs(16) && due1 <= Duration::from_secs(24), "{due1:?}");
        p.poll_due(&k, later(t0, 1)).await;
        assert_eq!(lan.calls().len(), 1);
        // 2nd and later failures double the wait, capped by max_backoff.
        let mut now = t0 + due1;
        let mut waits = Vec::new();
        for _ in 0..8 {
            p.poll_due(&k, now).await;
            let next = p.next_due().unwrap();
            waits.push((next - now).as_secs());
            now = next;
        }
        assert_eq!(lan.calls().len(), 9, "one read per due time");
        assert!((32..=48).contains(&waits[0]), "2nd failure: 40 s ± 20 %: {waits:?}");
        assert!((64..=96).contains(&waits[1]), "3rd failure: 80 s ± 20 %: {waits:?}");
        assert!(waits[4..].iter().all(|w| (240..=360).contains(w)), "capped at 300 s ± 20 %: {waits:?}");
        // Back online: normal period again, and the first value is a fresh baseline.
        lan.set_reply(val(json!(1)));
        let t = p.next_due().unwrap();
        assert!(p.poll_due(&k, t).await.is_empty());
        let w = p.next_due().unwrap() - t;
        assert!(w <= Duration::from_secs(12), "{w:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_devices_are_skipped_until_recheck() {
        let lan = FakeLan::new(Err(NodeError::with_code(CODE_METHOD_NOT_FOUND, "unknown_method")));
        let c = cfg();
        let mut p = LanPoller::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()), c.clone());
        let k = keys(&[("wifi1", 2, 1)]);
        let t0 = TInstant::now();
        p.poll_due(&k, t0).await;
        for n in 1..10 {
            p.poll_due(&k, later(t0, n)).await;
        }
        assert_eq!(lan.calls().len(), 1, "a legacy device is not read every period");
        assert_eq!(p.next_due().unwrap(), t0 + c.recheck);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn only_lan_routed_listened_devices_are_polled() {
        let (mesh, _task) = mesh_with_responder(Ok(()));
        let lan = FakeLan::new(val(json!(1)));
        let mut p = LanPoller::new(router(mesh, UniHomeLinkHub::new(), dir(), lan.clone()), cfg());
        let t0 = TInstant::now();
        // Nobody listens: nothing tracked, no traffic.
        assert!(p.poll_due(&[], t0).await.is_empty());
        assert_eq!((p.tracked(), p.next_due()), (0, None));
        // Mesh, unknown, token-less and public-IP devices are never read over miIO.
        let k = keys(&[("mesh1", 2, 1), ("no-record", 2, 1), ("notoken", 2, 1), ("public", 2, 1), ("zb1", 2, 1)]);
        p.poll_due(&k, t0).await;
        p.poll_due(&k, later(t0, 5)).await;
        assert!(lan.calls().is_empty());
        // The listener goes away: its state is dropped.
        p.poll_due(&[], later(t0, 6)).await;
        assert_eq!(p.tracked(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn device_count_is_capped() {
        let lan = FakeLan::new(Ok(json!([])));
        let c = PollConfig { max_devices: 2, ..cfg() };
        let mut p = LanPoller::new(router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone()), c);
        let k = keys(&[("wire2", 2, 1), ("wifi1", 2, 1), ("wire1", 2, 1), ("wifi2", 2, 1)]);
        p.poll_due(&k, TInstant::now()).await;
        let mut ips: Vec<_> = lan.calls().into_iter().map(|c| c.0).collect();
        ips.sort();
        assert_eq!(ips, ["10.0.0.5", "192.168.1.20"], "the first two dids in order: wifi1, wifi2");
    }

    /// Real miIO on loopback -> poller -> bus -> engine: a `deviceInput` fires on a change only.
    #[tokio::test(flavor = "current_thread")]
    async fn polled_change_fires_a_geek_device_input() {
        let value = Arc::new(Mutex::new(json!(false)));
        let v2 = Arc::clone(&value);
        let (port, dev) = fake_miio_device(TOKEN, move |req| match req["method"].as_str()? {
            "get_properties" => {
                let p = &req["params"][0];
                Some(json!({"result":[{"did":p["did"],"siid":p["siid"],"piid":p["piid"],"code":0,"value": *v2.lock().unwrap()}]}))
            }
            _ => None,
        })
        .await;
        let dir = FakeDir::with(&[("plug", "0", "127.0.0.1", TOKEN)]);
        let r = AppMsgRouter::new(MeshCommandBus::new(), UniHomeLinkHub::new(), Some(dir), MiioLan::with_port(port));
        let mut h = Harness::new();
        let graph = json!({"id": "g", "nodes": [
            node("d", "deviceInput", json!({"did":"plug","siid":2,"piid":1,"dtype":"boolean","operator":"=","v1":true}), json!({}), json!({"output": ["o.trigger"]})),
            node("o", "deviceOutput", json!({"did":"lamp","siid":2,"piid":1,"value":true}), json!({"trigger": null}), json!({"output": []})),
        ]});
        h.engine.add_graph(&graph, None).unwrap();
        h.take_log();
        let listened = h.engine.params().property_keys();
        assert_eq!(listened, vec![("plug".to_string(), 2, 1)]);
        let mut p = LanPoller::new(r, cfg());
        let t0 = TInstant::now();
        assert!(p.poll_due(&listened, t0).await.is_empty(), "baseline");
        assert!(p.poll_due(&listened, later(t0, 1)).await.is_empty(), "unchanged");
        *value.lock().unwrap() = json!(true);
        let out = p.poll_due(&listened, later(t0, 2)).await;
        assert_eq!(out.len(), 1);
        assert!(h.engine.on_device_notification(&out[0]));
        let log = h.log_lines();
        assert!(log.iter().any(|l| l.starts_with("|l|g|d.output|o.trigger")), "{log:?}");
        assert_eq!(h.engine.take_device_requests().len(), 1, "the triggered deviceOutput runs");
        dev.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn run_publishes_changes_on_the_notify_topic_and_honours_the_fence() {
        let bus = Arc::new(MipsBus::new());
        let mut rx = bus.subscribe(format!("{TOPIC_NOTIFY_PREFIX}#"));
        let lan = FakeLan::new(val(json!(1)));
        let r = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
        let c = PollConfig { interval: Duration::from_millis(60), jitter_pct: 0, idle: Duration::from_millis(20), ..cfg() };
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_lan_poller(
            r.clone(),
            Arc::clone(&bus),
            || vec![("wifi1".to_string(), 2, 1)],
            Some((Arc::clone(&role), role.epoch())),
            c.clone(),
            cancel.clone(),
        ));
        for _ in 0..100 {
            if !lan.calls().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        lan.set_reply(val(json!(2)));
        let msg = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.expect("published").unwrap();
        assert_eq!(&*msg.topic, "local/appMsg/notify/iot/wifi1");
        let v: Value = serde_json::from_slice(&msg.payload).unwrap();
        assert_eq!((v["value"].clone(), v["type"].clone()), (json!(2), json!("property")));
        // Losing the role stops polling.
        role.set(crate::secondary::ROLE_SECONDARY);
        tokio::time::timeout(Duration::from_secs(3), task).await.expect("poller ends").unwrap();
        let n = lan.calls().len();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(lan.calls().len(), n);
        // Outside the fence it never starts.
        let task = tokio::spawn(run_lan_poller(
            r,
            Arc::clone(&bus),
            || vec![("wifi1".to_string(), 2, 1)],
            Some((Arc::clone(&role), role.epoch())),
            c,
            cancel.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(3), task).await.expect("returns at once").unwrap();
        assert_eq!(lan.calls().len(), n);
    }
}


// ---------------------------------------------------------------------- LAN push subscriptions

mod lan_push {
    use super::*;
    use crate::primary::appmsg::lansub::{run_lan_subscriber, LanPushState, LanSubscriber, SubConfig};
    use std::net::SocketAddr;

    /// What the fake device knows about its single subscription.
    #[derive(Default)]
    struct SubBook {
        update_ts: u32,
        subscriber: Option<SocketAddr>,
        subs: Vec<Value>,
        acks: usize,
        drop_sub_replies: bool,
    }

    /// Fake subscribable miIO device: HELLO replies carry `MSUB/PUB` status, `miIO.sub` is
    /// accepted, `push` sends a message to the subscriber.
    async fn fake_sub_device(book: Arc<Mutex<SubBook>>) -> (u16, Arc<UdpSocket>, MiioCrypto, tokio::task::JoinHandle<()>) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = sock.local_addr().unwrap().port();
        let crypto = MiioCrypto::new(&hex::decode(TOKEN).unwrap()).unwrap();
        let (s2, c2) = (Arc::clone(&sock), MiioCrypto::new(&hex::decode(TOKEN).unwrap()).unwrap());
        let h = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = s2.recv_from(&mut buf).await else { return };
                if n == 32 {
                    let ts = book.lock().unwrap().update_ts;
                    let mut hello = [0xFFu8; 32];
                    hello[..4].copy_from_slice(&[0x21, 0x31, 0x00, 0x20]);
                    hello[4..12].copy_from_slice(&0x1234_5678u64.to_be_bytes());
                    hello[12..16].copy_from_slice(&1000u32.to_be_bytes());
                    hello[16..20].copy_from_slice(b"MSUB");
                    hello[20..24].copy_from_slice(&ts.to_be_bytes());
                    hello[24..27].copy_from_slice(b"PUB");
                    hello[27] = if ts == 0 { 1 } else { 0 };
                    hello[28] = 0xFE;
                    let _ = s2.send_to(&hello, from).await;
                    continue;
                }
                let Ok((_, _, plain)) = c2.unpack(&buf[..n]) else { continue };
                let msg: Value = serde_json::from_slice(&plain).unwrap();
                if msg["method"] == "miIO.sub" {
                    {
                        let mut b = book.lock().unwrap();
                        b.update_ts = msg["params"]["update_ts"].as_u64().unwrap() as u32;
                        b.subscriber = Some(from);
                        b.subs.push(msg["params"].clone());
                    }
                    let drop_reply = book.lock().unwrap().drop_sub_replies;
                    if !drop_reply {
                        let r = json!({"id": msg["id"], "result": {"code": 0}});
                        let _ = s2.send_to(&c2.pack(0x1234_5678, 1001, r.to_string().as_bytes()).unwrap(), from).await;
                    }
                } else if msg.get("result").is_some() {
                    book.lock().unwrap().acks += 1;
                }
            }
        });
        (port, sock, crypto, h)
    }

    async fn push(sock: &UdpSocket, crypto: &MiioCrypto, to: SocketAddr, msg: Value) {
        let _ = sock.send_to(&crypto.pack(0x1234_5678, 1002, msg.to_string().as_bytes()).unwrap(), to).await;
    }

    fn now_unix() -> u32 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32
    }

    struct Rig {
        book: Arc<Mutex<SubBook>>,
        dev_sock: Arc<UdpSocket>,
        crypto: MiioCrypto,
        dev: tokio::task::JoinHandle<()>,
        bus: Arc<MipsBus>,
        state: Arc<LanPushState>,
        listen: Arc<std::sync::atomic::AtomicBool>,
        role: Arc<HubRoleState>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn rig(initial_ts: u32, hold_off: Duration) -> Rig {
        rig_with_drop(initial_ts, hold_off, false).await
    }

    async fn rig_with_drop(initial_ts: u32, hold_off: Duration, drop_sub_replies: bool) -> Rig {
        let book = Arc::new(Mutex::new(SubBook { update_ts: initial_ts, drop_sub_replies, ..Default::default() }));
        let (port, dev_sock, crypto, dev) = fake_sub_device(Arc::clone(&book)).await;
        let dir = FakeDir::with(&[("plug", "0", "127.0.0.1", TOKEN)]);
        let r = AppMsgRouter::new(MeshCommandBus::new(), UniHomeLinkHub::new(), Some(dir), MiioLan::with_port(port));
        let bus = Arc::new(MipsBus::new());
        let state = LanPushState::new();
        let cfg = SubConfig { hold_off, keepalive: Duration::from_millis(100), device_port: port, ..SubConfig::default() };
        let sub = LanSubscriber::new(r, Arc::clone(&bus), Arc::clone(&state), cfg, 123_456_789, std::net::Ipv4Addr::LOCALHOST)
            .await
            .unwrap();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let listen = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let listen_for_task = Arc::clone(&listen);
        let task = tokio::spawn(run_lan_subscriber(
            sub,
            move || {
                if listen_for_task.load(Ordering::Relaxed) { vec!["plug".to_string()] } else { Vec::new() }
            },
            Some((Arc::clone(&role), role.epoch())),
            CancellationToken::new(),
        ));
        Rig { book, dev_sock, crypto, dev, bus, state, listen, role, task }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_hub_did_set_after_start_is_used() {
        let book = Arc::new(Mutex::new(SubBook::default()));
        let (port, _s, _c, dev) = fake_sub_device(Arc::clone(&book)).await;
        let dir = FakeDir::with(&[("plug", "0", "127.0.0.1", TOKEN)]);
        let r = AppMsgRouter::new(MeshCommandBus::new(), UniHomeLinkHub::new(), Some(dir), MiioLan::with_port(port));
        let cfg = SubConfig { hold_off: Duration::from_millis(100), keepalive: Duration::from_millis(100), device_port: port, ..SubConfig::default() };
        let sub = LanSubscriber::new(r, Arc::new(MipsBus::new()), LanPushState::new(), cfg, 0, std::net::Ipv4Addr::LOCALHOST).await.unwrap();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let task = tokio::spawn(run_lan_subscriber(sub, || vec!["plug".to_string()], Some((Arc::clone(&role), role.epoch())), CancellationToken::new()));
        crate::primary::appmsg::set_self_did(987_654_321);
        assert!(wait_for(|| !book.lock().unwrap().subs.is_empty(), 3000).await, "no subscription after the DID arrived");
        assert_eq!(book.lock().unwrap().subs[0]["did"], json!("987654321"));
        dev.abort();
        task.abort();
    }

    async fn wait_for(mut f: impl FnMut() -> bool, ms: u64) -> bool {
        for _ in 0..ms / 20 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        f()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn subscribes_only_after_the_hold_off_and_publishes_pushes_once() {
        let r = rig(0, Duration::from_millis(1200)).await;
        let mut rx = r.bus.subscribe(format!("{}#", super::super::poll::TOPIC_NOTIFY_PREFIX));
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(r.book.lock().unwrap().subs.is_empty(), "subscribed inside the hold-off");
        assert!(wait_for(|| !r.book.lock().unwrap().subs.is_empty(), 3000).await, "never subscribed");
        let p = r.book.lock().unwrap().subs[0].clone();
        assert_eq!((p["version"].clone(), p["did"].clone(), p["sub_method"].clone()), (json!("2.0"), json!("123456789"), json!(".")));
        assert!(wait_for(|| r.state.is_pushing("plug"), 2000).await);
        let to = r.book.lock().unwrap().subscriber.unwrap();
        let msg = json!({"id": 7, "method": "properties_changed", "params": [{"did":"plug","siid":2,"piid":1,"value":true}]});
        push(&r.dev_sock, &r.crypto, to, msg.clone()).await;
        push(&r.dev_sock, &r.crypto, to, msg).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("push published").unwrap();
        let v: Value = serde_json::from_slice(&got.payload).unwrap();
        assert_eq!((v["siid"].clone(), v["value"].clone(), v["origin"].clone()), (json!(2), json!(true), json!("lanPush")));
        // A new push id is a new device report even when its value is unchanged.
        push(&r.dev_sock, &r.crypto, to, json!({"id": 9, "method": "properties_changed", "params": [{"did":"plug","siid":2,"piid":1,"value":true}]})).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("equal push published").unwrap();
        let v: Value = serde_json::from_slice(&got.payload).unwrap();
        assert_eq!((v["type"].clone(), v["value"].clone()), (json!("property"), json!(true)));
        push(&r.dev_sock, &r.crypto, to, json!({"id": 8, "method": "event_occured", "params": {"did":"plug","siid":5,"eiid":1,"arguments":[]}})).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("event published").unwrap();
        let v: Value = serde_json::from_slice(&got.payload).unwrap();
        assert_eq!(v["type"], "event", "the same-id duplicate was published");
        assert!(wait_for(|| r.book.lock().unwrap().acks >= 4, 2000).await, "every push is acknowledged");
        assert_eq!(r.book.lock().unwrap().subs.len(), 1, "re-subscribed although the device is ours");
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_lost_subscription_reply_is_recovered_from_the_next_hello() {
        let r = rig_with_drop(0, Duration::from_millis(200), true).await;
        assert!(wait_for(|| !r.book.lock().unwrap().subs.is_empty(), 3000).await, "subscription not sent");
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await, "HELLO did not recover ownership");
        assert_eq!(r.book.lock().unwrap().subs.len(), 1, "lost reply caused a duplicate subscription");
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn leaves_a_device_of_a_live_central_alone() {
        // Subscribed 2 s ago by someone else: that central is alive.
        let r = rig(now_unix() - 2, Duration::from_millis(200)).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(r.book.lock().unwrap().subs.is_empty(), "took a live central's device");
        assert!(!r.state.is_pushing("plug"));
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stale_subscription_is_taken_and_given_back_without_a_fight() {
        let r = rig(now_unix() - 3600, Duration::from_millis(200)).await;
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await, "stale owner's device not taken");
        // The real central returns and subscribes again.
        r.book.lock().unwrap().update_ts = now_unix() + 7;
        assert!(wait_for(|| !r.state.is_pushing("plug"), 2000).await, "did not let go");
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(r.book.lock().unwrap().subs.len(), 1, "fought the returning central");
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn losing_the_role_stops_and_clears_push_state() {
        let r = rig(0, Duration::from_millis(200)).await;
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await);
        r.role.set(crate::secondary::ROLE_SECONDARY);
        tokio::time::timeout(Duration::from_secs(3), r.task).await.expect("subscriber ends").unwrap();
        assert!(!r.state.is_pushing("plug"));
        assert_eq!(r.book.lock().unwrap().subs.len(), 1);
        r.dev.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn confirmed_subscription_survives_graph_remove_and_readd() {
        let r = rig(0, Duration::from_millis(200)).await;
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await);
        r.listen.store(false, Ordering::Relaxed);
        assert!(wait_for(|| !r.state.is_pushing("plug"), 3000).await, "removed graph stayed active");
        r.listen.store(true, Ordering::Relaxed);
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await, "ownership was forgotten");
        assert_eq!(r.book.lock().unwrap().subs.len(), 1, "graph edit re-subscribed");
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn watchdog_demotion_survives_later_hello_replies() {
        let r = rig(0, Duration::from_millis(200)).await;
        assert!(wait_for(|| r.state.is_pushing("plug"), 3000).await);
        r.state.demote("plug");
        assert!(!r.state.is_pushing("plug"));
        // The fake sends a HELLO every 100 ms and still reports our update_ts.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!r.state.is_pushing("plug"), "HELLO undid watchdog demotion");
        assert_eq!(r.book.lock().unwrap().subs.len(), 1, "demotion re-subscribed");
        r.dev.abort();
        r.task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_late_push_during_watchdog_read_does_not_demote() {
        let bus = Arc::new(MipsBus::new());
        let lan = FakeLan::new(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value":1}])));
        let router = router(MeshCommandBus::new(), UniHomeLinkHub::new(), dir(), lan.clone());
        let state = LanPushState::new();
        state.record("wifi1", 2, 1, &json!(1), true);
        state.set_pushing("wifi1", true);
        let cfg = super::super::poll::PollConfig {
            interval: Duration::from_millis(40),
            watchdog: Duration::from_millis(40),
            jitter_pct: 0,
            idle: Duration::from_millis(10),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::super::poll::run_lan_poller_shared(
            router,
            bus,
            || vec![("wifi1".to_string(), 2, 1)],
            None,
            cfg,
            Some(Arc::clone(&state)),
            cancel.clone(),
        ));
        assert!(wait_for(|| !lan.calls().is_empty(), 1000).await, "baseline read missing");
        lan.set_reply(Ok(json!([{"did":"wifi1","siid":2,"piid":1,"code":0,"value":2}])));
        let before = lan.calls().len();
        assert!(wait_for(|| lan.calls().len() > before, 1000).await, "watchdog read missing");
        tokio::time::sleep(Duration::from_millis(20)).await;
        state.record_push("wifi1", 2, 1, &json!(2));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(state.is_pushing("wifi1"), "late push caused a false demotion");
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn poll_of_a_pushing_device_publishes_only_missed_changes_and_demotes() {
        let state = LanPushState::new();
        assert!(state.record("plug", 2, 1, &json!(true), true), "first push");
        // The poller sees the same value: already published by the push.
        assert!(!state.record("plug", 2, 1, &json!(true), true));
        state.demote("plug");
        assert!(!state.is_pushing("plug"));
    }
}
