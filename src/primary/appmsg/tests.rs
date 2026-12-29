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
