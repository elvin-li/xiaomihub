//! Speed and long-run stability benches for the `/centrallinkws/` protocol. All `#[ignore]`.
//!
//! ```text
//! export TMPDIR=<external disk dir>   # harness data dir lives under std::env::temp_dir()
//! cargo test --release central_link_bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Client and server share one process, so RSS covers both. Abort-after-round-one cycles are
//! counted as passcode failures per source IP (5 / 60 s); macOS only has 127.0.0.1 on `lo0`, so
//! those cycles reset the throttle through the test hook `GeekUiState::ws_throttle` instead.

use super::central_link::*;
use super::central_link_tests::*;
use super::ecjpake::test_client::EcjpakeClient;
use super::ecjpake::EcjpakeServer;
use crate::store::DeviceRecord;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const RSS_ABORT_MB: f64 = 1500.0;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[repr(C)]
struct Rusage {
    ru_utime: [i64; 2],
    ru_stime: [i64; 2],
    rest: [i64; 14],
}

extern "C" {
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
}

/// Peak RSS in MiB (`ru_maxrss` is bytes on macOS, KiB on Linux).
fn peak_rss_mb() -> f64 {
    let mut u = Rusage { ru_utime: [0; 2], ru_stime: [0; 2], rest: [0; 14] };
    assert_eq!(unsafe { getrusage(0, &mut u) }, 0);
    let raw = u.rest[0] as f64;
    if cfg!(target_os = "macos") { raw / 1048576.0 } else { raw / 1024.0 }
}

/// Current RSS in MiB (peak alone cannot show a leak that plateaus). macOS `proc_pidinfo(PROC_PIDTASKINFO)`.
#[cfg(target_os = "macos")]
fn cur_rss_mb() -> f64 {
    extern "C" {
        fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buf: *mut u8, size: i32) -> i32;
    }
    let mut buf = [0u64; 24]; // struct proc_taskinfo is 96 bytes; field 1 is pti_resident_size
    let n = unsafe { proc_pidinfo(std::process::id() as i32, 4, 0, buf.as_mut_ptr().cast(), 192) };
    assert!(n >= 16, "proc_pidinfo failed");
    buf[1] as f64 / 1048576.0
}

#[cfg(not(target_os = "macos"))]
fn cur_rss_mb() -> f64 {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    s.split_whitespace().nth(1).and_then(|p| p.parse::<f64>().ok()).unwrap_or(0.0) * 4096.0 / 1048576.0
}

fn fd_count() -> usize {
    std::fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
}

fn guard(tag: &str) {
    let r = cur_rss_mb();
    assert!(r < RSS_ABORT_MB, "{tag}: RSS {r:.0} MiB exceeds {RSS_ABORT_MB} MiB, aborting");
}

fn snap(tag: &str) -> (f64, f64, usize) {
    let s = (cur_rss_mb(), peak_rss_mb(), fd_count());
    println!("[rss] {tag:<8} cur={:.1} MiB peak={:.1} MiB fds={}", s.0, s.1, s.2);
    s
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

fn report(name: &str, v: &mut [f64], wall: Duration) {
    println!(
        "[bench] {name:<22} n={:<5} p50={:.3} ms p95={:.3} ms max={:.3} ms {:.0} calls/s",
        v.len(),
        pct(v, 0.5),
        pct(v, 0.95),
        pct(v, 1.0),
        v.len() as f64 / wall.as_secs_f64()
    );
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn dev(i: usize) -> DeviceRecord {
    DeviceRecord {
        did: format!("lumi.{i}"),
        roomid: format!("r{}", i % 10),
        dev_name: format!("Device {i}"),
        room_name: format!("Room {}", i % 10),
        urn: format!("urn:miot-spec-v2:device:light:0000A001:yeelink-v1:{i}"),
        model: "yeelink.light.v1".into(),
        online: "1".into(),
        ..Default::default()
    }
}

async fn seed_graphs(s: &mut Session, n: usize) {
    for i in 0..n {
        let id = format!("g{i}");
        let nodes: Vec<Value> = (0..8)
            .map(|k| json!({"id": format!("n{k}"), "type": "deviceInput", "props": {"did": format!("lumi.{k}"), "siid": 2, "piid": 1}}))
            .collect();
        let cfg = json!({"id": id, "enable": true, "userData": {"name": format!("rule {i}")}});
        let r = s.call("setGraph", json!({"id": id, "nodes": nodes, "cfg": cfg})).await;
        assert_eq!(r["result"], json!({}), "{r}");
    }
}

async fn seed_vars(s: &mut Session, n: usize) {
    for i in 0..n {
        let r = s.call("createVar", json!({"scope": "global", "id": format!("v{i}"), "type": "number", "value": i})).await;
        assert_eq!(r["result"], json!({}), "{r}");
    }
}

/// One timed API call; panics on an RPC error.
async fn timed(s: &mut Session, method: &str, params: Value) -> f64 {
    let t = Instant::now();
    let r = s.call(method, params).await;
    let d = ms(t);
    assert!(r["error"].is_null(), "{method}: {r}");
    d
}

// ---------------------------------------------------------------------------
// 1. Login latency
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn central_link_bench_login_latency() {
    let h = start("bench_login").await;
    let code = h.geek.passcode();
    for _ in 0..3 {
        handshake(h.port, &code).await.expect("warmup");
    }
    let mut full = Vec::new();
    let wall = Instant::now();
    for _ in 0..50 {
        let t = Instant::now();
        let s = handshake(h.port, &code).await.expect("handshake");
        full.push(ms(t));
        drop(s);
    }
    report("login e2e (client+srv)", &mut full, wall.elapsed());

    // Server-side CPU per login: the two EC J-PAKE rounds alone, no sockets.
    let (mut r1, mut r2) = (Vec::new(), Vec::new());
    for _ in 0..50 {
        let mut client = EcjpakeClient::new(&code);
        let c1 = client.write_round_one();
        let mut srv = EcjpakeServer::new(&code).unwrap();
        let t = Instant::now();
        let s1 = srv.read_client_round_one(&c1).unwrap();
        r1.push(ms(t));
        client.read_round_one(&s1).unwrap();
        let c2 = client.write_round_two();
        let t = Instant::now();
        srv.read_client_round_two(&c2).unwrap();
        r2.push(ms(t));
    }
    let tot: Vec<f64> = r1.iter().zip(&r2).map(|(a, b)| a + b).collect();
    let (mut a, mut b, mut c) = (r1, r2, tot);
    println!(
        "[bench] server CPU/login   read_client_round_one p50={:.3} p95={:.3} max={:.3} ms | round_two p50={:.3} p95={:.3} max={:.3} ms | sum p50={:.3} ms",
        pct(&mut a, 0.5), pct(&mut a, 0.95), pct(&mut a, 1.0),
        pct(&mut b, 0.5), pct(&mut b, 0.95), pct(&mut b, 1.0),
        pct(&mut c, 0.5)
    );
    h.stop().await;
}

// ---------------------------------------------------------------------------
// 2. API latency
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn central_link_bench_api_latency() {
    let h = start("bench_api").await;
    for i in 0..200 {
        h.store.upsert_device(&dev(i)).unwrap();
    }
    let mut s = handshake(h.port, &h.geek.passcode()).await.expect("handshake");
    seed_graphs(&mut s, 50).await;
    seed_vars(&mut s, 20).await;
    let devs = s.call("getDevList", json!({})).await;
    assert_eq!(devs["result"]["devList"].as_object().map(|m| m.len()), Some(200));
    assert_eq!(s.call("getGraphList", json!({})).await["result"].as_array().map(Vec::len), Some(50));
    println!("[info] getDevList response {} B json, getGraphList {} B json", devs.to_string().len(), s.call("getGraphList", json!({})).await.to_string().len());

    for (name, params) in [
        ("getDevList", json!({})),
        ("getGraphList", json!({})),
        ("getVarList", json!({"scope": "global"})),
        ("setVarValue", json!({})),
    ] {
        let p = |i: usize| {
            if name == "setVarValue" {
                json!({"scope": "global", "id": format!("v{}", i % 20), "value": i})
            } else {
                params.clone()
            }
        };
        for i in 0..50 {
            timed(&mut s, name, p(i)).await;
        }
        let mut v = Vec::with_capacity(2000);
        let wall = Instant::now();
        for i in 0..2000 {
            v.push(timed(&mut s, name, p(i + 1000)).await);
        }
        report(name, &mut v, wall.elapsed());
    }
    h.stop().await;
}

// ---------------------------------------------------------------------------
// 3. Soak
// ---------------------------------------------------------------------------

async fn mixed_calls(s: &mut Session, n: usize, rec: &mut Vec<(&'static str, f64)>, base: usize) {
    for k in 0..n {
        let i = base + k;
        let (m, p): (&'static str, Value) = match i % 10 {
            0 | 1 => ("getDevList", json!({})),
            2 | 3 => ("getGraphList", json!({})),
            4 | 5 => ("getVarList", json!({"scope": "global"})),
            6 => ("getVarValue", json!({"scope": "global", "id": format!("v{}", i % 20)})),
            7 => ("getGraph", json!({"id": format!("g{}", i % 50)})),
            8 => ("getVarScopeList", json!({})),
            _ => ("setVarValue", json!({"scope": "global", "id": format!("v{}", i % 20), "value": i})),
        };
        rec.push((m, timed(s, m, p).await));
        if k % 2000 == 1999 {
            guard("mixed");
        }
    }
}

fn p50_of(rec: &[(&'static str, f64)], m: &str) -> f64 {
    let mut v: Vec<f64> = rec.iter().filter(|(n, _)| *n == m).map(|(_, d)| *d).collect();
    pct(&mut v, 0.5)
}

async fn probe_permits(port: u16, code: &str, n: usize) -> usize {
    // Hold `n` half-open sessions at once; every one must get SELECTED_PROTOCOL if no permit leaked.
    let mut held = Vec::new();
    for _ in 0..n {
        let mut ws = ws_open(port).await;
        send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
        if recv_msg(&mut ws).await[0] == T_SELECTED_PROTOCOL {
            held.push(ws);
        }
    }
    let ok = held.len();
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    handshake(port, code).await.expect("handshake after permit probe");
    ok
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn central_link_bench_soak() {
    let t0 = Instant::now();
    let h = start("bench_soak").await;
    let code = h.geek.passcode();
    for i in 0..200 {
        h.store.upsert_device(&dev(i)).unwrap();
    }
    let mut main = handshake(h.port, &code).await.expect("main session");
    seed_graphs(&mut main, 50).await;
    seed_vars(&mut main, 20).await;
    // Warm allocator and caches so "start" is not the cold floor.
    let mut warm = Vec::new();
    mixed_calls(&mut main, 200, &mut warm, 0).await;
    let start_rss = snap("start");

    // Phase A: ~20k mixed calls on one long-lived session.
    let mut rec = Vec::with_capacity(20_000);
    let a = Instant::now();
    mixed_calls(&mut main, 20_000, &mut rec, 200).await;
    let a_wall = a.elapsed();
    let mut all: Vec<f64> = rec.iter().map(|r| r.1).collect();
    report("A mixed 20k", &mut all, a_wall);
    for m in ["getDevList", "getGraphList", "getVarList", "getVarValue", "getGraph", "getVarScopeList", "setVarValue"] {
        let mut v: Vec<f64> = rec.iter().filter(|(n, _)| *n == m).map(|(_, d)| *d).collect();
        println!("[A] {m:<16} n={:<5} p50={:.3} p95={:.3} max={:.3} ms", v.len(), pct(&mut v, 0.5), pct(&mut v, 0.95), pct(&mut v, 1.0));
    }
    let q = rec.len() / 4;
    for m in ["getDevList", "getGraphList", "getVarList", "setVarValue"] {
        println!(
            "[drift] {m:<14} p50 first quarter={:.3} ms last quarter={:.3} ms",
            p50_of(&rec[..q], m),
            p50_of(&rec[rec.len() - q..], m)
        );
    }
    let mid_rss = snap("mid-A");

    // Phase B: 500 connect / handshake / close cycles.
    let mut lat = Vec::with_capacity(500);
    let b = Instant::now();
    for i in 0..500 {
        let t = Instant::now();
        let mut s = handshake(h.port, &code).await.unwrap_or_else(|e| panic!("cycle {i}: handshake failed with frame {e}"));
        lat.push(ms(t));
        let r = s.call("getVarScopeList", json!({})).await;
        assert!(r["error"].is_null(), "{r}");
        drop(s);
        if i % 100 == 99 {
            guard("B");
        }
    }
    let b_wall = b.elapsed();
    let (first, last) = (lat[..100].to_vec(), lat[400..].to_vec());
    let (mut f, mut l) = (first, last);
    println!("[drift] login p50 first 100={:.3} ms last 100={:.3} ms", pct(&mut f, 0.5), pct(&mut l, 0.5));
    report("B login+close x500", &mut lat, b_wall);
    let mid2 = snap("mid-B");

    // Phase C: 200 aborted connections.
    // C0: five aborts after round one from one IP must trip the lockout (documented behaviour).
    for _ in 0..5 {
        abort_after_round_one(h.port, true).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let locked = handshake(h.port, &code).await.err();
    println!("[info] right passcode after 5 aborted round-ones from one IP: {:?} (T_ERROR={T_ERROR} means locked out)", locked);
    h.geek.ws_throttle.lock().await.reset(LOOPBACK);

    let c = Instant::now();
    for i in 0..200 {
        match i % 4 {
            0 => drop(TcpStream::connect(("127.0.0.1", h.port)).await.unwrap()),
            1 => drop(ws_open(h.port).await),
            2 => {
                let mut ws = ws_open(h.port).await;
                send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
                if i % 8 == 2 {
                    assert_eq!(recv_msg(&mut ws).await[0], T_SELECTED_PROTOCOL);
                }
                drop(ws);
            }
            _ => {
                abort_after_round_one(h.port, i % 8 == 3).await;
                h.geek.ws_throttle.lock().await.reset(LOOPBACK);
            }
        }
        if i % 50 == 49 {
            guard("C");
        }
    }
    println!("[bench] C 200 aborts took {:.2} s", c.elapsed().as_secs_f64());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ok = probe_permits(h.port, &code, 60).await;
    println!("[info] after aborts: {ok}/60 concurrent half-open sessions admitted (cap is 64; fewer means leaked permits)");
    assert_eq!(ok, 60, "connection permits leaked after aborted handshakes");

    // End: the original session must still work, fresh login must work, no hang.
    let mut tail = Vec::new();
    let tw = Instant::now();
    for _ in 0..200 {
        tail.push(timed(&mut main, "getDevList", json!({})).await);
    }
    report("end getDevList (old sess)", &mut tail, tw.elapsed());
    let mut fresh = handshake(h.port, &code).await.expect("fresh handshake at end");
    assert_eq!(fresh.call("getVarScopeList", json!({})).await["result"]["scopes"][0], "global");
    let end_rss = snap("end");
    drop(main);
    drop(fresh);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let closed_rss = snap("closed");
    println!(
        "[summary] RSS MiB cur: start={:.1} mid={:.1} mid-B={:.1} end={:.1} closed={:.1} | peak: start={:.1} end={:.1} | fds start={} end={} | total {:.1} s",
        start_rss.0, mid_rss.0, mid2.0, end_rss.0, closed_rss.0, start_rss.1, end_rss.1, start_rss.2, closed_rss.2, t0.elapsed().as_secs_f64()
    );
    h.stop().await;
}

/// Send round one, optionally read the server's round one, then drop the socket.
async fn abort_after_round_one(port: u16, wait_reply: bool) {
    let mut ws = ws_open(port).await;
    send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
    assert_eq!(recv_msg(&mut ws).await[0], T_SELECTED_PROTOCOL);
    let client = EcjpakeClient::new("123456");
    send_msg(&mut ws, T_ECJPAKE_ROUND_ONE, &client.write_round_one()).await;
    if wait_reply {
        assert_eq!(recv_msg(&mut ws).await[0], T_ECJPAKE_ROUND_ONE);
    }
}

// ---------------------------------------------------------------------------
// Extra: connection cap exhaustion and EC-math head-of-line blocking
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn central_link_bench_conn_cap_exhaustion() {
    let h = start("bench_cap").await;
    let code = h.geek.passcode();
    // 64 unauthenticated sockets that send PROTOCOL_LIST and go quiet (server waits 65 s each).
    let mut held = Vec::new();
    for _ in 0..64 {
        let mut ws = ws_open(h.port).await;
        send_msg(&mut ws, T_PROTOCOL_LIST, br#"["passcode"]"#).await;
        assert_eq!(recv_msg(&mut ws).await[0], T_SELECTED_PROTOCOL);
        held.push(ws);
    }
    // 65th client, as a legitimate user would connect.
    let mut ws = TcpStream::connect(("127.0.0.1", h.port)).await.unwrap();
    let req = ("GET /centrallinkws/ HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").to_string();
    let _ = ws.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut buf)).await;
    println!("[finding] 65th connection while 64 idle PROTOCOL_LIST holders exist: {:?} (EOF or ConnectionReset = dropped by the 64-connection cap)", r.map(|x| x.map_err(|e| e.kind())));
    drop(ws);
    drop(held);
    tokio::time::sleep(Duration::from_millis(500)).await;
    handshake(h.port, &code).await.expect("must recover once holders close");
    println!("[info] recovered after holders closed");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn central_link_bench_login_storm_vs_api() {
    let h = start("bench_hol").await;
    let code = h.geek.passcode();
    let mut s = handshake(h.port, &code).await.expect("session");
    seed_vars(&mut s, 5).await;
    let mut base = Vec::new();
    let w = Instant::now();
    for _ in 0..300 {
        base.push(timed(&mut s, "getVarValue", json!({"scope": "global", "id": "v1"})).await);
    }
    report("getVarValue idle", &mut base, w.elapsed());

    // Logins come from their own threads and runtimes so only the server shares `worker_threads = 2`.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let threads: Vec<_> = (0..3)
        .map(|_| {
            let (stop, done, code, port) = (stop.clone(), done.clone(), code.clone(), h.port);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(async {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        if handshake(port, &code).await.is_ok() {
                            done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut storm = Vec::new();
    let w = Instant::now();
    for _ in 0..300 {
        storm.push(timed(&mut s, "getVarValue", json!({"scope": "global", "id": "v1"})).await);
    }
    let wall = w.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for t in threads {
        t.join().unwrap();
    }
    report("getVarValue in storm", &mut storm, wall);
    println!("[info] {} logins completed by 3 threads during the whole storm window", done.load(std::sync::atomic::Ordering::Relaxed));
    h.stop().await;
}
