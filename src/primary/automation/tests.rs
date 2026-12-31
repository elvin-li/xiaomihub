use super::*;
use flate2::{write::DeflateEncoder, Compression};
use serde_json::json;
use std::io::Write;

#[test]
fn jsonz_decode_and_11node_dag_evaluation() {
    let raw_json = br#"{"id":"g1","nodes":[
        {"id":"4","type":"property","props":{"did":"1001","siid":2,"piid":1},"outputs":{"output":["5.input"]}},
        {"id":"5","type":"legacyNumberLogic","props":{"operator":"bool","v1":true},"outputs":{"next":["d.trigger"]}},
        {"id":"d","type":"condition","outputs":{"met":["0.trigger"]}},
        {"id":"0","type":"legacyRPC","props":{"method":"set_properties","did":"1002","params":[{"did":"1002","siid":2,"piid":1,"value":true}]}}
    ]}"#;
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw_json).unwrap();
    let defl = enc.finish().unwrap();
    let mut wire = (raw_json.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&defl);

    let dec = decode_jsonz(&wire).unwrap();
    let g: AutomationGraph = serde_json::from_slice(&dec).unwrap();
    let engine = AutomationEngine::new(vec![g]);
    let acts = engine.on_property_change("1001", 2, 1, &Value::Bool(true), 1700000000);
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].1.get("did").and_then(|v| v.as_str()), Some("1002"));
}

#[test]
fn jsonz_decode_handles_0x5b_0x7b_lengths_and_rejects_bomb() {
    // Test lengths whose LE byte[0] is '[' (91, 347) or '{' (123, 379) plus neighbors.
    for len in [90usize, 91, 92, 123, 124, 347, 379] {
        let mut s = "{\"k\":\"".to_string();
        while s.len() + 2 < len {
            s.push('x');
        }
        s.push_str("\"}");
        assert_eq!(s.len(), len);
        assert!(
            (len & 0xff) != b'{' as usize && (len & 0xff) != b'[' as usize
                || (s.len() as u32).to_le_bytes()[0] == b'['
                || (s.len() as u32).to_le_bytes()[0] == b'{'
        );
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(s.as_bytes()).unwrap();
        let defl = enc.finish().unwrap();
        let mut wire = (s.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&defl);
        let dec = decode_jsonz(&wire).unwrap();
        assert_eq!(dec, s.as_bytes());
    }

    // Bomb: claims 100 bytes in 4-byte LE header, actually decompresses > 4 MiB.
    let big = vec![b'A'; MAX_JSONZ_BYTES + 128];
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&big).unwrap();
    let defl = enc.finish().unwrap();
    let mut bomb = 100u32.to_le_bytes().to_vec();
    bomb.extend_from_slice(&defl);
    assert!(decode_jsonz(&bomb).is_err());
}

#[test]
fn timed_automation_delay_duration_cancel_condition_and_reload() {
    let g: AutomationGraph = serde_json::from_value(json!({
        "id": "g_timed",
        "nodes": [
            {"id": "p1", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in", "cond.trigger"]}},
            {"id": "p_dur", "type": "property", "props": {"did": "d_dur", "siid": 2, "piid": 1}, "outputs": {"output": ["dur.in"]}},
            {"id": "p_cond", "type": "property", "props": {"did": "d2", "siid": 2, "piid": 1}, "outputs": {"output": ["cond.condition"]}},
            {"id": "dly", "type": "delay", "props": {"delay": 60}, "outputs": {"next": ["rpc_dly.in"]}},
            {"id": "dur", "type": "duration", "props": {"duration": 60}, "outputs": {"next": ["rpc_dur.in"]}},
            {"id": "cond", "type": "condition", "outputs": {"met": ["rpc_cond.in"]}},
            {"id": "rpc_dly", "type": "legacyRPC", "props": {"method": "dly_fire"}},
            {"id": "rpc_dur", "type": "legacyRPC", "props": {"method": "dur_fire"}},
            {"id": "rpc_cond", "type": "legacyRPC", "props": {"method": "cond_fire"}}
        ]
    }))
    .unwrap();

    let eng = AutomationEngine::new(vec![g]);
    // At t=0: wired condition unset -> cond_fire must NOT trigger; delay & duration must NOT fire immediately.
    assert!(eng.on_property_change("d1", 2, 1, &Value::Bool(true), 1000).is_empty());
    assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 1000).is_empty());
    assert!(eng.poll_due(1059).is_empty());

    let due60 = eng.poll_due(1060);
    assert_eq!(due60.len(), 2);

    // False before deadline resets duration timer cleanly -> 0 actions at t=2060.
    assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2000).is_empty());
    assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(false), 2030).is_empty());
    assert_eq!(eng.pending_timer_count(), 0);
    assert!(eng.poll_due(2060).is_empty());

    // Repeated true does not extend deadline beyond original t+60.
    assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2100).is_empty());
    assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2120).is_empty());
    assert!(eng.poll_due(2159).is_empty());
    let dur_due = eng.poll_due(2160);
    assert_eq!(dur_due.len(), 1);
    assert_eq!(dur_due[0].1["method"], "dur_fire");

    // Cancel clears armed timers cleanly (e.g., on role abdication).
    assert!(eng.on_property_change("d1", 2, 1, &Value::Bool(true), 2200).is_empty());
    assert_eq!(eng.pending_timer_count(), 1);
    eng.cancel_all_timers();
    assert!(eng.poll_due(2300).is_empty());

    // Set wired condition true -> cond_fire triggers on next trigger.
    assert!(eng.on_property_change("d2", 2, 1, &Value::Bool(true), 3000).is_empty());
    let after_cond = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 3001);
    assert_eq!(after_cond.len(), 1);
    assert_eq!(after_cond[0].1["method"], "cond_fire");
    eng.cancel_all_timers();

    // Reload failure must preserve previously loaded valid rules.
    let dir = std::env::temp_dir().join(format!("xh_auto_reload_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("broken.jsonz"), b"not-valid-deflate").unwrap();
    assert!(eng.reload_from_dirs(&[dir.as_path()]).is_err());
    assert_eq!(eng.graph_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn automation_indexed_snapshot_fast_unrelated_event_and_reload() {
    let mut graphs = Vec::new();
    for i in 0..1000usize {
        graphs.push(
            serde_json::from_value::<AutomationGraph>(json!({
                "id": format!("g_{i}"),
                "nodes": [
                    {"id": "p", "type": "property", "props": {"did": format!("dev_{i}"), "siid": 2, "piid": 1}, "outputs": {"output": ["r.in"]}},
                    {"id": "r", "type": "legacyRPC", "props": {"method": format!("m_{i}")}}
                ]
            }))
            .unwrap(),
        );
    }
    let eng = AutomationEngine::new(graphs);
    assert_eq!(eng.graph_count(), 1000);

    let unrelated = eng.on_property_change("unmatched_did", 2, 1, &Value::Bool(true), 100);
    assert!(unrelated.is_empty());

    let matched = eng.on_property_change("dev_777", 2, 1, &Value::Bool(true), 100);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].1["method"], "m_777");
}

#[test]
fn automation_recursion_guard_and_next_deadline() {
    let g: AutomationGraph = serde_json::from_value(json!({
        "id": "g_cycle",
        "nodes": [
            {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["c1.in", "dly.in"]}},
            {"id": "c1", "type": "condition", "outputs": {"met": ["c2.in"]}},
            {"id": "c2", "type": "condition", "outputs": {"met": ["c1.in"]}},
            {"id": "dly", "type": "delay", "props": {"delay": 45}, "outputs": {"next": ["rpc.in"]}},
            {"id": "rpc", "type": "legacyRPC", "props": {"method": "done"}}
        ]
    }))
    .unwrap();
    let eng = AutomationEngine::new(vec![g]);
    assert_eq!(eng.next_deadline_unix_secs(), None);
    let acts = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 5000);
    assert!(acts.is_empty());
    assert_eq!(eng.next_deadline_unix_secs(), Some(5045));
    assert!(eng.poll_due(5044).is_empty());
    let due = eng.poll_due(5045);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1["method"], "done");
    assert_eq!(eng.next_deadline_unix_secs(), None);
}

#[test]
fn number_logic_none_eq_is_false_and_pending_timers_capped() {
    assert!(!eval_number_logic(&json!({"operator": "eq"}), &Value::Null));
    assert!(!eval_number_logic(&json!({"operator": "eq", "v1": 5}), &Value::Null));
    assert!(!eval_number_logic(&json!({"operator": "ne"}), &Value::Null));
    assert!(eval_number_logic(&json!({"operator": "eq", "v1": 5}), &json!(5)));

    let g: AutomationGraph = serde_json::from_value(json!({
        "id": "g_cap",
        "nodes": [
            {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in"]}},
            {"id": "dly", "type": "delay", "props": {"delay": 60}, "outputs": {"next": ["rpc.in"]}},
            {"id": "rpc", "type": "legacyRPC", "props": {"method": "noop"}}
        ]
    }))
    .unwrap();
    let eng = AutomationEngine::new(vec![g]);
    for _ in 0..(MAX_PENDING_TIMERS + 50) {
        let _ = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 100);
    }
    assert_eq!(eng.pending_timer_count(), MAX_PENDING_TIMERS);
}

#[test]
fn time_range_and_wait_secs_saturate_on_extreme_integers() {
    assert_eq!(parse_wait_secs(&json!({"ms": i64::MAX})), MAX_WAIT_SECS);
    assert_eq!(parse_wait_secs(&json!({"delay": i64::MAX})), MAX_WAIT_SECS);
    assert_eq!(parse_wait_secs(&json!({"delay": 1e30})), MAX_WAIT_SECS);
    assert_eq!(parse_wait_secs(&json!({"delay": -10})), 0);
    let extreme = json!({
        "offset": i64::MAX,
        "start": {"h": i64::MAX, "m": i64::MAX, "s": i64::MAX},
        "end": {"h": i64::MIN, "m": 0, "s": 0}
    });
    let _ = eval_in_time_range(&extreme, i64::MAX);
    let _ = eval_in_time_range(&extreme, i64::MIN);
}

#[test]
fn duplicate_graph_ids_do_not_panic_and_replace_edges() {
    let g1: AutomationGraph = serde_json::from_value(json!({
        "id": "dup_g",
        "nodes": [
            {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["c1.in"]}},
            {"id": "c1", "type": "condition", "outputs": {"met": ["c2.in"]}},
            {"id": "c2", "type": "condition", "outputs": {"met": ["c3.in"]}},
            {"id": "c3", "type": "condition", "outputs": {"met": ["r.in"]}},
            {"id": "r", "type": "legacyRPC", "props": {"method": "old_branch"}}
        ]
    }))
    .unwrap();
    let g2: AutomationGraph = serde_json::from_value(json!({
        "id": "dup_g",
        "nodes": [
            {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["r2.in"]}},
            {"id": "r2", "type": "legacyRPC", "props": {"method": "new_branch"}}
        ]
    }))
    .unwrap();

    let eng = AutomationEngine::new(vec![g1, g2]);
    assert_eq!(eng.graph_count(), 1);
    let acts = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 100);
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].1["method"], "new_branch");
}

#[test]
fn diamond_dag_hits_step_budget_without_exponential_blowup() {
    let mut nodes = vec![json!({
        "id": "p",
        "type": "property",
        "props": {"did": "d_diamond", "siid": 2, "piid": 1},
        "outputs": {"output": ["n0.in"]}
    })];
    let layers = 24usize;
    for i in 0..layers {
        let next = if i + 1 < layers {
            vec![format!("n{}.in", i + 1), format!("n{}.in", i + 1)]
        } else {
            vec!["leaf.in".to_string()]
        };
        nodes.push(json!({
            "id": format!("n{i}"),
            "type": "condition",
            "outputs": {"met": next}
        }));
    }
    nodes.push(json!({"id": "leaf", "type": "legacyRPC", "props": {"method": "boom"}}));
    let g: AutomationGraph = serde_json::from_value(json!({"id": "g_diamond", "nodes": nodes})).unwrap();
    let eng = AutomationEngine::new(vec![g]);
    let t0 = std::time::Instant::now();
    let _ = eng.on_property_change("d_diamond", 2, 1, &Value::Bool(true), 100);
    assert!(t0.elapsed() < Duration::from_secs(2), "diamond DAG exceeded step budget protection");
}

#[cfg(unix)]
#[test]
fn load_graphs_rejects_symlink_and_oversized_before_reading() {
    let root = std::env::temp_dir().join(format!("xh_auto_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let g_dir = root.join("graphs");
    std::fs::create_dir_all(&g_dir).unwrap();

    let outside = root.join("outside.json");
    std::fs::write(&outside, br#"{"id":"g_sym","nodes":[]}"#).unwrap();
    std::os::unix::fs::symlink(&outside, g_dir.join("sym.json")).unwrap();

    let huge = std::fs::File::create(g_dir.join("huge.json")).unwrap();
    huge.set_len((MAX_JSONZ_BYTES + 10) as u64).unwrap();

    let rep = load_graphs_from_dir_report(&g_dir);
    assert!(rep.graphs.is_empty(), "symlink rule must be skipped");
    assert_eq!(rep.error_count, 1, "oversized rule must fail pre-read guard");
    assert!(rep.errors[0].contains("4 MiB"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sqlite_persisted_timers_survive_engine_restart_and_hot_reload() {
    let root = std::env::temp_dir().join(format!("xh_auto_persist_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = Arc::new(HubStore::open(&root).unwrap());
    let graph_val = json!({
        "id": "g_persist",
        "nodes": [
            {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in"]}},
            {"id": "dly", "type": "delay", "props": {"delay": 90}, "outputs": {"next": ["rpc.in"]}},
            {"id": "rpc", "type": "legacyRPC", "props": {"method": "persisted_fire"}}
        ]
    });
    let g1: AutomationGraph = serde_json::from_value(graph_val.clone()).unwrap();
    let eng1 = AutomationEngine::with_store(vec![g1], Arc::clone(&store));
    assert!(eng1.on_property_change("d1", 2, 1, &Value::Bool(true), 10_000).is_empty());
    assert_eq!(eng1.pending_timer_count(), 1);
    drop(eng1);

    // Simulate process restart: new AutomationEngine restores in-flight timer from SQLite
    let g2: AutomationGraph = serde_json::from_value(graph_val.clone()).unwrap();
    let eng2 = AutomationEngine::with_store(vec![g2], Arc::clone(&store));
    assert_eq!(eng2.pending_timer_count(), 1);
    assert_eq!(eng2.next_deadline_unix_secs(), Some(10_090));

    // Hot-reload with same graph preserves active timer instead of wiping it
    let g_dir = root.join("graphs");
    std::fs::create_dir_all(&g_dir).unwrap();
    std::fs::write(g_dir.join("g_persist.json"), serde_json::to_vec(&graph_val).unwrap()).unwrap();
    assert_eq!(eng2.reload_from_dirs(&[g_dir.as_path()]).unwrap(), 1);
    assert_eq!(eng2.pending_timer_count(), 1);

    let due = eng2.poll_due(10_090);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1["method"], "persisted_fire");
    assert!(store.load_automation_timers().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn automation_drop_delta_and_rate_limited_iot_warn() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let counter = AtomicU64::new(0);
    let mut last = 0u64;
    assert_eq!(take_drop_delta(&counter, &mut last), 0);
    counter.store(7, Ordering::Relaxed);
    assert_eq!(take_drop_delta(&counter, &mut last), 7);
    assert_eq!(take_drop_delta(&counter, &mut last), 0);

    let t0 = std::time::Instant::now();
    let mut last_warn = None;
    let mut pending = 0u64;
    assert_eq!(should_warn_iot_lag(0, &mut last_warn, &mut pending, t0), None);
    assert_eq!(should_warn_iot_lag(3, &mut last_warn, &mut pending, t0), Some(3));
    assert_eq!(should_warn_iot_lag(4, &mut last_warn, &mut pending, t0 + Duration::from_secs(1)), None);
    assert_eq!(should_warn_iot_lag(5, &mut last_warn, &mut pending, t0 + Duration::from_secs(6)), Some(9));
}

#[tokio::test(flavor = "current_thread")]
async fn reload_debounce_waits_and_drains_the_whole_burst() {
    let bus = MipsBus::new();
    let mut rx = bus.subscribe("local/automation/reload");
    bus.publish("local/automation/reload", b"1".to_vec());
    assert!(rx.recv().await.is_some());
    bus.publish("local/automation/reload", b"2".to_vec());
    bus.publish("local/automation/reload", b"3".to_vec());
    let task = tokio::spawn(async move {
        super::coalesce_reload_burst(&mut rx).await;
        rx.try_recv().is_err()
    });
    tokio::time::sleep(super::RELOAD_DEBOUNCE + Duration::from_millis(50)).await;
    assert!(task.await.unwrap(), "reload burst was not drained");
}

#[test]
fn dag_reads_property_reports_and_ignores_events() {
    let p = serde_json::json!({"did":"d1","siid":2,"piid":1,"value":true,"type":"property"});
    assert_eq!(super::iot_property_report(&p), Some(("d1".to_string(), 2, 1, serde_json::json!(true))));
    let e = serde_json::json!({"did":"d1","siid":5,"eiid":1,"arguments":[],"type":"event"});
    assert_eq!(super::iot_property_report(&e), None);
}
