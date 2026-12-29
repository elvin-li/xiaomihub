//! Behaviour tests of the implemented nodes (spec §4.7–§4.20), driven through the harness.
//!
//! Conventions: `sig(id)` is a `signalOr` sink (logs only signal links), `lvl(id)` is a
//! `logicOr` sink (logs only level links). Expected log lines have the `3|<ms>` prefix removed.

use super::{check_node, create_node};
use crate::primary::geek::harness::{node, Harness};
use crate::primary::geek::hotkv::{HotKv, TABLE_DEFAULT};
use crate::primary::geek::signal::Val;
use serde_json::{json, Value};

fn sig(id: &str) -> Value {
    node(id, "signalOr", json!({}), json!({"input1": null, "input2": null, "input3": null}), json!({"output": []}))
}

fn lvl(id: &str) -> Value {
    node(id, "logicOr", json!({}), json!({"input1": null}), json!({"output": []}))
}

fn graph_json(id: &str, nodes: Vec<Value>) -> Value {
    json!({"id": id, "cfg": {"id": id, "enable": true, "uiType": "t"}, "nodes": nodes})
}

fn start(h: &mut Harness, nodes: Vec<Value>) {
    h.add_graph("g", nodes).unwrap();
    h.expect_log(&[r#"|r|g|{"enable":true}"#]);
}

fn backup(h: &mut Harness) -> std::collections::BTreeMap<String, String> {
    h.engine.flush_backups();
    h.kv.table(TABLE_DEFAULT)
}

// ------------------------------------------------------------------ signalOr

#[test]
fn signal_or_validation_and_merge() {
    let ok = node("s", "signalOr", json!({}), json!({"input1": null, "input12": null}), json!({"output": []}));
    assert_eq!(check_node(&ok), Ok(()));
    let with_inputs = |i: Value| {
        let mut n = ok.clone();
        n["inputs"] = i;
        check_node(&n)
    };
    assert_eq!(with_inputs(json!({"foo": null})), Err("Invalid input name".into()));
    assert_eq!(with_inputs(json!({"input": null})), Ok(()), "`input` + empty number is 0");
    assert_eq!(with_inputs(json!({"input1.5": null})), Err("Invalid input name".into()));
    assert_eq!(with_inputs(json!({"input1": true})), Err("Invalid input input1".into()));
    let mut n = ok.clone();
    n["outputs"] = json!({});
    assert_eq!(check_node(&n), Err("No output".into()));
    n = ok.clone();
    n["type"] = json!("nop");
    assert_eq!(super::logic::check_signal_or(&n), Err("Wrong type".into()));

    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            node("s", "signalOr", json!({}), json!({"input1": null, "input2": null}), json!({"output": ["k.input1"]})),
            sig("k"),
        ],
    );
    h.inject_signal("g", "s", "input2");
    h.expect_log(&["|l|g|s.output|k.input1|null"]);
    h.inject_signal("g", "s", "input1");
    h.expect_log(&["|l|g|s.output|k.input1|null"]);
    h.inject_signal("g", "s", "undeclared");
    h.inject_level("g", "s", "input1", true);
    h.expect_log(&[]);
}

// ------------------------------------------------------------------ logicOr / logicAnd / logicNot

#[test]
fn logic_or_edge_triggered_with_backup() {
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            node("a", "logicOr", json!({}), json!({"input1": null, "input2": null}), json!({"output": ["k.input1", "s.input1"]})),
            lvl("k"),
            sig("s"),
        ],
    );
    h.inject_level("g", "a", "input1", false);
    h.expect_log(&[]); // OR(false, high-Z) = high-Z = initial lastState
    h.inject_level("g", "a", "input2", true);
    h.expect_log(&["|l|g|a.output|k.input1|true", "|l|g|a.output|s.input1|null"]);
    h.inject_level("g", "a", "input2", true);
    h.expect_log(&[]); // unchanged result
    h.inject_signal("g", "a", "input2");
    h.expect_log(&[]); // signals are ignored by gates
    let b = backup(&mut h);
    assert_eq!(b.get("g|a|input1").map(String::as_str), Some("false"));
    assert_eq!(b.get("g|a|input2").map(String::as_str), Some("true"));
    assert_eq!(b.get("g|a|lastState").map(String::as_str), Some("true"));
    h.inject_level("g", "a", "input2", false);
    h.expect_log(&["|l|g|a.output|k.input1|false"]);
    // high-Z input: result high-Z, printed as `undefined`, lastState backup is deleted.
    h.engine.set_state("g", "a", "input1", Val::HighZ, 0);
    h.expect_log(&["|l|g|a.output|k.input1|undefined"]);
    let b = backup(&mut h);
    assert!(!b.contains_key("g|a|input1") && !b.contains_key("g|a|lastState"), "{b:?}");
    assert_eq!(b.get("g|a|input2").map(String::as_str), Some("false"));
}

#[test]
fn logic_and_and_not() {
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            node("a", "logicAnd", json!({}), json!({"input1": null, "input2": null}), json!({"output": ["k.input1"]})),
            node("n", "logicNot", json!({}), json!({"input": null}), json!({"output": ["k.input1", "s.input2"]})),
            lvl("k"),
            sig("s"),
        ],
    );
    h.inject_level("g", "a", "input1", true);
    h.expect_log(&[]); // AND(true, high-Z) = high-Z
    h.inject_level("g", "a", "input2", false);
    h.expect_log(&["|l|g|a.output|k.input1|false"]);
    h.inject_level("g", "a", "input2", true);
    h.expect_log(&["|l|g|a.output|k.input1|true"]);
    // NOT: true -> false (level only), false -> true (level + pulse), high-Z -> high-Z.
    h.inject_level("g", "n", "input", true);
    h.expect_log(&["|l|g|n.output|k.input1|false"]);
    h.inject_level("g", "n", "input", false);
    h.expect_log(&["|l|g|n.output|k.input1|true", "|l|g|n.output|s.input2|null"]);
    h.inject_level("g", "n", "input", false);
    h.expect_log(&[]);
    h.engine.set_state("g", "n", "input", Val::HighZ, 0);
    h.expect_log(&["|l|g|n.output|k.input1|undefined"]);
    let b = backup(&mut h);
    assert_eq!(b.get("g|a|lastState").map(String::as_str), Some("true"));
    assert!(!b.contains_key("g|n|lastState"));
}

#[test]
fn gate_validation_errors() {
    let g = |ty: &str, inputs: Value, outputs: Value| node("x", ty, json!({}), inputs, outputs);
    for ty in ["logicOr", "logicAnd"] {
        assert_eq!(check_node(&g(ty, json!({"input1": null}), json!({"output": []}))), Ok(()));
        assert_eq!(check_node(&g(ty, json!({"a": null}), json!({"output": []}))), Err("Invalid input name".into()));
        assert_eq!(check_node(&g(ty, json!({"input1": 1}), json!({"output": []}))), Err("Invalid input input1".into()));
        assert_eq!(check_node(&g(ty, json!({"input1": true}), json!({}))), Err("No output".into()));
    }
    assert_eq!(check_node(&g("logicNot", json!({}), json!({"output": []}))), Err("No input".into()));
    assert_eq!(check_node(&g("logicNot", json!({"input": 0}), json!({"output": []}))), Err("Invalid input".into()));
    assert_eq!(check_node(&g("logicNot", json!({"input": false}), json!({}))), Err("No output".into()));
    assert_eq!(check_node(&g("logicNot", json!({"input": null}), json!({"output": []}))), Ok(()));
}

// ------------------------------------------------------------------ condition

fn condition_graph(h: &mut Harness) {
    start(
        h,
        vec![
            node("c", "condition", json!({}), json!({"trigger": null, "condition": null}), json!({"met": ["s.input1"], "unmet": ["s.input2"]})),
            node("src", "signalOr", json!({}), json!({"input1": null}), json!({"output": ["c.trigger"]})),
            node("lv", "logicOr", json!({}), json!({"input1": null}), json!({"output": ["c.condition"]})),
            sig("s"),
        ],
    );
}

#[test]
fn condition_gates_trigger_after_zero_delay() {
    let mut h = Harness::new();
    condition_graph(&mut h);
    h.inject_signal("g", "c", "trigger");
    h.expect_log(&["|l|g|c.unmet|s.input2|null"]); // high-Z condition counts as unmet
    h.inject_level("g", "c", "condition", true);
    h.inject_signal("g", "c", "trigger");
    h.expect_log(&["|l|g|c.met|s.input1|null"]);
    h.inject_level("g", "c", "condition", false);
    h.inject_signal("g", "c", "trigger");
    h.expect_log(&["|l|g|c.unmet|s.input2|null"]);
    // The trigger waits one tick: a level arriving in the same tick wins, in both directions.
    h.engine.set_state("g", "c", "trigger", Val::SIGNAL, 0);
    h.engine.set_state("g", "c", "condition", Val::bool(true), 0);
    assert!(h.log_lines().is_empty(), "nothing before the timer tick");
    h.settle();
    h.expect_log(&["|l|g|c.met|s.input1|null"]);
    h.engine.set_state("g", "c", "trigger", Val::SIGNAL, 0);
    h.engine.set_state("g", "c", "condition", Val::bool(false), 0);
    h.settle();
    h.expect_log(&["|l|g|c.unmet|s.input2|null"]);
    // Two triggers in one tick answer twice.
    h.engine.set_state("g", "c", "trigger", Val::SIGNAL, 0);
    h.engine.set_state("g", "c", "trigger", Val::SIGNAL, 0);
    h.settle();
    assert_eq!(h.log_lines().len(), 2);
}

#[test]
fn condition_links_backup_and_validation() {
    let mut h = Harness::new();
    condition_graph(&mut h);
    h.inject_signal("g", "src", "input1");
    h.expect_log(&["|l|g|src.output|c.trigger|null", "|l|g|c.unmet|s.input2|null"]);
    h.inject_level("g", "lv", "input1", true);
    h.expect_log(&["|l|g|lv.output|c.condition|true"]);
    assert_eq!(backup(&mut h).get("g|c|condition").map(String::as_str), Some("true"));
    h.engine.set_state("g", "c", "condition", Val::HighZ, 0);
    assert!(!backup(&mut h).contains_key("g|c|condition"));

    let c = |inputs: Value, outputs: Value| node("c", "condition", json!({}), inputs, outputs);
    let ok_in = json!({"trigger": null, "condition": null});
    let ok_out = json!({"met": [], "unmet": []});
    assert_eq!(check_node(&c(ok_in.clone(), ok_out.clone())), Ok(()));
    assert_eq!(check_node(&c(json!({"condition": null}), ok_out.clone())), Err("No trigger".into()));
    assert_eq!(check_node(&c(json!({"trigger": true, "condition": null}), ok_out.clone())), Err("Invlaid trigger".into()));
    assert_eq!(check_node(&c(json!({"trigger": null}), ok_out.clone())), Err("No condition".into()));
    assert_eq!(check_node(&c(json!({"trigger": null, "condition": 3}), ok_out.clone())), Err("Invalid condition".into()));
    assert_eq!(check_node(&c(ok_in.clone(), json!({"unmet": []}))), Err("No met".into()));
    assert_eq!(check_node(&c(ok_in, json!({"met": []}))), Err("No unmet".into()));
}

// ------------------------------------------------------------------ onlyNTimes / counter

fn only_n(n: i64) -> Value {
    node("o", "onlyNTimes", json!({"n": n}), json!({"input": null, "zero": null}), json!({"output": ["s.input1"]}))
}

#[test]
fn only_n_times_counts_and_resets() {
    let mut h = Harness::new();
    start(&mut h, vec![only_n(2), sig("s")]);
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"n":1}"#, "|l|g|o.output|s.input1|null"]);
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"n":2}"#, "|l|g|o.output|s.input1|null"]);
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"max":true}"#]);
    assert_eq!(backup(&mut h).get("g|o|counter").map(String::as_str), Some("2"));
    h.inject_signal("g", "o", "zero");
    h.expect_log(&[r#"|i|g|o|{"n":0}"#]);
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"n":1}"#, "|l|g|o.output|s.input1|null"]);
    // Levels on a signal port are stored but do not count.
    h.inject_level("g", "o", "input", true);
    h.expect_log(&[]);
}

#[test]
fn only_n_times_and_counter_validation() {
    for ty in ["onlyNTimes", "counter"] {
        let n = |props: Value, inputs: Value, outputs: Value| node("x", ty, props, inputs, outputs);
        let ins = json!({"input": null, "zero": null});
        assert_eq!(check_node(&n(json!({"n": 1}), ins.clone(), json!({"output": []}))), Ok(()));
        assert_eq!(check_node(&n(json!({"n": 0}), ins.clone(), json!({"output": []}))), Err("Invalid n".into()));
        assert_eq!(check_node(&n(json!({"n": 1.5}), ins.clone(), json!({"output": []}))), Err("Invalid n".into()));
        assert_eq!(check_node(&n(json!({"n": "2"}), ins.clone(), json!({"output": []}))), Err("Invalid n".into()));
        assert_eq!(check_node(&n(json!({}), ins.clone(), json!({"output": []}))), Err("Invalid n".into()));
        assert_eq!(check_node(&n(json!({"n": 1}), json!({"zero": null}), json!({"output": []}))), Err("No input".into()));
        assert_eq!(check_node(&n(json!({"n": 1}), json!({"input": null}), json!({"output": []}))), Err("No zero".into()));
        assert_eq!(check_node(&n(json!({"n": 1}), ins, json!({}))), Err("No output".into()));
    }
}

#[test]
fn counter_levels_and_saturates_at_n() {
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            node("c", "counter", json!({"n": 2}), json!({"input": null, "zero": null}), json!({"output": ["k.input1", "s.input1"]})),
            lvl("k"),
            sig("s"),
        ],
    );
    h.inject_signal("g", "c", "input");
    h.expect_log(&[r#"|i|g|c|{"n":1}"#]);
    h.inject_signal("g", "c", "input");
    h.expect_log(&[r#"|i|g|c|{"n":2}"#, "|l|g|c.output|k.input1|true", "|l|g|c.output|s.input1|null"]);
    // Past n the count stays at n: logged, no output, nothing written.
    h.engine.flush_backups();
    let writes = h.kv.writes.load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..3 {
        h.inject_signal("g", "c", "input");
        h.expect_log(&[r#"|i|g|c|{"n":2}"#]);
    }
    assert_eq!(backup(&mut h).get("g|c|counter").map(String::as_str), Some("2"));
    assert_eq!(h.kv.writes.load(std::sync::atomic::Ordering::Relaxed), writes, "saturated inputs write no backup");
    h.inject_signal("g", "c", "zero");
    h.expect_log(&[r#"|i|g|c|{"n":0}"#, "|l|g|c.output|k.input1|false"]);
    h.inject_signal("g", "c", "zero");
    h.expect_log(&[r#"|i|g|c|{"n":0}"#, "|l|g|c.output|k.input1|false"]);
    assert_eq!(backup(&mut h).get("g|c|counter").map(String::as_str), Some("0"));
}

#[test]
fn counter_clamps_an_oversized_stored_count_and_counts_again_after_zero() {
    let mut h = Harness::new();
    let c = node("c", "counter", json!({"n": 2}), json!({"input": null, "zero": null}), json!({"output": ["k.input1"]}));
    h.engine.api_set_graph(&graph_json("g", vec![c, lvl("k")])).unwrap();
    // A backup written by the unbounded official counter (or before `n` was lowered).
    h.engine.flush_backups();
    h.kv.apply(TABLE_DEFAULT, &[("g|c|counter".to_string(), "57".to_string())], &[]).unwrap();
    h.restart();
    h.take_log();
    h.inject_signal("g", "c", "input");
    h.expect_log(&[r#"|i|g|c|{"n":2}"#]);
    assert_eq!(backup(&mut h).get("g|c|counter").map(String::as_str), Some("2"));
    h.inject_signal("g", "c", "zero");
    h.take_log();
    h.inject_signal("g", "c", "input");
    h.inject_signal("g", "c", "input");
    h.expect_log(&[r#"|i|g|c|{"n":1}"#, r#"|i|g|c|{"n":2}"#, "|l|g|c.output|k.input1|true"]);
}

#[test]
fn counters_survive_a_restart() {
    let mut h = Harness::new();
    h.engine.api_set_graph(&graph_json("g", vec![only_n(2), sig("s")])).unwrap();
    h.inject_signal("g", "o", "input");
    h.inject_signal("g", "o", "input");
    h.take_log();
    h.restart();
    // A graph that has backup rows loads without the `r` line.
    h.expect_log(&[]);
    assert!(h.engine.has_graph("g"));
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"max":true}"#]);
    // Re-saving the graph resets state (backups are cleared, spec §5.1).
    h.engine.api_set_graph(&graph_json("g", vec![only_n(2), sig("s")])).unwrap();
    assert!(!backup(&mut h).contains_key("g|o|counter"));
    h.take_log();
    h.inject_signal("g", "o", "input");
    h.expect_log(&[r#"|i|g|o|{"n":1}"#, "|l|g|o.output|s.input1|null"]);
}

// ------------------------------------------------------------------ modeSwitch

fn mode3() -> Value {
    node(
        "m",
        "modeSwitch",
        json!({}),
        json!({"input": null}),
        json!({"output0": ["s.input1"], "output1": ["s.input2"], "output2": ["s.input3"]}),
    )
}

#[test]
fn mode_switch_round_robin_and_restore() {
    let mut h = Harness::new();
    h.engine.api_set_graph(&graph_json("g", vec![mode3(), sig("s")])).unwrap();
    h.take_log();
    for expect in ["m.output0|s.input1", "m.output1|s.input2", "m.output2|s.input3", "m.output0|s.input1"] {
        h.inject_signal("g", "m", "input");
        let line = format!("|l|g|{expect}|null");
        h.expect_log(&[line.as_str()]);
    }
    h.inject_signal("g", "m", "input"); // -> output1
    h.take_log();
    assert_eq!(backup(&mut h).get("g|m|currentMode").map(String::as_str), Some("1"));
    h.restart();
    h.inject_signal("g", "m", "input");
    h.expect_log(&["|l|g|m.output2|s.input3|null"]);
}

#[test]
fn mode_switch_validation() {
    let m = |outputs: Value, inputs: Value| node("m", "modeSwitch", json!({}), inputs, outputs);
    assert_eq!(check_node(&m(json!({"output0": [], "output1": []}), json!({"input": null}))), Ok(()));
    assert_eq!(check_node(&m(json!({"output0": [], "output2": []}), json!({"input": null}))), Err("output1 missing".into()));
    assert_eq!(check_node(&m(json!({"output": []}), json!({"input": null}))), Err("output0 missing".into()));
    assert_eq!(check_node(&m(json!({"output0": []}), json!({}))), Err("No input".into()));
}

// ------------------------------------------------------------------ register

#[test]
fn register_latch_and_restore() {
    let mut h = Harness::new();
    h.engine
        .api_set_graph(&graph_json(
            "g",
            vec![
                node("r", "register", json!({}), json!({"setTrue": null, "setFalse": null}), json!({"output": ["k.input1", "s.input1"]})),
                lvl("k"),
                sig("s"),
            ],
        ))
        .unwrap();
    h.take_log();
    h.inject_signal("g", "r", "setFalse");
    h.expect_log(&["|l|g|r.output|k.input1|false"]); // initial high-Z differs from false
    h.inject_signal("g", "r", "setFalse");
    h.expect_log(&[]);
    h.inject_signal("g", "r", "setTrue");
    h.expect_log(&["|l|g|r.output|k.input1|true", "|l|g|r.output|s.input1|null"]);
    h.inject_signal("g", "r", "setTrue");
    h.expect_log(&[]);
    assert_eq!(backup(&mut h).get("g|r|register").map(String::as_str), Some("true"));
    h.restart();
    h.inject_signal("g", "r", "setTrue");
    h.expect_log(&[]); // restored as true
    h.inject_signal("g", "r", "setFalse");
    h.expect_log(&["|l|g|r.output|k.input1|false"]);
    let r = |inputs: Value, outputs: Value| node("r", "register", json!({}), inputs, outputs);
    assert_eq!(check_node(&r(json!({"setFalse": null}), json!({"output": []}))), Err("No setTrue".into()));
    assert_eq!(check_node(&r(json!({"setTrue": null}), json!({"output": []}))), Err("No setFalse".into()));
    assert_eq!(check_node(&r(json!({"setTrue": null, "setFalse": null}), json!({}))), Err("No output".into()));
}

// ------------------------------------------------------------------ onLoad / nop / stubs

#[test]
fn on_load_fires_during_construction_and_after_restart() {
    let mut h = Harness::new();
    h.engine
        .api_set_graph(&graph_json(
            "g",
            vec![node("a", "onLoad", json!({}), json!({}), json!({"output": ["s.input1"]})), sig("s"), node("p", "nop", json!({}), json!({}), json!({}))],
        ))
        .unwrap();
    // Destination exists (all nodes are constructed before any init) even though it is later in the array.
    h.expect_log(&[r#"|r|g|{"enable":true}"#, "|l|g|a.output|s.input1|null"]);
    h.restart();
    h.expect_log(&[r#"|r|g|{"enable":true}"#, "|l|g|a.output|s.input1|null"]);
    assert_eq!(check_node(&node("a", "onLoad", json!({}), json!({}), json!({}))), Err("No output".into()));
    let mut wrong = node("a", "onLoad", json!({}), json!({}), json!({"output": []}));
    wrong["type"] = json!("nop");
    assert_eq!(super::misc::check_on_load(&wrong), Err("Wrong type".into()));
    // nop validates only through the common checks.
    assert_eq!(check_node(&node("p", "nop", json!(null), json!({}), json!({}))), Err("Invalid props".into()));
    assert_eq!(check_node(&node("p", "nop", json!({"x": 1}), json!({"any": 1}), json!({"o": ["a.b"]}))), Ok(()));
}

#[test]
fn deleting_a_graph_clears_its_backups() {
    let mut h = Harness::new();
    start(&mut h, vec![only_n(3), sig("s")]);
    h.inject_signal("g", "o", "input");
    h.take_log();
    assert!(backup(&mut h).contains_key("g|o|counter"));
    h.engine.delete_graph("g");
    assert!(backup(&mut h).is_empty());
}
