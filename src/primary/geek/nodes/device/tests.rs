//! Behaviour tests of the device nodes (spec §4.1–§4.3, §4.21, §4.22), driven through the harness.
//!
//! `sig(id)` is a `signalOr` sink (logs signal links only), `lvl(id)` a `logicOr` sink (logs
//! level links only). Expected log lines have the `3|<ms>` prefix removed.

use super::convert_for_var;
use crate::primary::geek::nodes::check_node;
use crate::primary::geek::device::DeviceOp;
use crate::primary::geek::harness::{node, Harness};
use crate::primary::geek::hotkv::{HotKv, TABLE_DEFAULT};
use crate::primary::geek::signal::Val;
use crate::primary::geek::node::NodeError;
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

/// `base` with `patch` applied; a `null` in the patch removes the key.
fn p(base: Value, patch: Value) -> Value {
    let mut b = base;
    for (k, v) in patch.as_object().unwrap() {
        if v.is_null() {
            b.as_object_mut().unwrap().remove(k);
        } else {
            b[k.as_str()] = v.clone();
        }
    }
    b
}

fn backup(h: &mut Harness) -> std::collections::BTreeMap<String, String> {
    h.engine.flush_backups();
    h.kv.table(TABLE_DEFAULT)
}

fn mk_var(h: &mut Harness, scope: &str, id: &str, ty: &str, value: Option<Value>) {
    let mut e = json!({"scope": scope, "id": id, "type": ty});
    if let Some(v) = value {
        e["value"] = v;
    }
    h.engine.vars.create(&e).unwrap();
}

fn var(h: &Harness, scope: &str, id: &str) -> Result<Value, String> {
    h.engine.vars.get_value(&json!({"scope": scope, "id": id}))
}

// ------------------------------------------------------------------ validation

fn di_node(props: Value) -> Value {
    node("d", "deviceInput", props, json!({}), json!({"output": []}))
}

fn di_prop() -> Value {
    json!({"did": "lamp", "siid": 2, "piid": 1, "dtype": "int", "operator": ">=", "v1": 5})
}

fn di_event() -> Value {
    json!({"did": "btn", "siid": 3, "eiid": 1})
}

fn chk_di(patch: Value) -> Result<(), String> {
    check_node(&di_node(p(di_prop(), patch)))
}

fn chk_ev(patch: Value) -> Result<(), String> {
    check_node(&di_node(p(di_event(), patch)))
}

#[test]
fn device_input_property_validation_messages() {
    assert_eq!(check_node(&di_node(di_prop())), Ok(()));
    let mut wrong = di_node(di_prop());
    wrong["type"] = json!("deviceGet");
    assert_eq!(super::check_device_input(&wrong), Err("Wrong type".into()));
    assert_eq!(chk_di(json!({"did": 1})), Err("Invalid did".into()));
    assert_eq!(chk_di(json!({"did": null})), Err("Invalid did".into()));
    assert_eq!(chk_di(json!({"siid": 1.5})), Err("Invalid siid".into()));
    assert_eq!(chk_di(json!({"piid": "1"})), Err("Invalid piid".into()));
    assert_eq!(chk_di(json!({"dtype": "bool"})), Err("Invalid dtype".into()));
    assert_eq!(chk_di(json!({"operator": null})), Err("Inavlid operator".into()));
    assert_eq!(chk_di(json!({"v1": null})), Err("Invalid v1".into()));
    assert_eq!(chk_di(json!({"operator": "between"})), Err("Invalid v2".into()));
    assert_eq!(chk_di(json!({"operator": "~"})), Err("Invalid operator".into()));
    assert_eq!(chk_di(json!({"v1": 1.5})), Err("Invalid v1".into()));
    assert_eq!(chk_di(json!({"operator": "include", "v1": 3})), Err("Invalid v1".into()));
    assert_eq!(chk_di(json!({"operator": "include", "v1": [1, 2.5]})), Err("Invalid v1 element".into()));
    assert_eq!(chk_di(json!({"operator": "include", "v1": [1, 2]})), Ok(()));
    assert_eq!(chk_di(json!({"v2": 1.5})), Err("Invalid v2".into()));
    assert_eq!(chk_di(json!({"operator": "between", "v2": 9})), Ok(()));
    let f = |patch: Value| chk_di(p(json!({"dtype": "float", "operator": ">", "v1": 1.5}), patch));
    assert_eq!(f(json!({})), Ok(()));
    assert_eq!(f(json!({"operator": ">="})), Err("Invalid operator".into()));
    assert_eq!(f(json!({"v1": "1"})), Err("Invalid v1".into()));
    assert_eq!(f(json!({"v2": "1"})), Err("Invalid v2".into()));
    let b = |patch: Value| chk_di(p(json!({"dtype": "boolean", "operator": "=", "v1": true}), patch));
    assert_eq!(b(json!({})), Ok(()));
    assert_eq!(b(json!({"operator": ">"})), Err("Invalid operator".into()));
    assert_eq!(b(json!({"v1": 1})), Err("Invalid v1".into()));
    let s = |patch: Value| chk_di(p(json!({"dtype": "string", "operator": "=", "v1": "x"}), patch));
    assert_eq!(s(json!({})), Ok(()));
    assert_eq!(s(json!({"operator": "!="})), Err("Invalid operator".into()));
    assert_eq!(s(json!({"v1": 1})), Err("Invalid v1".into()));
    let mut no_out = di_node(di_prop());
    no_out["outputs"] = json!({});
    assert_eq!(check_node(&no_out), Err("No output".into()));
}

#[test]
fn device_input_event_validation_messages() {
    assert_eq!(check_node(&di_node(di_event())), Ok(()));
    assert_eq!(chk_ev(json!({"eiid": null})), Err("Not property nor event".into()));
    assert_eq!(chk_ev(json!({"eiid": "1"})), Err("Invalid eiid".into()));
    assert_eq!(chk_ev(json!({"arguments": "x"})), Err("Invalid arguments".into()));
    assert_eq!(chk_ev(json!({"arguments": []})), Ok(()));
    let a = |arg: Value| chk_ev(json!({"arguments": [arg]}));
    assert_eq!(a(json!({"piid": 1.5, "dtype": "int"})), Err("Invalid arg piid".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "x"})), Err("Invalid arg dtype".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "int"})), Ok(()), "no operator: v1 is not checked");
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "="})), Err("Invalid arg v1".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "between", "v1": 1})), Err("Invalid arg v2".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "~", "v1": 1})), Err("Invalid arg operator".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "=", "v1": 1.5})), Err("Invalid arg v1".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "include", "v1": 1})), Err("Invalid arg v1".into()));
    assert_eq!(
        a(json!({"piid": 1, "dtype": "int", "operator": "include", "v1": [1, "a"]})),
        Err("Invalid arg v1 element".into())
    );
    assert_eq!(a(json!({"piid": 1, "dtype": "int", "operator": "=", "v1": 1, "v2": 0.5})), Err("Invalid arg v2".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "float", "operator": "=", "v1": 1.5})), Err("Invalid arg operator".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "float", "operator": ">", "v1": "x"})), Err("Invalid arg v1".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "float", "operator": ">", "v1": 1, "v2": "x"})), Err("Invalid arg v2".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "boolean", "operator": ">", "v1": true})), Err("Invalid arg operator".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "boolean", "operator": "=", "v1": 1})), Err("Invalid arg v1".into()));
    // Official quirk: the string branch reports the node-level texts.
    assert_eq!(a(json!({"piid": 1, "dtype": "string", "operator": ">", "v1": "a"})), Err("Invalid operator".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "string", "operator": "=", "v1": 1})), Err("Invalid v1".into()));
    assert_eq!(a(json!({"piid": 1, "dtype": "string", "operator": "=", "v1": "a"})), Ok(()));
    assert_eq!(chk_ev(json!({"arguments": [null]})), Err("cannot read property 'piid' of null".into()));
}

fn do_prop() -> Value {
    json!({"did": "fan", "siid": 2, "piid": 1, "value": true})
}

fn do_node(props: Value) -> Value {
    node("o", "deviceOutput", props, json!({"trigger": null}), json!({"output": []}))
}

#[test]
fn device_output_validation_messages() {
    let c = |patch: Value| check_node(&do_node(p(do_prop(), patch)));
    assert_eq!(c(json!({})), Ok(()));
    assert_eq!(c(json!({"did": 5})), Err("Invalid did".into()));
    assert_eq!(c(json!({"siid": "2"})), Err("Invalid siid".into()));
    assert_eq!(c(json!({"piid": 1.5})), Err("Invalid piid".into()));
    assert_eq!(c(json!({"value": null})), Err("No value nor scope".into()));
    let var_src = json!({"did": "fan", "siid": 2, "piid": 1, "scope": "global", "id": "v1", "dtype": "boolean"});
    let v = |patch: Value| check_node(&do_node(p(var_src.clone(), patch)));
    assert_eq!(v(json!({})), Ok(()));
    assert_eq!(v(json!({"scope": 1})), Err("Invalid scope".into()));
    assert_eq!(v(json!({"id": 1})), Err("Invalid id".into()));
    assert_eq!(v(json!({"dtype": "int"})), Err("Invalid dtype".into()));
    assert_eq!(v(json!({"dtype": "number"})), Err("Invalid max".into()));
    assert_eq!(v(json!({"dtype": "number", "max": 1})), Err("Invalid min".into()));
    assert_eq!(v(json!({"dtype": "number", "max": 1, "min": 0})), Err("Invalid step".into()));
    assert_eq!(v(json!({"dtype": "number", "max": 1, "min": 0, "step": 1})), Ok(()));
    let act = json!({"did": "fan", "siid": 2, "aiid": 1});
    let a = |patch: Value| check_node(&do_node(p(act.clone(), patch)));
    assert_eq!(a(json!({})), Ok(()), "ins is optional");
    assert_eq!(a(json!({"aiid": null})), Err("No piid or aiid".into()));
    assert_eq!(a(json!({"aiid": "1"})), Err("Invalid aiid".into()));
    assert_eq!(a(json!({"ins": 1})), Err("Invalid ins".into()));
    assert_eq!(a(json!({"ins": [{"value": 1}]})), Err("Invalid in.piid".into()));
    assert_eq!(a(json!({"ins": [{"piid": 1.5, "value": 1}]})), Err("Invalid in.piid".into()));
    assert_eq!(a(json!({"ins": [{"piid": 1}]})), Err("No in.value nor in.scope".into()));
    assert_eq!(a(json!({"ins": [{"piid": 1, "scope": 1}]})), Err("Invalid in.scope".into()));
    assert_eq!(a(json!({"ins": [{"piid": 1, "scope": "g", "id": 1}]})), Err("Invalid in.id".into()));
    assert_eq!(a(json!({"ins": [{"piid": 1, "scope": "g", "id": "a", "dtype": "int"}]})), Err("Invalid in.dtype".into()));
    let n = json!({"piid": 1, "scope": "g", "id": "a", "dtype": "number"});
    assert_eq!(a(json!({"ins": [n]})), Err("Invalid i.max".into()));
    assert_eq!(a(json!({"ins": [p(n.clone(), json!({"max": 1}))]})), Err("Invalid i.min".into()));
    assert_eq!(a(json!({"ins": [p(n.clone(), json!({"max": 1, "min": 1}))]})), Err("Invalid i.step".into()));
    assert_eq!(a(json!({"ins": [p(n, json!({"max": 1, "min": 1, "step": 1}))]})), Ok(()));
    assert_eq!(a(json!({"ins": [{"piid": 1, "value": "x"}, {"piid": 2, "value": 3}]})), Ok(()));
    let mut no_trigger = do_node(do_prop());
    no_trigger["inputs"] = json!({});
    assert_eq!(check_node(&no_trigger), Err("No trigger".into()));
    let mut no_out = do_node(do_prop());
    no_out["outputs"] = json!({});
    assert_eq!(check_node(&no_out), Err("No output".into()));
}

fn dg_props() -> Value {
    json!({"did": "t", "siid": 2, "piid": 1, "dtype": "int", "operator": ">", "v1": 20})
}

fn dg_node(props: Value) -> Value {
    node("q", "deviceGet", props, json!({"input": null}), json!({"output": [], "output2": []}))
}

#[test]
fn device_get_validation_messages() {
    let c = |patch: Value| check_node(&dg_node(p(dg_props(), patch)));
    assert_eq!(c(json!({})), Ok(()));
    assert_eq!(c(json!({"did": null})), Err("Invalid did".into()));
    assert_eq!(c(json!({"did": 1})), Err("Invalid did".into()));
    assert_eq!(c(json!({"siid": null})), Err("Invalid siid".into()));
    assert_eq!(c(json!({"piid": null})), Err("Not a property".into()));
    assert_eq!(c(json!({"piid": "1"})), Err("Invalid piid".into()));
    assert_eq!(c(json!({"dtype": null})), Err("Invalid dtype".into()));
    assert_eq!(c(json!({"dtype": "x"})), Err("Invalid dtype".into()));
    assert_eq!(c(json!({"operator": null})), Err("Inavlid operator".into()));
    assert_eq!(c(json!({"v1": null})), Err("Invalid v1".into()));
    assert_eq!(c(json!({"operator": "between"})), Err("Invalid v2".into()));
    assert_eq!(c(json!({"operator": "~"})), Err("Invalid operator".into()));
    assert_eq!(c(json!({"operator": "include", "v1": [1, "x"]})), Err("Invalid v1".into()), "no `element` suffix");
    assert_eq!(c(json!({"v2": 1.5})), Err("Invalid v2".into()));
    assert_eq!(c(json!({"dtype": "string", "operator": "=", "v1": 1})), Err("Invalid v1".into()));
    let mut n = dg_node(dg_props());
    n["inputs"] = json!({});
    assert_eq!(check_node(&n), Err("No input".into()));
    let mut n = dg_node(dg_props());
    n["outputs"] = json!({"output": []});
    assert_eq!(check_node(&n), Err("No output2".into()));
    n["outputs"] = json!({"output2": []});
    assert_eq!(check_node(&n), Err("No output".into()));
}

fn is_prop() -> Value {
    json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "temp"})
}

fn is_node(props: Value) -> Value {
    node("v", "deviceInputSetVar", props, json!({}), json!({"output": []}))
}

#[test]
fn device_input_set_var_validation_messages() {
    let c = |patch: Value| check_node(&is_node(p(is_prop(), patch)));
    assert_eq!(c(json!({})), Ok(()));
    assert_eq!(c(json!({"did": 1})), Err("Invalid did".into()));
    assert_eq!(c(json!({"siid": 1.5})), Err("Invalid siid".into()));
    assert_eq!(c(json!({"piid": 1.5})), Err("Invalid piid".into()));
    assert_eq!(c(json!({"dtype": "int"})), Err("Invalid dtype".into()));
    assert_eq!(c(json!({"scope": 1})), Err("Invalid scope".into()));
    assert_eq!(c(json!({"id": 1})), Err("Invalid var id".into()));
    assert_eq!(c(json!({"preload": "yes"})), Err("Invalid preload".into()));
    assert_eq!(c(json!({"preload": true})), Ok(()));
    let ev = json!({"did": "t", "siid": 2, "eiid": 1, "arguments": [{"piid": 1, "dtype": "number", "scope": "global", "id": "a"}]});
    let e = |patch: Value| check_node(&is_node(p(ev.clone(), patch)));
    assert_eq!(e(json!({})), Ok(()));
    assert_eq!(e(json!({"eiid": null})), Err("Not property nor event".into()));
    assert_eq!(e(json!({"eiid": 1.5})), Err("Invalid eiid".into()));
    assert_eq!(e(json!({"arguments": null})), Err("Invalid arguments".into()), "arguments is required here");
    assert_eq!(e(json!({"arguments": [{"piid": "1"}]})), Err("Invalid arg piid".into()));
    assert_eq!(e(json!({"arguments": [{"piid": 1, "dtype": "int"}]})), Err("Invalid dtype".into()));
    assert_eq!(e(json!({"arguments": [{"piid": 1, "dtype": "string"}]})), Ok(()), "scope is optional");
    assert_eq!(e(json!({"arguments": [{"piid": 1, "dtype": "string", "scope": 1}]})), Err("Invalid scope".into()));
    assert_eq!(e(json!({"arguments": [{"piid": 1, "dtype": "string", "scope": "g", "id": 1}]})), Err("Invalid var id".into()));
    let mut n = is_node(is_prop());
    n["outputs"] = json!({});
    assert_eq!(check_node(&n), Err("No output".into()));
}

#[test]
fn device_get_set_var_validation_messages() {
    let mk = |props: Value| node("v", "deviceGetSetVar", props, json!({"input": null}), json!({"output": []}));
    let c = |patch: Value| check_node(&mk(p(is_prop(), patch)));
    assert_eq!(c(json!({})), Ok(()));
    assert_eq!(c(json!({"did": 1})), Err("Invalid did".into()));
    assert_eq!(c(json!({"siid": "x"})), Err("Invalid siid".into()));
    assert_eq!(c(json!({"piid": null})), Err("Not a property".into()));
    assert_eq!(c(json!({"piid": 1.5})), Err("Invalid piid".into()));
    assert_eq!(c(json!({"dtype": "float"})), Err("Invalid dtype".into()));
    assert_eq!(c(json!({"scope": 1})), Err("Invalid scope".into()));
    assert_eq!(c(json!({"id": 1})), Err("Invalid var id".into()));
    let mut n = mk(is_prop());
    n["inputs"] = json!({});
    assert_eq!(check_node(&n), Err("No inputs.input".into()));
    let mut n = mk(is_prop());
    n["outputs"] = json!({});
    assert_eq!(check_node(&n), Err("No output".into()));
}

// ------------------------------------------------------------------ deviceInput (property)

fn lamp(props: Value) -> Value {
    node("d", "deviceInput", props, json!({}), json!({"output": ["s.input1", "l.input1"]}))
}

fn lamp_on() -> Value {
    json!({"did": "lamp", "siid": 2, "piid": 1, "dtype": "boolean", "operator": "=", "v1": true})
}

#[test]
fn device_input_is_edge_triggered_and_normalises_booleans() {
    let mut h = Harness::new();
    start(&mut h, vec![lamp(lamp_on()), sig("s"), lvl("l")]);
    // First report always emits (lastState starts high-Z): level, then the pulse when true.
    assert!(h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": 1})), "somebody listens");
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
    // Same result again: nothing.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&[]);
    // 2 is not `1` and not `true`: normalised to false, a change: level only.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": 2}));
    h.expect_log(&["|l|g|d.output|l.input1|false"]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": false}));
    h.expect_log(&[]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
    assert!(!h.notify(json!({"did": "other", "siid": 2, "piid": 1, "value": true})), "nobody listens");
    assert!(!h.notify(json!({"did": "lamp", "siid": 2, "piid": 9, "value": true})));
}

#[test]
fn device_input_numeric_operators() {
    let mut h = Harness::new();
    let hot = json!({"did": "t", "siid": 2, "piid": 1, "dtype": "int", "operator": ">=", "v1": 30});
    start(&mut h, vec![lamp(hot), sig("s"), lvl("l")]);
    let report = |h: &mut Harness, v: Value| {
        h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": v}));
    };
    report(&mut h, json!(25));
    h.expect_log(&["|l|g|d.output|l.input1|false"]);
    report(&mut h, json!(26));
    h.expect_log(&[]);
    report(&mut h, json!(30));
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
    report(&mut h, json!(31));
    h.expect_log(&[]);
    // A string is not a number: `typeof v === "number"` fails.
    report(&mut h, json!("40"));
    h.expect_log(&["|l|g|d.output|l.input1|false"]);
}

#[test]
fn device_input_null_report_is_a_signal_that_reevaluates_the_old_value() {
    let mut h = Harness::new();
    start(&mut h, vec![lamp(lamp_on()), sig("s"), lvl("l")]);
    // First report is `null`: value was never stored, undefined -> normalised to false.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": null}));
    h.expect_log(&["|l|g|d.output|l.input1|false"]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1}));
    h.expect_log(&[]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": 1}));
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
    // `null` re-runs the compare with the stored `true`: no change.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": null}));
    h.expect_log(&[]);
}

#[test]
fn device_input_last_state_backup_and_restart() {
    let mut h = Harness::new();
    h.engine.api_set_graph(&graph_json("g", vec![lamp(lamp_on()), sig("s"), lvl("l")])).unwrap();
    h.take_log();
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.take_log();
    assert_eq!(backup(&mut h).get("g|d|lastState").map(String::as_str), Some("true"));
    h.restart();
    h.expect_log(&[]);
    // lastState was restored: the same result is not an edge any more.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&[]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": false}));
    h.expect_log(&["|l|g|d.output|l.input1|false"]);
    assert_eq!(backup(&mut h).get("g|d|lastState").map(String::as_str), Some("false"));
    // Full backup only holds booleans; a fresh node has none.
    let mut h2 = Harness::new();
    start(&mut h2, vec![lamp(lamp_on()), sig("s"), lvl("l")]);
    assert!(h2.engine.generate_backup().is_empty());
    h2.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    assert_eq!(h2.engine.generate_backup().get("g|d|lastState").map(String::as_str), Some("true"));
    // Deleting the graph clears the key.
    h2.engine.delete_graph("g");
    assert!(!backup(&mut h2).contains_key("g|d|lastState"));
}

#[test]
fn device_input_ignores_non_boolean_backup() {
    let mut h = Harness::new();
    
    h.engine.api_set_graph(&graph_json("g", vec![lamp(lamp_on()), sig("s"), lvl("l")])).unwrap();
    h.engine.flush_backups();
    h.kv.apply(TABLE_DEFAULT, &[("g|d|lastState".to_string(), "\"yes\"".to_string())], &[]).unwrap();
    h.restart();
    h.take_log();
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
}

#[test]
fn device_input_preload_emits_on_the_next_tick() {
    let mut h = Harness::new();
    h.dev.set_prop("lamp", 2, 1, json!(1));
    h.engine.add_graph(&json!({"id": "g", "nodes": [lamp(p(lamp_on(), json!({"preload": true}))), sig("s"), lvl("l")]}), None).unwrap();
    // Nothing is emitted synchronously from `init`.
    assert_eq!(h.log_lines(), vec![r#"|r|g|{"enable":true}"#.to_string()]);
    h.settle();
    h.expect_log(&["|l|g|d.output|l.input1|true", "|l|g|d.output|s.input1|null"]);
    assert_eq!(h.dev.take_calls().len(), 1);
}

#[test]
fn device_input_preload_failure_is_silent_and_falsy_preload_does_nothing() {
    let mut h = Harness::new();
    h.dev.fail_device("lamp", Some(NodeError::with_code(-704_002_023, "device offline")));
    start(&mut h, vec![lamp(p(lamp_on(), json!({"preload": true}))), sig("s"), lvl("l")]);
    assert_eq!(h.dev.take_calls().len(), 1);
    h.expect_log(&[]);
    let mut h = Harness::new();
    start(&mut h, vec![lamp(p(lamp_on(), json!({"preload": false}))), sig("s"), lvl("l")]);
    assert!(h.dev.take_calls().is_empty());
    // Reply without a value property (unknown to the mock): also silent.
    let mut h = Harness::new();
    start(&mut h, vec![lamp(p(lamp_on(), json!({"preload": true}))), sig("s"), lvl("l")]);
    h.expect_log(&[]);
}

// ------------------------------------------------------------------ deviceInput (event)

fn click(args: Value) -> Value {
    node("d", "deviceInput", json!({"did": "btn", "siid": 3, "eiid": 1, "arguments": args}), json!({}), json!({"output": ["s.input1", "l.input1"]}))
}

fn event(args: Value) -> Value {
    json!({"did": "btn", "siid": 3, "eiid": 1, "type": "event", "arguments": args})
}

#[test]
fn device_input_event_without_conditions_fires_every_time() {
    let mut h = Harness::new();
    start(&mut h, vec![click(json!([])), sig("s"), lvl("l")]);
    for _ in 0..2 {
        assert!(h.notify(event(json!([]))));
        h.expect_log(&["|l|g|d.output|s.input1|null"]);
    }
    // No `arguments` in the report: `{}`.
    h.notify(json!({"did": "btn", "siid": 3, "eiid": 1}));
    h.expect_log(&["|l|g|d.output|s.input1|null"]);
    // A property id never reaches an event node.
    assert!(!h.notify(json!({"did": "btn", "siid": 3, "piid": 1, "value": 1})));
}

#[test]
fn device_input_event_arguments_must_all_match() {
    let mut h = Harness::new();
    let args = json!([
        {"piid": 1, "dtype": "int", "operator": ">=", "v1": 10},
        {"piid": 2, "dtype": "boolean", "operator": "=", "v1": true},
        {"piid": 3, "dtype": "string"}
    ]);
    start(&mut h, vec![click(args), sig("s"), lvl("l")]);
    let fire = |h: &mut Harness, a: Value| {
        h.notify(event(a));
    };
    fire(&mut h, json!([{"piid": 1, "value": 12}, {"piid": 2, "value": 1}]));
    h.expect_log(&["|l|g|d.output|s.input1|null"]);
    // Argument 3 has no operator: ignored whatever it holds.
    fire(&mut h, json!([{"piid": 1, "value": 12}, {"piid": 2, "value": true}, {"piid": 3, "value": "x"}]));
    h.expect_log(&["|l|g|d.output|s.input1|null"]);
    fire(&mut h, json!([{"piid": 1, "value": 9}, {"piid": 2, "value": true}]));
    h.expect_log(&[]);
    fire(&mut h, json!([{"piid": 1, "value": 12}, {"piid": 2, "value": 0}]));
    h.expect_log(&[]);
    // A missing argument never matches.
    fire(&mut h, json!([{"piid": 2, "value": true}]));
    h.expect_log(&[]);
    fire(&mut h, json!([]));
    h.expect_log(&[]);
    // Events have no latch and no backup.
    assert!(backup(&mut h).is_empty());
}

#[test]
fn device_input_event_without_arguments_list_fires_on_every_event() {
    let mut h = Harness::new();
    let mut n = click(json!([]));
    n["props"].as_object_mut().unwrap().remove("arguments");
    start(&mut h, vec![n, sig("s")]);
    // Official: `for (e of props.arguments)` on `undefined` throws and nothing is emitted.
    // Here a missing list means "no filter": every event fires, whatever it carries.
    h.notify(event(json!([])));
    h.expect_log(&["|l|g|d.output|s.input1|null"]);
    h.notify(event(json!([{"piid": 7, "value": "x"}])));
    h.expect_log(&["|l|g|d.output|s.input1|null"]);
}

// ------------------------------------------------------------------ deviceOutput

fn fan(props: Value) -> Value {
    node("o", "deviceOutput", props, json!({"trigger": null}), json!({"output": ["s.input1"]}))
}

#[test]
fn device_output_sets_a_property_and_logs_value_then_success() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(do_prop()), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[true]", "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
    assert_eq!(
        h.dev.take_calls(),
        vec![DeviceOp::SetProperty { did: "fan".into(), siid: 2, piid: 1, value: json!(true) }]
    );
    // Levels and other ports are ignored.
    h.inject_level("g", "o", "trigger", true);
    h.expect_log(&[]);
    assert!(h.dev.take_calls().is_empty());
}

#[test]
fn device_output_value_types_are_sent_as_is() {
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            fan(p(do_prop(), json!({"value": "高"}))),
            node("o2", "deviceOutput", p(do_prop(), json!({"value": 1.5})), json!({"trigger": null}), json!({"output": []})),
            node("o3", "deviceOutput", p(do_prop(), json!({"value": [1, "a"]})), json!({"trigger": null}), json!({"output": []})),
            sig("s"),
        ],
    );
    h.inject_signal("g", "o", "trigger");
    h.inject_signal("g", "o2", "trigger");
    h.inject_signal("g", "o3", "trigger");
    h.expect_log(&[
        r#"|i|g|o|["高"]"#,
        "|i|g|o|success",
        "|l|g|o.output|s.input1|null",
        "|i|g|o2|[1.5]",
        "|i|g|o2|success",
        r#"|i|g|o3|[[1,"a"]]"#,
        "|i|g|o3|success",
    ]);
}

#[test]
fn device_output_value_from_a_variable() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "bright", "number", Some(json!(80)));
    mk_var(&mut h, "global", "unset", "number", None);
    let src = |id: &str| json!({"did": "lamp", "siid": 2, "piid": 2, "scope": "global", "id": id, "dtype": "number", "max": 100, "min": 0, "step": 1});
    start(&mut h, vec![fan(src("bright")), node("o2", "deviceOutput", src("unset"), json!({"trigger": null}), json!({"output": ["s.input1"]})), node("o3", "deviceOutput", src("nope"), json!({"trigger": null}), json!({"output": ["s.input2"]})), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[80]", "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
    assert_eq!(h.dev.take_calls(), vec![DeviceOp::SetProperty { did: "lamp".into(), siid: 2, piid: 2, value: json!(80) }]);
    // Variable errors are `e` lines; the node still emits and nothing is sent.
    h.inject_signal("g", "o2", "trigger");
    h.expect_log(&["|e|g|o2|-1|No valid value", "|l|g|o2.output|s.input1|null"]);
    h.inject_signal("g", "o3", "trigger");
    h.expect_log(&["|e|g|o3|-1|Variable does not exist", "|l|g|o3.output|s.input2|null"]);
    assert!(h.dev.take_calls().is_empty());
}

#[test]
fn device_output_number_variables_are_clamped_and_rounded_to_the_ui_range() {
    let mut h = Harness::new();
    let src = |id: &str, extra: Value| {
        p(json!({"did": "lamp", "siid": 2, "piid": 2, "scope": "global", "id": id, "dtype": "number", "max": 100, "min": 0, "step": 5}), extra)
    };
    for (id, v) in [("hi", json!(250)), ("lo", json!(-3)), ("mid", json!(47)), ("up", json!(48.7)), ("ok", json!(55)), ("frac", json!(0.3))] {
        mk_var(&mut h, "global", id, "number", Some(v));
    }
    let o = |nid: &str, props: Value| node(nid, "deviceOutput", props, json!({"trigger": null}), json!({"output": []}));
    start(
        &mut h,
        vec![
            o("o1", src("hi", json!({}))),
            o("o2", src("lo", json!({}))),
            o("o3", src("mid", json!({}))),
            o("o4", src("up", json!({}))),
            o("o5", src("ok", json!({}))),
            // 0.1 steps over [0, 1]: no float noise.
            o("o6", src("frac", json!({"max": 1, "min": 0, "step": 0.1}))),
            // Offset range: steps count from `min`.
            o("o7", src("mid", json!({"max": 60, "min": 2, "step": 10}))),
            // Rounding up past `max` is clamped back.
            o("o8", src("up", json!({"max": 49, "min": 0, "step": 10}))),
            // Unusable ranges leave the value alone.
            o("o9", src("hi", json!({"max": 0, "min": 0, "step": 5}))),
            o("o10", src("hi", json!({"step": 0}))),
            o("o11", src("hi", json!({"dtype": "string"}))),
        ],
    );
    for n in 1..=11 {
        h.inject_signal("g", &format!("o{n}"), "trigger");
    }
    let sent: Vec<Value> = h
        .dev
        .take_calls()
        .into_iter()
        .map(|c| match c {
            DeviceOp::SetProperty { value, .. } => value,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        sent,
        vec![json!(100), json!(0), json!(45), json!(50), json!(55), json!(0.3), json!(52), json!(49), json!(250), json!(250), json!(250)]
    );
    // A literal `value` is never touched, and neither is a string variable.
    let mut h = Harness::new();
    mk_var(&mut h, "global", "s", "string", Some(json!("abc")));
    let lit = json!({"did": "lamp", "siid": 2, "piid": 2, "value": 250, "dtype": "number", "max": 100, "min": 0, "step": 5});
    let strv = json!({"did": "lamp", "siid": 2, "piid": 2, "scope": "global", "id": "s", "dtype": "number", "max": 100, "min": 0, "step": 5});
    start(&mut h, vec![fan(lit), node("o2", "deviceOutput", strv, json!({"trigger": null}), json!({"output": []}))]);
    h.inject_signal("g", "o", "trigger");
    h.inject_signal("g", "o2", "trigger");
    let sent: Vec<Value> = h.dev.take_calls().into_iter().map(|c| if let DeviceOp::SetProperty { value, .. } = c { value } else { Value::Null }).collect();
    assert_eq!(sent, vec![json!(250), json!("abc")]);
}

#[test]
fn device_output_action_number_inputs_use_their_range_too() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "vol", "number", Some(json!(133)));
    let act = json!({"did": "spk", "siid": 5, "aiid": 3, "ins": [
        {"piid": 1, "scope": "global", "id": "vol", "dtype": "number", "max": 100, "min": 0, "step": 1},
        {"piid": 2, "value": 133}
    ]});
    start(&mut h, vec![fan(act), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[100,133]", "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
    assert_eq!(
        h.dev.take_calls(),
        vec![DeviceOp::Action { did: "spk".into(), siid: 5, aiid: 3, ins: vec![json!({"piid": 1, "value": 100}), json!({"piid": 2, "value": 133})] }]
    );
}

#[test]
fn device_output_failure_logs_the_error_and_still_emits() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(do_prop()), sig("s")]);
    h.dev.fail_device("fan", Some(NodeError::with_code(-704_002_023, "device offline")));
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[true]", "|e|g|o|-704002023|device offline", "|l|g|o.output|s.input1|null"]);
    // An error without a code is -1.
    h.dev.fail_device("fan", Some(NodeError::from("boom")));
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[true]", "|e|g|o|-1|boom", "|l|g|o.output|s.input1|null"]);
}

#[test]
fn device_output_action_with_ins_and_variables() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "msg", "string", Some(json!("hi")));
    let act = json!({"did": "spk", "siid": 5, "aiid": 3, "ins": [
        {"piid": 1, "value": "欢迎回家"},
        {"piid": 2, "scope": "global", "id": "msg", "dtype": "string"},
        {"piid": 3, "value": 7}
    ]});
    start(&mut h, vec![fan(act), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&[r#"|i|g|o|["欢迎回家","hi",7]"#, "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
    assert_eq!(
        h.dev.take_calls(),
        vec![DeviceOp::Action {
            did: "spk".into(),
            siid: 5,
            aiid: 3,
            ins: vec![
                json!({"piid": 1, "value": "欢迎回家"}),
                json!({"piid": 2, "value": "hi"}),
                json!({"piid": 3, "value": 7})
            ]
        }]
    );
}

#[test]
fn device_output_action_without_ins_throws_like_official() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(json!({"did": "spk", "siid": 5, "aiid": 3})), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|e|g|o|-1|cannot read property 'map' of undefined", "|l|g|o.output|s.input1|null"]);
    assert!(h.dev.take_calls().is_empty());
    // An empty list is a valid action without inputs: `[]`.
    let mut h = Harness::new();
    start(&mut h, vec![fan(json!({"did": "spk", "siid": 5, "aiid": 3, "ins": []})), sig("s")]);
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[]", "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
}

#[test]
fn device_output_failed_action_and_unsendable_ids() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(json!({"did": "spk", "siid": 5, "aiid": 3, "ins": []})), fan_neg(), sig("s")]);
    h.dev.fail_device("spk", Some(NodeError::with_code(-1, "timeout")));
    h.inject_signal("g", "o", "trigger");
    h.expect_log(&["|i|g|o|[]", "|e|g|o|-1|timeout", "|l|g|o.output|s.input1|null"]);
    h.inject_signal("g", "neg", "trigger");
    h.expect_log(&["|e|g|neg|-1|Invalid siid"]);
}

fn fan_neg() -> Value {
    node("neg", "deviceOutput", json!({"did": "x", "siid": -1, "piid": 1, "value": 1}), json!({"trigger": null}), json!({"output": []}))
}

// ------------------------------------------------------------------ deviceGet

fn probe(props: Value) -> Value {
    node("q", "deviceGet", props, json!({"input": null}), json!({"output": ["s.input1"], "output2": ["s.input2"]}))
}

#[test]
fn device_get_branches_on_the_compare_result() {
    let mut h = Harness::new();
    start(&mut h, vec![probe(dg_props()), sig("s")]);
    h.dev.set_prop("t", 2, 1, json!(25));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|25", "|l|g|q.output|s.input1|null"]);
    assert_eq!(h.dev.take_calls(), vec![DeviceOp::GetProperty { did: "t".into(), siid: 2, piid: 1, skip_cloud: true }]);
    h.dev.set_prop("t", 2, 1, json!(20));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|20", "|l|g|q.output2|s.input2|null"]);
    // The info line is `JSON.stringify` of the raw value.
    h.dev.set_prop("t", 2, 1, json!(21.5));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|21.5", "|l|g|q.output|s.input1|null"]);
    h.dev.set_prop("t", 2, 1, json!("warm"));
    h.inject_signal("g", "q", "input");
    h.expect_log(&[r#"|i|g|q|"warm""#, "|l|g|q.output2|s.input2|null"]);
    // Levels do not trigger.
    h.inject_level("g", "q", "input", true);
    h.expect_log(&[]);
    assert_eq!(h.dev.take_calls().len(), 3);
}

#[test]
fn device_get_normalises_booleans_after_logging_the_raw_value() {
    let mut h = Harness::new();
    start(&mut h, vec![probe(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "boolean", "operator": "=", "v1": true})), sig("s")]);
    h.dev.set_prop("t", 2, 1, json!(1));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|1", "|l|g|q.output|s.input1|null"]);
    h.dev.set_prop("t", 2, 1, json!(true));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|true", "|l|g|q.output|s.input1|null"]);
    h.dev.set_prop("t", 2, 1, json!(0));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|0", "|l|g|q.output2|s.input2|null"]);
    h.dev.set_prop("t", 2, 1, json!("true"));
    h.inject_signal("g", "q", "input");
    h.expect_log(&[r#"|i|g|q|"true""#, "|l|g|q.output2|s.input2|null"]);
}

#[test]
fn device_get_include_and_between() {
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            probe(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "int", "operator": "include", "v1": [1, 3, 5]})),
            node("q2", "deviceGet", json!({"did": "t", "siid": 2, "piid": 1, "dtype": "float", "operator": "between", "v1": 1.5, "v2": 3.5}), json!({"input": null}), json!({"output": ["s.input1"], "output2": ["s.input2"]})),
            sig("s"),
        ],
    );
    h.dev.set_prop("t", 2, 1, json!(3));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|3", "|l|g|q.output|s.input1|null"]);
    h.inject_signal("g", "q2", "input");
    h.expect_log(&["|i|g|q2|3", "|l|g|q2.output|s.input1|null"]);
    h.dev.set_prop("t", 2, 1, json!(4));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|i|g|q|4", "|l|g|q.output2|s.input2|null"]);
    h.inject_signal("g", "q2", "input");
    h.expect_log(&["|i|g|q2|4", "|l|g|q2.output2|s.input2|null"]);
}

#[test]
fn device_get_failure_is_an_error_line_and_emits_nothing() {
    let mut h = Harness::new();
    start(&mut h, vec![probe(dg_props()), sig("s")]);
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|e|g|q|-704002000|property not found"]);
    h.dev.fail_device("t", Some(NodeError::with_code(-704_002_023, "device offline")));
    h.inject_signal("g", "q", "input");
    h.expect_log(&["|e|g|q|-704002023|device offline"]);
}

// ------------------------------------------------------------------ deviceInputSetVar

fn setvar(props: Value) -> Value {
    node("v", "deviceInputSetVar", props, json!({}), json!({"output": ["s.input1"]}))
}

#[test]
fn device_input_set_var_property_converts_to_the_variable_type() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "temp", "number", None);
    mk_var(&mut h, "global", "txt", "string", None);
    let num = json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "temp"});
    start(&mut h, vec![setvar(num), node("v2", "deviceInputSetVar", json!({"did": "t", "siid": 2, "piid": 2, "dtype": "string", "scope": "global", "id": "txt"}), json!({}), json!({"output": ["s.input2"]})), sig("s")]);
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": 21.5}));
    h.expect_log(&["|i|g|v|21.5", "|l|g|v.output|s.input1|null"]);
    assert_eq!(var(&h, "global", "temp"), Ok(json!(21.5)));
    // No compare, no edge detection: the same value is logged and emitted again.
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": 21.5}));
    h.expect_log(&["|i|g|v|21.5", "|l|g|v.output|s.input1|null"]);
    // Booleans: Number(true) = 1; String(true) = "true".
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&["|i|g|v|1", "|l|g|v.output|s.input1|null"]);
    h.notify(json!({"did": "t", "siid": 2, "piid": 2, "value": true}));
    h.expect_log(&[r#"|i|g|v2|"true""#, "|l|g|v2.output|s.input2|null"]);
    assert_eq!(var(&h, "global", "txt"), Ok(json!("true")));
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": "7"}));
    h.expect_log(&["|i|g|v|7", "|l|g|v.output|s.input1|null"]);
}

#[test]
fn device_input_set_var_errors_and_skips() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "temp", "number", None);
    let num = |id: &str| json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": id});
    start(&mut h, vec![setvar(num("temp")), sig("s")]);
    // Number("abc") is NaN: the variable rejects it.
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": "abc"}));
    h.expect_log(&["|e|g|v|-1|Invalid value type"]);
    assert_eq!(var(&h, "global", "temp"), Err("No valid value".into()));
    // A missing variable.
    let mut h = Harness::new();
    start(&mut h, vec![setvar(num("nope")), sig("s")]);
    h.notify(json!({"did": "t", "siid": 2, "piid": 1, "value": 1}));
    h.expect_log(&["|e|g|v|-1|Variable does not exist"]);
}

#[test]
fn convert_for_var_rejects_unknown_variable_types_with_the_official_typo() {
    assert_eq!(convert_for_var("number", &json!("12")), Ok(json!(12)));
    assert_eq!(convert_for_var("string", &json!(1.0)), Ok(json!("1")));
    assert_eq!(convert_for_var("boolean", &json!(true)), Err(NodeError::from("Unkown variable type boolean")));
    assert_eq!(convert_for_var("", &json!(1)), Err(NodeError::from("Unkown variable type ")));
}

#[test]
fn device_input_set_var_event_copies_arguments() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "a", "number", None);
    mk_var(&mut h, "global", "b", "string", None);
    let args = json!([
        {"piid": 1, "dtype": "number", "scope": "global", "id": "a"},
        {"piid": 2, "dtype": "string"},
        {"piid": 3, "dtype": "string", "scope": "global", "id": "b"},
        {"piid": 4, "dtype": "number", "scope": "global", "id": "a"}
    ]);
    start(&mut h, vec![setvar(json!({"did": "btn", "siid": 3, "eiid": 1, "arguments": args})), sig("s")]);
    h.notify(event(json!([{"piid": 1, "value": 5}, {"piid": 2, "value": "ignored"}, {"piid": 3, "value": 9}])));
    // Argument 4 is undefined and skipped; the log is the array of stored values.
    h.expect_log(&[r#"|i|g|v|[5,"9"]"#, "|l|g|v.output|s.input1|null"]);
    assert_eq!(var(&h, "global", "a"), Ok(json!(5)));
    assert_eq!(var(&h, "global", "b"), Ok(json!("9")));
    // Nothing matched: `[]` is still logged and emitted.
    h.notify(event(json!([{"piid": 9, "value": 1}])));
    h.expect_log(&["|i|g|v|[]", "|l|g|v.output|s.input1|null"]);
    // No arguments in the report is an empty object, same result.
    h.notify(json!({"did": "btn", "siid": 3, "eiid": 1}));
    h.expect_log(&["|i|g|v|[]", "|l|g|v.output|s.input1|null"]);
}

#[test]
fn device_input_set_var_preload_stores_the_current_value() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "temp", "number", None);
    h.dev.set_prop("t", 2, 1, json!(18));
    h.add_graph("g", vec![setvar(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "temp", "preload": true})), sig("s")]).unwrap();
    assert_eq!(h.dev.take_calls(), vec![DeviceOp::GetProperty { did: "t".into(), siid: 2, piid: 1, skip_cloud: false }]);
    assert_eq!(var(&h, "global", "temp"), Ok(json!(18)));
    h.expect_log(&[r#"|r|g|{"enable":true}"#, "|i|g|v|18", "|l|g|v.output|s.input1|null"]);
}

#[test]
fn device_input_set_var_preload_normalises_booleans() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "on", "number", None);
    h.dev.set_prop("t", 2, 1, json!(1));
    h.add_graph("g", vec![setvar(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "boolean", "scope": "global", "id": "on", "preload": true})), sig("s")]).unwrap();
    assert_eq!(var(&h, "global", "on"), Ok(json!(1)));
    let lines = h.log_lines();
    assert_eq!(lines[1..], ["|i|g|v|1".to_string(), "|l|g|v.output|s.input1|null".to_string()]);
}

// ------------------------------------------------------------------ deviceGetSetVar

fn getvar(props: Value) -> Value {
    node("w", "deviceGetSetVar", props, json!({"input": null}), json!({"output": ["s.input1"]}))
}

#[test]
fn device_get_set_var_reads_and_stores() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "temp", "number", None);
    mk_var(&mut h, "global", "on", "string", None);
    start(
        &mut h,
        vec![
            getvar(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "temp"})),
            node("w2", "deviceGetSetVar", json!({"did": "t", "siid": 2, "piid": 2, "dtype": "boolean", "scope": "global", "id": "on"}), json!({"input": null}), json!({"output": ["s.input2"]})),
            sig("s"),
        ],
    );
    h.dev.set_prop("t", 2, 1, json!(23));
    h.dev.set_prop("t", 2, 2, json!(1));
    h.inject_signal("g", "w", "input");
    h.expect_log(&["|i|g|w|23", "|l|g|w.output|s.input1|null"]);
    assert_eq!(h.dev.take_calls(), vec![DeviceOp::GetProperty { did: "t".into(), siid: 2, piid: 1, skip_cloud: true }]);
    assert_eq!(var(&h, "global", "temp"), Ok(json!(23)));
    // `boolean` dtype normalises first (1 -> true), then String(true).
    h.inject_signal("g", "w2", "input");
    h.expect_log(&[r#"|i|g|w2|"true""#, "|l|g|w2.output|s.input2|null"]);
    assert_eq!(var(&h, "global", "on"), Ok(json!("true")));
    h.inject_level("g", "w", "input", false);
    h.expect_log(&[]);
}

#[test]
fn device_get_set_var_errors() {
    let mut h = Harness::new();
    mk_var(&mut h, "global", "temp", "number", None);
    start(&mut h, vec![getvar(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "temp"})), sig("s")]);
    h.dev.set_prop("t", 2, 1, json!("abc"));
    h.inject_signal("g", "w", "input");
    h.expect_log(&["|e|g|w|-1|Invalid value type"]);
    h.dev.fail_device("t", Some(NodeError::with_code(-704_002_023, "device offline")));
    h.inject_signal("g", "w", "input");
    h.expect_log(&["|e|g|w|-704002023|device offline"]);
    // Property missing on the device: a read error, no variable write.
    h.dev.fail_device("t", None);
    h.dev.set_prop("t", 2, 1, json!(1));
    let mut h2 = Harness::new();
    start(&mut h2, vec![getvar(json!({"did": "t", "siid": 2, "piid": 1, "dtype": "number", "scope": "global", "id": "gone"})), sig("s")]);
    h2.dev.set_prop("t", 2, 1, json!(1));
    h2.inject_signal("g", "w", "input");
    h2.expect_log(&["|e|g|w|-1|Variable does not exist"]);
}

// ------------------------------------------------------------------ end to end

#[test]
fn lamp_on_with_door_closed_turns_the_fan_on_otherwise_off() {
    let mut h = Harness::new();
    let nodes = vec![
        // Door contact: true when closed (prop 3.1), feeds the level of the gate.
        node("door", "deviceInput", json!({"did": "door", "siid": 3, "piid": 1, "dtype": "boolean", "operator": "=", "v1": true}), json!({}), json!({"output": ["gate.condition"]})),
        // Lamp turned on feeds the gate trigger (only the pulse reaches a signal port).
        node("lamp", "deviceInput", json!({"did": "lamp", "siid": 2, "piid": 1, "dtype": "boolean", "operator": "=", "v1": true}), json!({}), json!({"output": ["gate.trigger"]})),
        node("gate", "condition", json!({}), json!({"trigger": null, "condition": null}), json!({"met": ["fan_on.trigger"], "unmet": ["fan_off.trigger"]})),
        node("fan_on", "deviceOutput", json!({"did": "fan", "siid": 2, "piid": 1, "value": true}), json!({"trigger": null}), json!({"output": ["done.input1"]})),
        node("fan_off", "deviceOutput", json!({"did": "fan", "siid": 2, "piid": 1, "value": false}), json!({"trigger": null}), json!({"output": ["done.input2"]})),
        sig("done"),
    ];
    start(&mut h, nodes);
    // Door closes: level `true` reaches gate.condition (not logged: the port is tri-state, the
    // source output is typed by the wire, so this is a logged level link), then its pulse is
    // ignored by the level port.
    h.notify(json!({"did": "door", "siid": 3, "piid": 1, "value": true}));
    h.expect_log(&["|l|g|door.output|gate.condition|true"]);
    // Lamp on: level `true` into the signal-typed trigger is delivered but not logged; the
    // pulse is logged and starts the gate; `met` (zero-delay timer) -> fan on.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": 1}));
    h.expect_log(&[
        "|l|g|lamp.output|gate.trigger|null",
        "|l|g|gate.met|fan_on.trigger|null",
        "|i|g|fan_on|[true]",
        "|i|g|fan_on|success",
        "|l|g|fan_on.output|done.input1|null",
    ]);
    assert_eq!(
        h.dev.take_calls(),
        vec![DeviceOp::SetProperty { did: "fan".into(), siid: 2, piid: 1, value: json!(true) }]
    );
    // Lamp off then on with the door open: `unmet` -> fan off.
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": 0}));
    h.expect_log(&[]);
    h.notify(json!({"did": "door", "siid": 3, "piid": 1, "value": false}));
    h.expect_log(&["|l|g|door.output|gate.condition|false"]);
    h.notify(json!({"did": "lamp", "siid": 2, "piid": 1, "value": true}));
    h.expect_log(&[
        "|l|g|lamp.output|gate.trigger|null",
        "|l|g|gate.unmet|fan_off.trigger|null",
        "|i|g|fan_off|[false]",
        "|i|g|fan_off|success",
        "|l|g|fan_off.output|done.input2|null",
    ]);
    assert_eq!(
        h.dev.take_calls(),
        vec![DeviceOp::SetProperty { did: "fan".into(), siid: 2, piid: 1, value: json!(false) }]
    );
    // The mock now holds the fan state a deviceGet would read.
    assert_eq!(h.dev.resolve(&DeviceOp::GetProperty { did: "fan".into(), siid: 2, piid: 1, skip_cloud: true }), Ok(json!(false)));
}

#[test]
fn button_event_runs_an_action_through_a_counter() {
    let mut h = Harness::new();
    let nodes = vec![
        node("btn", "deviceInput", json!({"did": "btn", "siid": 3, "eiid": 1, "arguments": [{"piid": 1, "dtype": "int", "operator": "=", "v1": 1}]}), json!({}), json!({"output": ["twice.input"]})),
        node("twice", "onlyNTimes", json!({"n": 2}), json!({"input": null, "zero": null}), json!({"output": ["say.trigger"]})),
        node("say", "deviceOutput", json!({"did": "spk", "siid": 5, "aiid": 3, "ins": [{"piid": 1, "value": "hello"}]}), json!({"trigger": null}), json!({"output": ["done.input1"]})),
        sig("done"),
    ];
    start(&mut h, nodes);
    for _ in 0..3 {
        h.notify(event(json!([{"piid": 1, "value": 1}])));
    }
    // The third press is swallowed by onlyNTimes; the other two reach the speaker.
    let press = |n: u32| {
        vec![
            "|l|g|btn.output|twice.input|null".to_string(),
            format!(r#"|i|g|twice|{{"n":{n}}}"#),
            "|l|g|twice.output|say.trigger|null".to_string(),
            r#"|i|g|say|["hello"]"#.to_string(),
            "|i|g|say|success".to_string(),
            "|l|g|say.output|done.input1|null".to_string(),
        ]
    };
    let mut want = press(1);
    want.extend(press(2));
    want.push("|l|g|btn.output|twice.input|null".to_string());
    want.push(r#"|i|g|twice|{"max":true}"#.to_string());
    assert_eq!(h.log_lines(), want);
    let calls = h.dev.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], DeviceOp::Action { did: "spk".into(), siid: 5, aiid: 3, ins: vec![json!({"piid": 1, "value": "hello"})] });
}

#[test]
fn device_output_replies_with_negative_codes_still_count_as_success() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(do_prop()), sig("s")]);
    h.engine.set_state("g", "o", "trigger", Val::SIGNAL, 0);
    let reqs = h.engine.take_device_requests();
    assert_eq!(reqs.len(), 1);
    h.engine.complete_device(&reqs[0], Ok(json!({"result": [{"code": -4004}]})));
    h.expect_log(&["|i|g|o|[true]", "|i|g|o|success", "|l|g|o.output|s.input1|null"]);
}

#[test]
fn a_replaced_graph_drops_late_device_replies() {
    let mut h = Harness::new();
    start(&mut h, vec![fan(do_prop()), sig("s")]);
    h.engine.set_state("g", "o", "trigger", Val::SIGNAL, 0);
    let reqs = h.engine.take_device_requests();
    h.add_graph("g", vec![fan(do_prop()), sig("s")]).unwrap();
    h.take_log();
    h.engine.complete_device(&reqs[0], Ok(json!({})));
    h.expect_log(&[]);
}
