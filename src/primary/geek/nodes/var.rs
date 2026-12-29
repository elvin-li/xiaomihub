//! Variable family: varChange, varGet, varSetNumber, varSetString (spec §4.23–§4.26).
//!
//! * `varChange` is `deviceInput` (property form) over a variable: edge-triggered on the
//!   compare result, `true` also pulses. The latch lives under the single key `lastState`
//!   (incremental backup, `generate_backup` and `load_backup`), so it survives any number of
//!   restarts. The official engine writes `lastStatus` in its full backup and reads
//!   `lastState` (spec §10.7), which loses the latch on every second restart; that mismatch is
//!   fixed here. Rows still stored under `lastStatus` (written by earlier builds) are read as
//!   a fallback and deleted with the node.
//! * `varGet` branches on the compare result of the current value.
//! * `varSetNumber` / `varSetString` concatenate their `elements`; the number node evaluates the
//!   text with the [calculator](crate::primary::geek::calculator), both store through
//!   `setVarValue` (a `number` variable receives `Number(x)`, a `string` variable `String(x)`).

use super::checks::{need_input, need_output};
use crate::primary::geek::calculator::{self, CalcValue};
use crate::primary::geek::js;
use crate::primary::geek::node::{check_type, Node, NodeBase, NodeCtx, NodeError, NodeResult};
use crate::primary::geek::signal::{compare_value, PortKind, Tri, Val};
use crate::primary::geek::vardb::{signature, VarType};
use serde_json::{Map, Value};

const NUMBER_OPERATORS: [&str; 7] = [">=", "<=", "=", "!=", ">", "<", "between"];

fn prop<'a>(t: &'a Value, k: &str) -> Option<&'a Value> {
    t.get("props").and_then(|p| p.get(k))
}

fn prop_is_string(t: &Value, k: &str) -> bool {
    matches!(prop(t, k), Some(Value::String(_)))
}

fn prop_str(base: &NodeBase, k: &str) -> String {
    base.prop(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Shared head of the varChange / varGet checks: `scope`, `id`, `varType`.
fn check_var_ref(t: &Value) -> Result<(), String> {
    if !prop_is_string(t, "scope") {
        return Err("Invalid scope".into());
    }
    if !prop_is_string(t, "id") {
        return Err("Invalid var id".into());
    }
    if !matches!(prop(t, "varType").and_then(Value::as_str), Some("number" | "string")) {
        return Err("Invalid var type".into());
    }
    Ok(())
}

/// Operator / `v1` / `v2` rules by `varType` (spec §4.23).
fn check_compare(t: &Value) -> Result<(), String> {
    let operator = prop(t, "operator").and_then(Value::as_str);
    if prop(t, "varType").and_then(Value::as_str) == Some("string") {
        if operator != Some("=") {
            return Err("Invalid operator".into());
        }
        if !prop_is_string(t, "v1") {
            return Err("Invalid v1".into());
        }
        return Ok(());
    }
    if !operator.is_some_and(|o| NUMBER_OPERATORS.contains(&o)) {
        return Err("Invalid operator".into());
    }
    if !js::is_number(prop(t, "v1")) {
        return Err("Invalid v1".into());
    }
    if operator == Some("between") && !js::is_number(prop(t, "v2")) {
        return Err("Invalid v2".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- varChange

/// `varChange.checkParams`.
pub fn check_var_change(t: &Value) -> Result<(), String> {
    check_type(t, "varChange")?;
    check_var_ref(t)?;
    if !matches!(prop(t, "preload"), Some(Value::Bool(_))) {
        return Err("Invalid preload".into());
    }
    check_compare(t)?;
    need_output(t, "output", "No output")
}

/// Variable trigger: compare on every change, emit on the edge.
pub struct VarChange {
    base: NodeBase,
    scope: String,
    id: String,
    last: Tri,
}

/// Timer key of the `preload` read.
const PRELOAD: u32 = 0;

/// `varChange` constructor (subscribes `[var][scope][id]`).
pub fn create_var_change(mut base: NodeBase) -> Result<Box<dyn Node>, String> {
    base.declare_extra_state("value");
    let (scope, id) = (prop_str(&base, "scope"), prop_str(&base, "id"));
    Ok(Box::new(VarChange { base, scope, id, last: Tri::HighZ }))
}

impl VarChange {
    /// `evalState`: runs for every port, ignores signal-ness (spec §4.23).
    fn evaluate(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        let Some(value) = self.base.extra("value").cloned() else {
            return Ok(());
        };
        let level = Tri::from_bool(compare_value(&self.base.props, Some(&value))?);
        if level != self.last {
            self.last = level;
            ctx.emit_level(level);
            ctx.backup_tri("lastState", level);
        }
        Ok(())
    }
}

impl Node for VarChange {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn attach(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        ctx.subscribe(signature(&self.scope, &self.id));
        Ok(())
    }
    fn load_backup(&mut self, backup: Option<&Map<String, Value>>) {
        // `lastStatus` is the key the official full backup (and earlier builds) wrote.
        let row = backup.and_then(|b| b.get("lastState").or_else(|| b.get("lastStatus")));
        if let Some(Value::Bool(b)) = row {
            self.last = Tri::from_bool(*b);
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(b) = self.last.as_bool() {
            m.insert("lastState".into(), Value::Bool(b));
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("lastState");
        ctx.delete_backup("lastStatus");
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        if self.base.prop("preload") == Some(&Value::Bool(true)) {
            ctx.set_timeout(PRELOAD, 0);
        }
        Ok(())
    }
    fn eval_state(&mut self, _port: &str, _is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        self.evaluate(ctx)
    }
    fn on_timer(&mut self, key: u32, ctx: &mut NodeCtx) -> NodeResult {
        if key != PRELOAD {
            return Ok(());
        }
        // `VarDB.getValue` throws for a missing value: the timer callback just dies (traced).
        let v = ctx.var_get(&self.scope, &self.id)?;
        self.base.store_state("value", &Val::J(v));
        // Official `setState` logs an exception of `evalState` as an `e` line.
        if let Err(e) = self.evaluate(ctx) {
            ctx.log_error(e);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- varGet

/// `varGet.checkParams`.
pub fn check_var_get(t: &Value) -> Result<(), String> {
    check_type(t, "varGet")?;
    check_var_ref(t)?;
    check_compare(t)?;
    need_input(t, "input", "No input")?;
    need_output(t, "output", "No output")?;
    need_output(t, "output2", "No output2")
}

/// Branch on the current variable value.
pub struct VarGet {
    base: NodeBase,
    scope: String,
    id: String,
}

/// `varGet` constructor.
pub fn create_var_get(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let (scope, id) = (prop_str(&base, "scope"), prop_str(&base, "id"));
    Ok(Box::new(VarGet { base: base.with_input_types(&[("input", PortKind::Signal)]), scope, id }))
}

impl Node for VarGet {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port != "input" || !is_signal {
            return Ok(());
        }
        let v = ctx.var_get(&self.scope, &self.id)?;
        ctx.log_info(js::json_stringify(&v));
        if compare_value(&self.base.props, Some(&v))? {
            ctx.emit_signal_on("output");
        } else {
            ctx.emit_signal_on("output2");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- varSetNumber / varSetString

/// Element validation shared by both setters (spec §4.25).
fn check_elements(t: &Value, name: &str) -> Result<(), String> {
    check_type(t, name)?;
    if !prop_is_string(t, "scope") {
        return Err("Invalid scope".into());
    }
    if !prop_is_string(t, "id") {
        return Err("Invalid var id".into());
    }
    let Some(Value::Array(elements)) = prop(t, "elements") else {
        return Err("Invalid elements".into());
    };
    for e in elements {
        if e.is_null() {
            // QuickJS: reading `.type` of null.
            return Err("cannot read property 'type' of null".into());
        }
        let field = |k: &str| e.get(k);
        match field("type").and_then(Value::as_str) {
            Some("const") => {
                if !matches!(field("value"), Some(Value::String(_))) {
                    return Err("Invalid element value".into());
                }
            }
            Some("var") => {
                if !matches!(field("scope"), Some(Value::String(_))) {
                    return Err("Invalid element scope".into());
                }
                if !matches!(field("id"), Some(Value::String(_))) {
                    return Err("Invalid element var id".into());
                }
            }
            _ => return Err("Invalid element type".into()),
        }
    }
    need_input(t, "input", "No input")?;
    need_output(t, "output", "No output")
}

/// `varSetNumber.checkParams`.
pub fn check_var_set_number(t: &Value) -> Result<(), String> {
    check_elements(t, "varSetNumber")
}

/// `varSetString.checkParams`.
pub fn check_var_set_string(t: &Value) -> Result<(), String> {
    check_elements(t, "varSetString")
}

enum Element {
    Const(String),
    Var { scope: String, id: String },
}

/// What `setVarValue` receives.
enum Assigned {
    Number(f64),
    Text(String),
}

/// `varSetNumber` / `varSetString`.
pub struct VarSet {
    base: NodeBase,
    scope: String,
    id: String,
    elements: Vec<Element>,
    numeric: bool,
}

fn create_var_set(base: NodeBase, numeric: bool) -> Result<Box<dyn Node>, String> {
    let elements = base
        .prop("elements")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|e| {
                    let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
                    if e.get("type").and_then(Value::as_str) == Some("const") {
                        Element::Const(text("value"))
                    } else {
                        Element::Var { scope: text("scope"), id: text("id") }
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let (scope, id) = (prop_str(&base, "scope"), prop_str(&base, "id"));
    let base = base.with_input_types(&[("input", PortKind::Signal)]);
    Ok(Box::new(VarSet { base, scope, id, elements, numeric }))
}

/// `varSetNumber` constructor.
pub fn create_var_set_number(base: NodeBase) -> Result<Box<dyn Node>, String> {
    create_var_set(base, true)
}

/// `varSetString` constructor.
pub fn create_var_set_string(base: NodeBase) -> Result<Box<dyn Node>, String> {
    create_var_set(base, false)
}

/// `setVarValue(ref, v)` (spec §4.21): `undefined`/`NaN` are skipped, otherwise the value is
/// converted to the variable's type and stored. Returns the stored value.
fn set_var_value(ctx: &mut NodeCtx, scope: &str, id: &str, v: Option<Assigned>) -> Result<Option<Value>, NodeError> {
    let v = match v {
        None => return Ok(None),
        Some(Assigned::Number(n)) if n.is_nan() => return Ok(None),
        Some(v) => v,
    };
    let ty = ctx.var_type(scope, id).ok_or("Variable does not exist")?;
    // The official engine stores ±Infinity (and persists it as `null`). A variable cannot hold
    // it here, and a string variable showing "Infinity" is no better: the same `Math error`
    // the calculator reports for `0/0` is raised instead, whatever the target type is.
    let infinite = match &v {
        Assigned::Number(n) => n.is_infinite(),
        Assigned::Text(s) => ty == VarType::Number && js::string_to_number(s).is_infinite(),
    };
    if infinite {
        return Err("Math error".into());
    }
    let value = match (ty, v) {
        (VarType::Number, Assigned::Number(n)) => js::num(n),
        (VarType::Number, Assigned::Text(s)) => js::num(js::string_to_number(&s)),
        (VarType::String, Assigned::Number(n)) => Value::String(js::number_to_string(n)),
        (VarType::String, Assigned::Text(s)) => Value::String(s),
    };
    ctx.var_set(scope, id, value).map(Some)
}

impl VarSet {
    /// Concatenation of the elements (`String(value)` for variables).
    fn concat(&self, ctx: &NodeCtx) -> Result<String, NodeError> {
        let mut out = String::new();
        for e in &self.elements {
            match e {
                Element::Const(s) => out.push_str(s),
                Element::Var { scope, id } => out.push_str(&js::to_js_string(Some(&ctx.var_get(scope, id)?))),
            }
        }
        Ok(out)
    }
}

impl Node for VarSet {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port != "input" || !is_signal {
            return Ok(());
        }
        let text = self.concat(ctx)?;
        let assigned = if self.numeric {
            match calculator::eval(&text, ctx.clock())?.first() {
                CalcValue::Number(n) => Some(Assigned::Number(n)),
                _ => None,
            }
        } else {
            Some(Assigned::Text(text))
        };
        if let Some(stored) = set_var_value(ctx, &self.scope, &self.id, assigned)? {
            ctx.log_info(js::json_stringify(&stored));
            ctx.emit_signal();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{check_node, create_node};
    use crate::primary::geek::harness::{node, Harness};
    use crate::primary::geek::hotkv::{HotKv, TABLE_DEFAULT};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    /// Sink that logs level links only.
    fn lvl(id: &str) -> Value {
        node(id, "logicOr", json!({}), json!({"input1": null}), json!({"output": []}))
    }

    /// Sink that logs signal links only.
    fn sig(id: &str) -> Value {
        node(id, "signalOr", json!({}), json!({"input1": null, "input2": null}), json!({"output": []}))
    }

    fn graph_json(nodes: Vec<Value>) -> Value {
        json!({"id": "g", "cfg": {"id": "g", "enable": true, "uiType": "t"}, "nodes": nodes})
    }

    fn mk_var(h: &mut Harness, scope: &str, id: &str, ty: &str, value: Option<Value>) {
        let mut p = json!({"scope": scope, "id": id, "type": ty});
        if let Some(v) = value {
            p["value"] = v;
        }
        h.engine.vars.create(&p).unwrap();
    }

    /// `setVarValue` API path: stores and notifies listeners.
    fn set_var(h: &mut Harness, id: &str, value: Value) {
        h.engine.var_set_value(&json!({"scope": "global", "id": id, "value": value})).unwrap();
        h.settle();
    }

    fn backup(h: &mut Harness) -> BTreeMap<String, String> {
        h.engine.flush_backups();
        h.kv.table(TABLE_DEFAULT)
    }

    fn change(props: Value) -> Value {
        node("v", "varChange", props, json!({}), json!({"output": ["l.input1", "s.input1"]}))
    }

    fn cmp_props(var_type: &str, op: &str, v1: Value) -> Value {
        json!({"scope": "global", "id": "n", "varType": var_type, "preload": false, "operator": op, "v1": v1, "v2": 10})
    }

    fn start(h: &mut Harness, nodes: Vec<Value>) {
        h.engine.api_set_graph(&graph_json(nodes)).unwrap();
        h.take_log();
    }

    // ------------------------------------------------------------------ validation

    #[test]
    fn var_change_validation_messages() {
        let ok = change(cmp_props("number", ">", json!(5)));
        assert_eq!(check_node(&ok), Ok(()));
        let with = |k: &str, v: Value| {
            let mut n = ok.clone();
            n["props"][k] = v;
            check_node(&n)
        };
        let without = |k: &str| {
            let mut n = ok.clone();
            n["props"].as_object_mut().unwrap().remove(k);
            check_node(&n)
        };
        assert_eq!(with("scope", json!(1)), Err("Invalid scope".into()));
        assert_eq!(with("id", json!(null)), Err("Invalid var id".into()));
        assert_eq!(with("varType", json!("bool")), Err("Invalid var type".into()));
        assert_eq!(without("preload"), Err("Invalid preload".into()), "preload is required");
        assert_eq!(with("preload", json!("yes")), Err("Invalid preload".into()));
        assert_eq!(with("operator", json!("include")), Err("Invalid operator".into()));
        assert_eq!(with("operator", json!("~")), Err("Invalid operator".into()));
        assert_eq!(with("v1", json!("5")), Err("Invalid v1".into()));
        assert_eq!(without("v1"), Err("Invalid v1".into()));
        assert_eq!(with("operator", json!("between")), Ok(()));
        let mut b = ok.clone();
        b["props"]["operator"] = json!("between");
        b["props"]["v2"] = json!("9");
        assert_eq!(check_node(&b), Err("Invalid v2".into()));
        for op in [">=", "<=", "=", "!=", ">", "<"] {
            assert_eq!(with("operator", json!(op)), Ok(()), "{op}");
        }
        // string variables: only `=` with a string v1; v2 is not looked at.
        let s = change(cmp_props("string", "=", json!("on")));
        assert_eq!(check_node(&s), Ok(()));
        let mut s2 = s.clone();
        s2["props"]["operator"] = json!(">");
        assert_eq!(check_node(&s2), Err("Invalid operator".into()));
        let mut s3 = s.clone();
        s3["props"]["v1"] = json!(1);
        assert_eq!(check_node(&s3), Err("Invalid v1".into()));
        let mut o = ok.clone();
        o["outputs"] = json!({});
        assert_eq!(check_node(&o), Err("No output".into()));
        let mut w = ok.clone();
        w["type"] = json!("varGet");
        assert_eq!(super::check_var_change(&w), Err("Wrong type".into()));
    }

    fn get_node(props: Value) -> Value {
        node("vg", "varGet", props, json!({"input": null}), json!({"output": ["a.input1"], "output2": ["b.input1"]}))
    }

    #[test]
    fn var_get_validation_messages() {
        let mut props = cmp_props("number", ">", json!(5));
        props.as_object_mut().unwrap().remove("preload");
        let ok = get_node(props);
        assert_eq!(check_node(&ok), Ok(()), "no preload needed");
        let with = |k: &str, v: Value| {
            let mut n = ok.clone();
            n["props"][k] = v;
            check_node(&n)
        };
        assert_eq!(with("scope", json!(true)), Err("Invalid scope".into()));
        assert_eq!(with("id", json!(2)), Err("Invalid var id".into()));
        assert_eq!(with("varType", json!(null)), Err("Invalid var type".into()));
        assert_eq!(with("operator", json!("include")), Err("Invalid operator".into()));
        assert_eq!(with("v1", json!(null)), Err("Invalid v1".into()));
        let mut b = ok.clone();
        b["props"]["operator"] = json!("between");
        b["props"]["v2"] = json!(null);
        assert_eq!(check_node(&b), Err("Invalid v2".into()));
        let mut s = ok.clone();
        s["props"]["varType"] = json!("string");
        assert_eq!(check_node(&s), Err("Invalid operator".into()), ">" );
        s["props"]["operator"] = json!("=");
        assert_eq!(check_node(&s), Err("Invalid v1".into()));
        let mut n = ok.clone();
        n["inputs"] = json!({});
        assert_eq!(check_node(&n), Err("No input".into()));
        n = ok.clone();
        n["outputs"] = json!({"output2": []});
        assert_eq!(check_node(&n), Err("No output".into()));
        n = ok.clone();
        n["outputs"] = json!({"output": []});
        assert_eq!(check_node(&n), Err("No output2".into()));
        n = ok.clone();
        n["type"] = json!("varChange");
        assert_eq!(super::check_var_get(&n), Err("Wrong type".into()));
    }

    fn setter(ty: &str, elements: Value) -> Value {
        node("sn", ty, json!({"scope": "global", "id": "m", "elements": elements}), json!({"input": null}), json!({"output": ["s.input1"]}))
    }

    #[test]
    fn var_setter_validation_messages() {
        for ty in ["varSetNumber", "varSetString"] {
            let ok = setter(ty, json!([{"type": "const", "value": "1"}, {"type": "var", "scope": "global", "id": "n"}]));
            assert_eq!(check_node(&ok), Ok(()), "{ty}");
            assert_eq!(check_node(&setter(ty, json!([]))), Ok(()), "{ty}: empty elements are valid");
            let with = |k: &str, v: Value| {
                let mut n = ok.clone();
                n["props"][k] = v;
                check_node(&n)
            };
            assert_eq!(with("scope", json!(1)), Err("Invalid scope".into()));
            assert_eq!(with("id", json!(1)), Err("Invalid var id".into()));
            assert_eq!(with("elements", json!({})), Err("Invalid elements".into()));
            assert_eq!(with("elements", json!("x")), Err("Invalid elements".into()));
            let el = |e: Value| check_node(&setter(ty, json!([e])));
            assert_eq!(el(json!({"type": "const", "value": 1})), Err("Invalid element value".into()));
            assert_eq!(el(json!({"type": "const"})), Err("Invalid element value".into()));
            assert_eq!(el(json!({"type": "num", "value": "1"})), Err("Invalid element type".into()));
            assert_eq!(el(json!({"value": "1"})), Err("Invalid element type".into()));
            assert_eq!(el(json!(7)), Err("Invalid element type".into()));
            assert_eq!(el(json!({"type": "var", "id": "n"})), Err("Invalid element scope".into()));
            assert_eq!(el(json!({"type": "var", "scope": "global"})), Err("Invalid element var id".into()));
            assert_eq!(el(json!(null)), Err("cannot read property 'type' of null".into()));
            let mut n = ok.clone();
            n["inputs"] = json!({});
            assert_eq!(check_node(&n), Err("No input".into()));
            n = ok.clone();
            n["outputs"] = json!({});
            assert_eq!(check_node(&n), Err("No output".into()));
            n = ok.clone();
            n["type"] = json!(if ty == "varSetNumber" { "varSetString" } else { "varSetNumber" });
            let r = if ty == "varSetNumber" { super::check_var_set_number(&n) } else { super::check_var_set_string(&n) };
            assert_eq!(r, Err("Wrong type".into()));
            assert!(create_node(&ok).is_ok());
        }
    }

    // ------------------------------------------------------------------ varChange

    #[test]
    fn var_change_is_edge_triggered_and_true_also_pulses() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(3)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l"), sig("s")]);
        h.expect_log(&[]); // no preload: nothing until the variable changes
        set_var(&mut h, "n", json!(4));
        h.expect_log(&["|l|g|v.output|l.input1|false"]); // first report always emits (lastState starts high-Z)
        set_var(&mut h, "n", json!(6));
        h.expect_log(&["|l|g|v.output|l.input1|true", "|l|g|v.output|s.input1|null"]);
        set_var(&mut h, "n", json!(7));
        h.expect_log(&[]); // still true: no edge
        set_var(&mut h, "n", json!(7));
        h.expect_log(&[]); // unchanged value does not even notify
        set_var(&mut h, "n", json!(1));
        h.expect_log(&["|l|g|v.output|l.input1|false"]);
        set_var(&mut h, "n", json!(5));
        h.expect_log(&[]); // 5 > 5 is false: still false
        set_var(&mut h, "n", json!(9));
        h.expect_log(&["|l|g|v.output|l.input1|true", "|l|g|v.output|s.input1|null"]);
        assert_eq!(backup(&mut h).get("g|v|lastState").map(String::as_str), Some("true"));
    }

    #[test]
    fn var_change_number_operators() {
        // (operator, v1, values that match, values that do not)
        type Row = (&'static str, i64, &'static [i64], &'static [i64]);
        let rows: &[Row] = &[
            (">=", 5, &[5, 6], &[4]),
            ("<=", 5, &[5, 4], &[6]),
            ("=", 5, &[5], &[4, 6]),
            ("!=", 5, &[4, 6], &[5]),
            ("<", 5, &[4], &[5, 6]),
            ("between", 5, &[5, 7, 10], &[4, 11]),
        ];
        for (op, v1, yes, no) in rows {
            for (vals, want) in [(*yes, "true"), (*no, "false")] {
                for val in vals {
                    let mut h = Harness::new();
                    mk_var(&mut h, "global", "n", "number", Some(json!(1000)));
                    start(&mut h, vec![change(cmp_props("number", op, json!(v1))), lvl("l")]);
                    set_var(&mut h, "n", json!(val));
                    let line = format!("|l|g|v.output|l.input1|{want}");
                    h.expect_log(&[line.as_str()]);
                }
            }
        }
    }

    #[test]
    fn var_change_string_variable() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "string", None);
        start(&mut h, vec![change(cmp_props("string", "=", json!("on"))), lvl("l"), sig("s")]);
        set_var(&mut h, "n", json!("off"));
        h.expect_log(&["|l|g|v.output|l.input1|false"]);
        set_var(&mut h, "n", json!("on"));
        h.expect_log(&["|l|g|v.output|l.input1|true", "|l|g|v.output|s.input1|null"]);
        set_var(&mut h, "n", json!("ON"));
        h.expect_log(&["|l|g|v.output|l.input1|false"]);
    }

    #[test]
    fn var_change_ignores_other_variables_and_dies_with_the_graph() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(1)));
        mk_var(&mut h, "global", "o", "number", Some(json!(1)));
        mk_var(&mut h, "Rg", "n", "number", Some(json!(1)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l")]);
        set_var(&mut h, "o", json!(9));
        h.engine.var_set_value(&json!({"scope": "Rg", "id": "n", "value": 9})).unwrap();
        h.expect_log(&[]);
        h.engine.delete_graph("g");
        h.take_log();
        set_var(&mut h, "n", json!(9));
        h.expect_log(&[]);
        // Deleting the graph keeps its R<id> scope (spec §5.3).
        assert_eq!(h.engine.vars().list_scope(), vec!["global", "Rg"]);
    }

    #[test]
    fn var_change_preload_reads_the_value_on_the_next_tick() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(8)));
        let mut props = cmp_props("number", ">", json!(5));
        props["preload"] = json!(true);
        h.engine.api_set_graph(&graph_json(vec![change(props.clone()), lvl("l"), sig("s")])).unwrap();
        h.expect_log(&[r#"|r|g|{"enable":true}"#]); // `init` only arms a zero timer
        h.settle();
        h.expect_log(&["|l|g|v.output|l.input1|true", "|l|g|v.output|s.input1|null"]);
        set_var(&mut h, "n", json!(9));
        h.expect_log(&[]);

        // No value yet: the timer callback throws, nothing is logged or emitted.
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", None);
        h.engine.api_set_graph(&graph_json(vec![change(props), lvl("l")])).unwrap();
        h.take_log();
        h.settle();
        h.expect_log(&[]);
        set_var(&mut h, "n", json!(1));
        h.expect_log(&["|l|g|v.output|l.input1|false"]);

        // preload false does nothing.
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(8)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l")]);
        h.settle();
        h.expect_log(&[]);
    }

    #[test]
    fn var_change_latch_survives_every_restart_under_one_key() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(1)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l"), sig("s")]);
        set_var(&mut h, "n", json!(6));
        h.take_log();
        let b = backup(&mut h);
        assert_eq!(b.get("g|v|lastState").map(String::as_str), Some("true"));
        assert!(!b.contains_key("g|v|lastStatus"));

        // Any number of restarts: the latch is restored each time, `true` again is no edge,
        // and the startup `Backup.replace` keeps writing the same key.
        for round in 0..3 {
            h.restart();
            h.take_log();
            set_var(&mut h, "n", json!(7 + round));
            h.expect_log(&[]);
            let b = h.kv.table(TABLE_DEFAULT);
            assert_eq!(b.get("g|v|lastState").map(String::as_str), Some("true"), "{b:?}");
            assert!(!b.contains_key("g|v|lastStatus"), "{b:?}");
        }
        // A real edge still works afterwards.
        set_var(&mut h, "n", json!(0));
        h.expect_log(&["|l|g|v.output|l.input1|false"]);
    }

    #[test]
    fn var_change_reads_a_legacy_last_status_row() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(1)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l"), sig("s")]);
        h.engine.flush_backups();
        // Earlier builds left the full-backup row under the other key.
        h.kv.apply(TABLE_DEFAULT, &[("g|v|lastStatus".to_string(), "true".to_string())], &["g|v|lastState".to_string()]).unwrap();
        h.restart();
        h.take_log();
        set_var(&mut h, "n", json!(8));
        h.expect_log(&[]);
        let b = h.kv.table(TABLE_DEFAULT);
        assert_eq!(b.get("g|v|lastState").map(String::as_str), Some("true"), "{b:?}");
        assert!(!b.contains_key("g|v|lastStatus"), "{b:?}");
    }

    #[test]
    fn var_change_false_latch_is_stored_too_and_cleared_with_the_graph() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(1)));
        start(&mut h, vec![change(cmp_props("number", ">", json!(5))), lvl("l")]);
        set_var(&mut h, "n", json!(2));
        h.take_log();
        assert_eq!(backup(&mut h).get("g|v|lastState").map(String::as_str), Some("false"));
        h.restart();
        h.take_log();
        set_var(&mut h, "n", json!(3));
        h.expect_log(&[]); // false restored: no edge on another false
        h.engine.delete_graph("g");
        let b = backup(&mut h);
        assert!(!b.contains_key("g|v|lastState"), "{b:?}");
        assert!(!b.contains_key("g|v|lastStatus"), "{b:?}");
    }

    // ------------------------------------------------------------------ varGet

    fn get_props(var_type: &str, op: &str, v1: Value) -> Value {
        json!({"scope": "global", "id": "n", "varType": var_type, "operator": op, "v1": v1, "v2": 10})
    }

    #[test]
    fn var_get_branches_and_logs_the_json_value() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(5)));
        start(&mut h, vec![get_node(get_props("number", ">", json!(3))), sig("a"), sig("b")]);
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|i|g|vg|5", "|l|g|vg.output|a.input1|null"]);
        set_var(&mut h, "n", json!(1.5));
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|i|g|vg|1.5", "|l|g|vg.output2|b.input1|null"]);
        // A level on `input` is not a signal: ignored.
        h.inject_level("g", "vg", "input", true);
        h.expect_log(&[]);
        // The variable is read, not subscribed: changing it alone emits nothing.
        set_var(&mut h, "n", json!(100));
        h.expect_log(&[]);
    }

    #[test]
    fn var_get_between_and_string() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(10)));
        start(&mut h, vec![get_node(get_props("number", "between", json!(5))), sig("a"), sig("b")]);
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|i|g|vg|10", "|l|g|vg.output|a.input1|null"]); // inclusive upper bound
        set_var(&mut h, "n", json!(11));
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|i|g|vg|11", "|l|g|vg.output2|b.input1|null"]);

        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "string", Some(json!("ab")));
        start(&mut h, vec![get_node(get_props("string", "=", json!("ab"))), sig("a"), sig("b")]);
        h.inject_signal("g", "vg", "input");
        h.expect_log(&[r#"|i|g|vg|"ab""#, "|l|g|vg.output|a.input1|null"]);
    }

    #[test]
    fn var_get_errors_become_e_lines() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", None);
        start(&mut h, vec![get_node(get_props("number", ">", json!(3))), sig("a"), sig("b")]);
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|e|g|vg|-1|No valid value"]);
        h.engine.vars.remove(&json!({"scope": "global", "id": "n"}));
        h.inject_signal("g", "vg", "input");
        h.expect_log(&["|e|g|vg|-1|Variable does not exist"]);
    }

    // ------------------------------------------------------------------ varSetNumber

    fn el_const(s: &str) -> Value {
        json!({"type": "const", "value": s})
    }

    fn el_var(scope: &str, id: &str) -> Value {
        json!({"type": "var", "scope": scope, "id": id})
    }

    fn value_of(h: &Harness, id: &str) -> Value {
        h.engine.vars().get_value(&json!({"scope": "global", "id": id})).unwrap()
    }

    #[test]
    fn var_set_number_evaluates_the_concatenated_elements() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(4)));
        mk_var(&mut h, "global", "m", "number", None);
        start(&mut h, vec![setter("varSetNumber", json!([el_var("global", "n"), el_const("+1")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|5", "|l|g|sn.output|s.input1|null"]);
        assert_eq!(value_of(&h, "m"), json!(5));
        // The same result again: stored value unchanged, but the node still logs and emits.
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|5", "|l|g|sn.output|s.input1|null"]);
        // Negative variable values print with their sign into the expression: `5--3` is 8.
        set_var(&mut h, "n", json!(-3));
        let mut h2 = Harness::new();
        mk_var(&mut h2, "global", "n", "number", Some(json!(-3)));
        mk_var(&mut h2, "global", "m", "number", None);
        start(&mut h2, vec![setter("varSetNumber", json!([el_const("5-"), el_var("global", "n")])), sig("s")]);
        h2.inject_signal("g", "sn", "input");
        h2.expect_log(&["|i|g|sn|8", "|l|g|sn.output|s.input1|null"]);
    }

    #[test]
    fn var_set_number_mixes_variable_types_and_functions() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "t", "string", Some(json!("12")));
        mk_var(&mut h, "global", "m", "number", None);
        let els = json!([el_const("max("), el_var("global", "t"), el_const("*2,5)")]);
        start(&mut h, vec![setter("varSetNumber", els), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|24", "|l|g|sn.output|s.input1|null"]);
        // Constant elements concatenate without separators.
        let els = json!([el_const("1"), el_const("0"), el_const("0/"), el_const("8")]);
        start(&mut h, vec![setter("varSetNumber", els), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|12.5", "|l|g|sn.output|s.input1|null"]);
    }

    #[test]
    fn var_set_number_array_result_stores_the_first_element() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "number", None);
        start(&mut h, vec![setter("varSetNumber", json!([el_const("7,8,9")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|7", "|l|g|sn.output|s.input1|null"]);
        assert_eq!(value_of(&h, "m"), json!(7));
    }

    #[test]
    fn var_set_number_undefined_result_is_skipped_silently() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "number", Some(json!(1)));
        start(&mut h, vec![setter("varSetNumber", json!([el_const("()")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[]);
        assert_eq!(value_of(&h, "m"), json!(1));
        // Same for an empty elements list: the expression is empty text.
        start(&mut h, vec![setter("varSetNumber", json!([])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Invalid number"]);
    }

    #[test]
    fn var_set_number_calculator_and_variable_errors_are_e_lines() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "number", Some(json!(1)));
        mk_var(&mut h, "global", "u", "number", None);
        for (els, msg) in [
            (json!([el_const("1+")]), "Invalid number"),
            (json!([el_const("(1")]), "Bracket error"),
            (json!([el_const("foo(1)")]), "Invalid function"),
            (json!([el_const("0/0")]), "Math error"),
            (json!([el_const("()*2")]), "Invalid expression"),
            (json!([el_var("global", "u")]), "No valid value"),
            (json!([el_var("global", "zz")]), "Variable does not exist"),
        ] {
            start(&mut h, vec![setter("varSetNumber", els), sig("s")]);
            h.inject_signal("g", "sn", "input");
            let line = format!("|e|g|sn|-1|{msg}");
            h.expect_log(&[line.as_str()]);
        }
        assert_eq!(value_of(&h, "m"), json!(1));
        // Missing target variable.
        let mut n = setter("varSetNumber", json!([el_const("1")]));
        n["props"]["id"] = json!("nope");
        start(&mut h, vec![n, sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Variable does not exist"]);
        // Infinity cannot be represented in the variable store (the official engine stores it
        // and persists `null`); it is a `Math error`, like the calculator's `0/0`.
        for expr in ["1/0", "-1/0", "1e308*10"] {
            start(&mut h, vec![setter("varSetNumber", json!([el_const(expr)])), sig("s")]);
            h.inject_signal("g", "sn", "input");
            h.expect_log(&["|e|g|sn|-1|Math error"]);
        }
        assert_eq!(value_of(&h, "m"), json!(1), "the variable keeps its old value");
        // Also into a string variable.
        mk_var(&mut h, "global", "str", "string", None);
        let mut n = setter("varSetNumber", json!([el_const("1/0")]));
        n["props"]["id"] = json!("str");
        start(&mut h, vec![n, sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Math error"]);
    }

    #[test]
    fn var_set_number_into_a_string_variable_uses_string_of_the_number() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "string", None);
        start(&mut h, vec![setter("varSetNumber", json!([el_const("1/4")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[r#"|i|g|sn|"0.25""#, "|l|g|sn.output|s.input1|null"]);
        assert_eq!(value_of(&h, "m"), json!("0.25"));
    }

    #[test]
    fn var_set_number_time_functions_use_the_engine_clock() {
        let mut h = Harness::new(); // 2026-01-01 00:00 at UTC+8
        mk_var(&mut h, "global", "m", "number", None);
        start(&mut h, vec![setter("varSetNumber", json!([el_const("hours()*60+minutes()")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|0", "|l|g|sn.output|s.input1|null"]);
        h.advance(90 * 60_000);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|90", "|l|g|sn.output|s.input1|null"]);
        start(&mut h, vec![setter("varSetNumber", json!([el_const("year()*100+month()")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|i|g|sn|202601", "|l|g|sn.output|s.input1|null"]);
    }

    #[test]
    fn var_set_number_notifies_listeners_before_its_own_log_and_emit() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(1)));
        let watcher = node(
            "v",
            "varChange",
            json!({"scope": "global", "id": "m", "varType": "number", "preload": false, "operator": ">", "v1": 1}),
            json!({}),
            json!({"output": ["l.input1"]}),
        );
        mk_var(&mut h, "global", "m", "number", Some(json!(0)));
        let sn = node(
            "sn",
            "varSetNumber",
            json!({"scope": "global", "id": "m", "elements": [el_var("global", "n"), el_const("+1")]}),
            json!({"input": null}),
            json!({"output": ["s.input1"]}),
        );
        start(&mut h, vec![watcher, sn, lvl("l"), sig("s")]);
        h.inject_signal("g", "sn", "input"); // 1+1 = 2 > 1
        h.expect_log(&["|l|g|v.output|l.input1|true", "|i|g|sn|2", "|l|g|sn.output|s.input1|null"]);
        h.inject_signal("g", "sn", "input"); // unchanged: the watcher is not told
        h.expect_log(&["|i|g|sn|2", "|l|g|sn.output|s.input1|null"]);
    }

    #[test]
    fn var_setters_ignore_non_signals_and_other_ports() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "number", None);
        let mut n = setter("varSetNumber", json!([el_const("1")]));
        n["inputs"] = json!({"input": null, "other": null});
        start(&mut h, vec![n, sig("s")]);
        h.inject_level("g", "sn", "input", true);
        h.inject_signal("g", "sn", "other");
        h.expect_log(&[]);
        assert!(h.engine.vars().get_value(&json!({"scope": "global", "id": "m"})).is_err());
    }

    // ------------------------------------------------------------------ varSetString

    #[test]
    fn var_set_string_concatenates_with_string_of_values() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "n", "number", Some(json!(21.5)));
        mk_var(&mut h, "global", "t", "string", Some(json!("ok")));
        mk_var(&mut h, "global", "m", "string", None);
        let els = json!([el_const("temp="), el_var("global", "n"), el_const(" "), el_var("global", "t")]);
        start(&mut h, vec![setter("varSetString", els), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[r#"|i|g|sn|"temp=21.5 ok""#, "|l|g|sn.output|s.input1|null"]);
        assert_eq!(value_of(&h, "m"), json!("temp=21.5 ok"));
        // Empty elements store the empty string.
        start(&mut h, vec![setter("varSetString", json!([])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[r#"|i|g|sn|"""#, "|l|g|sn.output|s.input1|null"]);
        // A variable holding a big number prints like JS (1e+21).
        set_var(&mut h, "n", json!(1e21));
        start(&mut h, vec![setter("varSetString", json!([el_var("global", "n")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[r#"|i|g|sn|"1e+21""#, "|l|g|sn.output|s.input1|null"]);
    }

    #[test]
    fn var_set_string_into_a_number_variable_uses_number_of_the_text() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "number", None);
        for (text, shown) in [("12", "12"), (" 0x10 ", "16"), ("", "0"), ("1e3", "1000"), ("-2.5", "-2.5"), ("  ", "0")] {
            start(&mut h, vec![setter("varSetString", json!([el_const(text)])), sig("s")]);
            h.inject_signal("g", "sn", "input");
            let (i, l) = (format!("|i|g|sn|{shown}"), "|l|g|sn.output|s.input1|null");
            h.expect_log(&[i.as_str(), l]);
        }
        for text in ["abc", "NaN", "1 2", "12px"] {
            start(&mut h, vec![setter("varSetString", json!([el_const(text)])), sig("s")]);
            h.inject_signal("g", "sn", "input");
            h.expect_log(&["|e|g|sn|-1|Invalid value type"]);
        }
        // `Number("Infinity")` is accepted by the official engine; here it is a `Math error`.
        start(&mut h, vec![setter("varSetString", json!([el_const("Infinity")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Math error"]);
    }

    #[test]
    fn var_set_string_limits_and_missing_variables() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "string", None);
        start(&mut h, vec![setter("varSetString", json!([el_const(&"x".repeat(512))])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        assert!(h.log_lines().iter().any(|l| l.starts_with("|i|g|sn|")), "512 characters fit");
        start(&mut h, vec![setter("varSetString", json!([el_const(&"x".repeat(300)), el_const(&"y".repeat(213))])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|String too long (>512)"]);
        assert_eq!(value_of(&h, "m"), json!("x".repeat(512)), "a rejected value leaves the old one");
        let mut n = setter("varSetString", json!([el_const("a")]));
        n["props"]["id"] = json!("nope");
        start(&mut h, vec![n, sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Variable does not exist"]);
        start(&mut h, vec![setter("varSetString", json!([el_var("global", "nope")])), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&["|e|g|sn|-1|Variable does not exist"]);
    }

    #[test]
    fn var_set_string_triggers_var_change_listeners() {
        let mut h = Harness::new();
        mk_var(&mut h, "global", "m", "string", None);
        let watcher = node(
            "v",
            "varChange",
            json!({"scope": "global", "id": "m", "varType": "string", "preload": false, "operator": "=", "v1": "go"}),
            json!({}),
            json!({"output": ["l.input1", "s.input2"]}),
        );
        start(&mut h, vec![watcher, setter("varSetString", json!([el_const("go")])), lvl("l"), sig("s")]);
        h.inject_signal("g", "sn", "input");
        h.expect_log(&[
            "|l|g|v.output|l.input1|true",
            "|l|g|v.output|s.input2|null",
            r#"|i|g|sn|"go""#,
            "|l|g|sn.output|s.input1|null",
        ]);
    }
}
