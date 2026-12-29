//! Device family: deviceInput, deviceOutput, deviceGet, deviceInputSetVar, deviceGetSetVar
//! (spec §4.1–§4.3, §4.21, §4.22).
//!
//! Device nodes subscribe to device parameters in `attach` (the official constructor), read the
//! injected report from `extraStates.value` and talk to devices through [`DeviceOp`]s whose
//! replies come back in `on_device_result` (everything after an official `await`).
//!
//! Error strings (typos included) and the order of the `checkParams` checks follow the official
//! functions. Where a native value cannot exist in JSON the behaviour is noted at the helper.

use super::checks::{need_input, need_output};
use crate::primary::geek::device::DeviceOp;
use crate::primary::geek::js;
use crate::primary::geek::node::{check_type, event_param_id, has_key, property_param_id, Node, NodeBase, NodeCtx, NodeError, NodeResult};
use crate::primary::geek::signal::{compare_value, normalize_boolean, PortKind, Tri, Val};
use serde_json::{Map, Value};

#[cfg(test)]
mod tests;

/// `deviceInput` / `deviceInputSetVar` preload timer (`os.setTimeout(.., 0)`).
const TIMER_PRELOAD: u32 = 0;
/// Device token of the preload read.
const TOKEN_PRELOAD: u64 = 1;
/// Device token of every other operation (continuations are stateless).
const TOKEN_OP: u64 = 0;

const DTYPES: [&str; 4] = ["int", "float", "boolean", "string"];
const VAR_DTYPES: [&str; 3] = ["number", "boolean", "string"];
const INT_OPS: [&str; 8] = [">=", "<=", "=", "!=", ">", "<", "between", "include"];

// ---------------------------------------------------------------- shared checks

fn p_of(t: &Value) -> &Value {
    t.get("props").unwrap_or(&Value::Null)
}

fn is_string(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(_)))
}

fn str_in(v: Option<&Value>, list: &[&str]) -> bool {
    v.and_then(Value::as_str).is_some_and(|s| list.contains(&s))
}

/// `"k" in p`.
fn has(p: &Value, k: &str) -> bool {
    has_key(Some(p), k)
}

/// QuickJS `TypeError` of the `in` operator on a primitive.
fn in_operand(v: &Value) -> Result<(), String> {
    if js::is_object_like(Some(v)) {
        Ok(())
    } else {
        Err("invalid 'in' operand".into())
    }
}

/// QuickJS `TypeError` of a property read on `null`.
fn null_read(v: &Value, prop: &str) -> Result<(), String> {
    if v.is_null() {
        Err(format!("cannot read property '{prop}' of null"))
    } else {
        Ok(())
    }
}

/// Messages of one `compareValue` parameter check (the official code repeats the block with
/// different texts for node props, deviceGet props and event arguments).
struct CmpMsgs {
    v1_missing: &'static str,
    v2_missing: &'static str,
    op: &'static str,
    v1: &'static str,
    v1_elem: &'static str,
    v2: &'static str,
    str_op: &'static str,
    str_v1: &'static str,
}

const INPUT_MSGS: CmpMsgs = CmpMsgs {
    v1_missing: "Invalid v1",
    v2_missing: "Invalid v2",
    op: "Invalid operator",
    v1: "Invalid v1",
    v1_elem: "Invalid v1 element",
    v2: "Invalid v2",
    str_op: "Invalid operator",
    str_v1: "Invalid v1",
};

/// deviceGet reports a bad `include` element as plain `Invalid v1`.
const GET_MSGS: CmpMsgs = CmpMsgs { v1_elem: "Invalid v1", ..INPUT_MSGS };

/// Event arguments. The `string` dtype branch still uses the node-level texts (official quirk).
const ARG_MSGS: CmpMsgs = CmpMsgs {
    v1_missing: "Invalid arg v1",
    v2_missing: "Invalid arg v2",
    op: "Invalid arg operator",
    v1: "Invalid arg v1",
    v1_elem: "Invalid arg v1 element",
    v2: "Invalid arg v2",
    str_op: "Invalid operator",
    str_v1: "Invalid v1",
};

/// Everything after the `operator` presence check: `v1`/`v2` presence, then the per-dtype rules.
fn check_compare(p: &Value, m: &CmpMsgs) -> Result<(), String> {
    if !has(p, "v1") {
        return Err(m.v1_missing.into());
    }
    let op = p.get("operator").and_then(Value::as_str);
    if op == Some("between") && !has(p, "v2") {
        return Err(m.v2_missing.into());
    }
    let (v1, v2) = (p.get("v1"), p.get("v2"));
    match p.get("dtype").and_then(Value::as_str) {
        Some("int") => {
            if !op.is_some_and(|o| INT_OPS.contains(&o)) {
                return Err(m.op.into());
            }
            if op == Some("include") {
                let Some(Value::Array(list)) = v1 else { return Err(m.v1.into()) };
                if list.iter().any(|e| !js::is_integer(Some(e))) {
                    return Err(m.v1_elem.into());
                }
            } else if !js::is_integer(v1) {
                return Err(m.v1.into());
            }
            if has(p, "v2") && !js::is_integer(v2) {
                return Err(m.v2.into());
            }
        }
        Some("float") => {
            if !op.is_some_and(|o| matches!(o, ">" | "<" | "between")) {
                return Err(m.op.into());
            }
            if !js::is_number(v1) {
                return Err(m.v1.into());
            }
            if has(p, "v2") && !js::is_number(v2) {
                return Err(m.v2.into());
            }
        }
        Some("boolean") => {
            if op != Some("=") {
                return Err(m.op.into());
            }
            if !matches!(v1, Some(Value::Bool(_))) {
                return Err(m.v1.into());
            }
        }
        Some("string") => {
            if op != Some("=") {
                return Err(m.str_op.into());
            }
            if !is_string(v1) {
                return Err(m.str_v1.into());
            }
        }
        _ => {}
    }
    Ok(())
}

/// `did`/`siid` pair shared by every device node (`Invalid did`, `Invalid siid`).
fn check_did_siid(p: &Value) -> Result<(), String> {
    if !is_string(p.get("did")) {
        return Err("Invalid did".into());
    }
    if !js::is_integer(p.get("siid")) {
        return Err("Invalid siid".into());
    }
    Ok(())
}

fn check_number_range(p: &Value, names: [(&str, &str); 3]) -> Result<(), String> {
    for (k, msg) in names {
        let ok = matches!(p.get(k), Some(Value::Number(n)) if n.as_f64().is_some_and(|f| !f.is_nan()));
        if !ok {
            return Err(msg.into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- shared runtime helpers

/// JavaScript truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `Number.isInteger` value used as a device id; integers outside `u32` cannot be sent.
fn id_u32(v: Option<&Value>, name: &str) -> Result<u32, NodeError> {
    v.and_then(js::as_f64)
        .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= f64::from(u32::MAX))
        .map(|f| f as u32)
        .ok_or_else(|| NodeError::from(format!("Invalid {name}")))
}

fn did_of(p: &Value) -> String {
    p.get("did").and_then(Value::as_str).unwrap_or_default().to_string()
}

fn set_extra(base: &mut NodeBase, k: &str, v: Option<Value>) {
    if let Some(slot) = base.extra_states.iter_mut().find(|(n, _)| n == k) {
        slot.1 = v;
    }
}

/// Constructor part shared by deviceInput and deviceInputSetVar: listen to the property
/// (`<did>-<siid>-<piid>`) or the event (`<did>-<siid>-<eiid>-e`).
fn subscribe_params(base: &NodeBase, ctx: &mut NodeCtx) {
    let p = &base.props;
    let did = p.get("did").and_then(Value::as_str).unwrap_or_default();
    let siid = p.get("siid").unwrap_or(&Value::Null);
    if let Some(piid) = p.get("piid") {
        ctx.subscribe(property_param_id(did, siid, piid));
    } else {
        ctx.subscribe(event_param_id(did, siid, p.get("eiid").unwrap_or(&Value::Null)));
    }
}

/// `init`: `preload` (truthy) reads the property once on the next tick.
fn preload_init(base: &NodeBase, ctx: &mut NodeCtx) {
    if truthy(base.prop("preload")) {
        ctx.set_timeout(TIMER_PRELOAD, 0);
    }
}

/// Preload timer: `AppMsgClient.getProperty` (cloud allowed). An event node has no `piid`; the
/// official call fails inside a timer callback (unhandled rejection, nothing logged).
fn preload_timer(base: &NodeBase, ctx: &mut NodeCtx) -> NodeResult {
    let p = &base.props;
    if !has(p, "preload") {
        return Ok(());
    }
    let ids = id_u32(p.get("siid"), "siid").and_then(|s| id_u32(p.get("piid"), "piid").map(|i| (s, i)));
    if let Ok((siid, piid)) = ids {
        ctx.device_op(TOKEN_PRELOAD, DeviceOp::GetProperty { did: did_of(p), siid, piid, skip_cloud: false });
    }
    Ok(())
}

/// `boolean` dtype normalisation of a device reply: `v === 1 || v === true`.
fn normalize_for(p: &Value, v: Value) -> Value {
    if p.get("dtype").and_then(Value::as_str) == Some("boolean") {
        normalize_boolean(Some(&v))
    } else {
        v
    }
}

/// `value[piid]` of an event report (`undefined` for a missing key or a non-container).
fn arg_value(report: Option<&Value>, piid: Option<&Value>) -> Option<Value> {
    let key = js::to_js_string(piid);
    match report {
        Some(Value::Object(m)) => m.get(&key).cloned(),
        Some(Value::Array(a)) => key.parse::<usize>().ok().and_then(|i| a.get(i)).cloned(),
        _ => None,
    }
}

/// `deviceInputSetVar.setVarValue(ref, v)`: convert to the variable's type and store it.
/// `undefined` is skipped (`Ok(None)`). `NaN` has no JSON form: it is handed to the variable
/// as `null`, which the variable rejects with the official `Invalid value type`.
fn set_var_value(ctx: &mut NodeCtx, r: &Value, v: Option<&Value>) -> Result<Option<Value>, NodeError> {
    let Some(v) = v else { return Ok(None) };
    let scope = r.get("scope").and_then(Value::as_str).unwrap_or_default();
    let id = r.get("id").and_then(Value::as_str).unwrap_or_default();
    let ty = ctx.var_type(scope, id).ok_or_else(|| NodeError::from("Variable does not exist"))?;
    let converted = convert_for_var(ty.name(), v)?;
    ctx.var_set(scope, id, converted).map(Some)
}

/// `Number(v)` / `String(v)` by variable type; any other type name is the official
/// `Unkown variable type <t>` (sic).
fn convert_for_var(ty: &str, v: &Value) -> Result<Value, NodeError> {
    match ty {
        "number" => Ok(js::num(js::to_number(Some(v)))),
        "string" => Ok(Value::String(js::to_js_string(Some(v)))),
        other => Err(NodeError::from(format!("Unkown variable type {other}"))),
    }
}

/// Wire `setState("value", v)` from inside a continuation (preload reply).
fn inject_value(node: &mut dyn Node, v: Val, ctx: &mut NodeCtx) -> NodeResult {
    if node.base_mut().store_state("value", &v) {
        node.eval_state("value", v.is_signal(), ctx)
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------- deviceInput

/// `deviceInput.checkParams`.
pub fn check_device_input(t: &Value) -> Result<(), String> {
    check_type(t, "deviceInput")?;
    let p = p_of(t);
    check_did_siid(p)?;
    if has(p, "piid") {
        if !js::is_integer(p.get("piid")) {
            return Err("Invalid piid".into());
        }
        if !str_in(p.get("dtype"), &DTYPES) {
            return Err("Invalid dtype".into());
        }
        if !has(p, "operator") {
            return Err("Inavlid operator".into());
        }
        check_compare(p, &INPUT_MSGS)?;
    } else {
        if !has(p, "eiid") {
            return Err("Not property nor event".into());
        }
        if !js::is_integer(p.get("eiid")) {
            return Err("Invalid eiid".into());
        }
        if has(p, "arguments") {
            let Some(Value::Array(args)) = p.get("arguments") else { return Err("Invalid arguments".into()) };
            for e in args {
                null_read(e, "piid")?;
                if !js::is_integer(e.get("piid")) {
                    return Err("Invalid arg piid".into());
                }
                if !str_in(e.get("dtype"), &DTYPES) {
                    return Err("Invalid arg dtype".into());
                }
                in_operand(e)?;
                if has(e, "operator") {
                    check_compare(e, &ARG_MSGS)?;
                }
            }
        }
    }
    need_output(t, "output", "No output")
}

/// Edge-triggered device trigger (property: compare result; event: argument filter).
pub struct DeviceInput {
    base: NodeBase,
    last: Tri,
}

/// Registry constructor.
pub fn create_device_input(mut base: NodeBase) -> Result<Box<dyn Node>, String> {
    base.declare_extra_state("value");
    Ok(Box::new(DeviceInput { base, last: Tri::HighZ }))
}

impl DeviceInput {
    fn eval_event(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        // No `arguments` list: every event fires (spec §4.1 intent). The official
        // `for (const e of props.arguments)` throws on the missing list and nothing is emitted.
        let args = match self.base.props.get("arguments") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let mut fire = true;
        for e in &args {
            if !has(e, "operator") {
                continue;
            }
            let Some(mut r) = arg_value(self.base.extra("value"), e.get("piid")) else {
                fire = false;
                break;
            };
            if e.get("dtype").and_then(Value::as_str) == Some("boolean") {
                r = normalize_boolean(Some(&r));
            }
            if !compare_value(e, Some(&r))? {
                fire = false;
                break;
            }
        }
        if fire {
            ctx.emit_signal();
        }
        Ok(())
    }

    fn eval_property(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        if self.base.props.get("dtype").and_then(Value::as_str) == Some("boolean") {
            let v = normalize_boolean(self.base.extra("value"));
            set_extra(&mut self.base, "value", Some(v));
        }
        let r = Tri::from_bool(compare_value(&self.base.props, self.base.extra("value"))?);
        if self.last != r {
            self.last = r;
            ctx.emit_level(r);
            ctx.backup_tri("lastState", r);
        }
        Ok(())
    }
}

impl Node for DeviceInput {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn attach(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        subscribe_params(&self.base, ctx);
        Ok(())
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        if let Some(Value::Bool(v)) = b.and_then(|b| b.get("lastState")) {
            self.last = Tri::from_bool(*v);
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(v) = self.last.as_bool() {
            m.insert("lastState".into(), Value::Bool(v));
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("lastState");
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        preload_init(&self.base, ctx);
        Ok(())
    }
    fn eval_state(&mut self, _port: &str, _is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if has(&self.base.props, "eiid") {
            self.eval_event(ctx)
        } else {
            self.eval_property(ctx)
        }
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        preload_timer(&self.base, ctx)
    }
    fn on_device_result(&mut self, token: u64, result: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
        if token != TOKEN_PRELOAD {
            return Ok(());
        }
        // A failed preload read is an unhandled rejection in the official engine: no log line.
        let Ok(v) = result else { return Ok(()) };
        let v = normalize_for(&self.base.props, v);
        inject_value(self, Val::J(v), ctx)
    }
}

// ---------------------------------------------------------------- deviceOutput

/// `deviceOutput.checkParams`.
pub fn check_device_output(t: &Value) -> Result<(), String> {
    check_type(t, "deviceOutput")?;
    let p = p_of(t);
    check_did_siid(p)?;
    if has(p, "piid") {
        if !js::is_integer(p.get("piid")) {
            return Err("Invalid piid".into());
        }
        if !has(p, "value") {
            if !has(p, "scope") {
                return Err("No value nor scope".into());
            }
            if !is_string(p.get("scope")) {
                return Err("Invalid scope".into());
            }
            if !is_string(p.get("id")) {
                return Err("Invalid id".into());
            }
            if !str_in(p.get("dtype"), &VAR_DTYPES) {
                return Err("Invalid dtype".into());
            }
            if p.get("dtype").and_then(Value::as_str) == Some("number") {
                check_number_range(p, [("max", "Invalid max"), ("min", "Invalid min"), ("step", "Invalid step")])?;
            }
        }
    } else {
        if !has(p, "aiid") {
            return Err("No piid or aiid".into());
        }
        if !js::is_integer(p.get("aiid")) {
            return Err("Invalid aiid".into());
        }
        if has(p, "ins") {
            let Some(Value::Array(ins)) = p.get("ins") else { return Err("Invalid ins".into()) };
            for e in ins {
                in_operand(e)?;
                if !has(e, "piid") || !js::is_integer(e.get("piid")) {
                    return Err("Invalid in.piid".into());
                }
                if has(e, "value") {
                    continue;
                }
                if !has(e, "scope") {
                    return Err("No in.value nor in.scope".into());
                }
                if !is_string(e.get("scope")) {
                    return Err("Invalid in.scope".into());
                }
                if !is_string(e.get("id")) {
                    return Err("Invalid in.id".into());
                }
                if !str_in(e.get("dtype"), &VAR_DTYPES) {
                    return Err("Invalid in.dtype".into());
                }
                if e.get("dtype").and_then(Value::as_str) == Some("number") {
                    check_number_range(e, [("max", "Invalid i.max"), ("min", "Invalid i.min"), ("step", "Invalid i.step")])?;
                }
            }
        }
    }
    need_input(t, "trigger", "No trigger")?;
    need_output(t, "output", "No output")
}

/// Set a property or call an action when `trigger` fires; always ends with `emit()`.
pub struct DeviceOutput {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_device_output(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(DeviceOutput { base: base.with_input_types(&[("trigger", PortKind::Signal)]) }))
}

/// `value` of a prop/argument object, or the variable it names (`VarDB.getValue`).
///
/// A variable value of a `dtype: "number"` source is constrained to the `min`/`max`/`step` the
/// UI copied from the property's value range (see [`constrain_number`]); the official engine
/// sends the raw variable value.
fn value_or_var(ctx: &NodeCtx, o: &Value) -> Result<Value, NodeError> {
    if has(o, "value") {
        return Ok(o.get("value").cloned().unwrap_or(Value::Null));
    }
    let scope = o.get("scope").and_then(Value::as_str).unwrap_or_default();
    let id = o.get("id").and_then(Value::as_str).unwrap_or_default();
    ctx.var_get(scope, id).map(|v| constrain_number(o, v))
}

/// Number of decimal places of `x` (0 for integers and for exponent notations).
fn decimals(x: f64) -> i32 {
    let s = js::number_to_string(x);
    match s.split_once('.') {
        Some((_, frac)) if !frac.contains('e') => frac.len() as i32,
        _ => 0,
    }
}

/// Clamp a number to `[min, max]` and round it to the nearest `min + k * step`, when the source
/// object is `dtype: "number"` with `min < max` and `step > 0`. Anything else (other dtypes,
/// strings, missing or inconsistent range) is returned unchanged. The result is rounded to the
/// decimals of `step`/`min` so `0.1` steps do not leak float noise to the device.
fn constrain_number(o: &Value, v: Value) -> Value {
    if o.get("dtype").and_then(Value::as_str) != Some("number") {
        return v;
    }
    let Value::Number(n) = &v else { return v };
    let Some(x) = n.as_f64().filter(|x| x.is_finite()) else { return v };
    let f = |k: &str| o.get(k).and_then(Value::as_f64).filter(|f| f.is_finite());
    let (Some(min), Some(max), Some(step)) = (f("min"), f("max"), f("step")) else { return v };
    if min >= max || step <= 0.0 {
        return v;
    }
    let stepped = min + ((x.clamp(min, max) - min) / step).round() * step;
    let dec = decimals(step).max(decimals(min)).min(12);
    let scale = 10f64.powi(dec);
    let rounded = (stepped * scale).round() / scale;
    js::num(rounded.clamp(min, max))
}

impl DeviceOutput {
    /// Resolve values, build the device op and the `i` line sent before it.
    fn build(&self, ctx: &NodeCtx) -> Result<(String, DeviceOp), NodeError> {
        let p = &self.base.props;
        let did = did_of(p);
        let siid = id_u32(p.get("siid"), "siid")?;
        if has(p, "piid") {
            let value = value_or_var(ctx, p)?;
            let info = js::json_stringify(&Value::Array(vec![value.clone()]));
            let piid = id_u32(p.get("piid"), "piid")?;
            return Ok((info, DeviceOp::SetProperty { did, siid, piid, value }));
        }
        let Some(Value::Array(list)) = p.get("ins") else {
            return Err(NodeError::from("cannot read property 'map' of undefined"));
        };
        let mut ins = Vec::with_capacity(list.len());
        let mut values = Vec::with_capacity(list.len());
        for i in list {
            let value = value_or_var(ctx, i)?;
            let mut o = Map::new();
            o.insert("piid".into(), i.get("piid").cloned().unwrap_or(Value::Null));
            o.insert("value".into(), value.clone());
            ins.push(Value::Object(o));
            values.push(value);
        }
        let aiid = id_u32(p.get("aiid"), "aiid")?;
        Ok((js::json_stringify(&Value::Array(values)), DeviceOp::Action { did, siid, aiid, ins }))
    }
}

impl Node for DeviceOutput {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal || port != "trigger" {
            return Ok(());
        }
        match self.build(ctx) {
            Ok((info, op)) => {
                ctx.log_info(info);
                ctx.device_op(TOKEN_OP, op);
            }
            Err(e) => {
                ctx.log_error(e);
                ctx.emit_signal();
            }
        }
        Ok(())
    }
    fn on_device_result(&mut self, _token: u64, result: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
        // Any reply that did not throw is a success, even with a negative per-property `code`.
        match result {
            Ok(_) => ctx.log_info("success"),
            Err(e) => ctx.log_error(e),
        }
        ctx.emit_signal();
        Ok(())
    }
}

// ---------------------------------------------------------------- deviceGet

/// `deviceGet.checkParams`.
pub fn check_device_get(t: &Value) -> Result<(), String> {
    check_type(t, "deviceGet")?;
    let p = p_of(t);
    if !has(p, "did") || !is_string(p.get("did")) {
        return Err("Invalid did".into());
    }
    if !has(p, "siid") || !js::is_integer(p.get("siid")) {
        return Err("Invalid siid".into());
    }
    if !has(p, "piid") {
        return Err("Not a property".into());
    }
    if !js::is_integer(p.get("piid")) {
        return Err("Invalid piid".into());
    }
    if !has(p, "dtype") || !str_in(p.get("dtype"), &DTYPES) {
        return Err("Invalid dtype".into());
    }
    if !has(p, "operator") {
        return Err("Inavlid operator".into());
    }
    check_compare(p, &GET_MSGS)?;
    need_input(t, "input", "No input")?;
    need_output(t, "output", "No output")?;
    need_output(t, "output2", "No output2")
}

/// Read a property on a signal and branch on the compare result.
pub struct DeviceGet {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_device_get(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(DeviceGet { base: base.with_input_types(&[("input", PortKind::Signal)]) }))
}

/// Property read with `skipCloudGet`.
fn skip_cloud_get(p: &Value) -> Result<DeviceOp, NodeError> {
    Ok(DeviceOp::GetProperty {
        did: did_of(p),
        siid: id_u32(p.get("siid"), "siid")?,
        piid: id_u32(p.get("piid"), "piid")?,
        skip_cloud: true,
    })
}

impl Node for DeviceGet {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal || port != "input" {
            return Ok(());
        }
        ctx.device_op(TOKEN_OP, skip_cloud_get(&self.base.props)?);
        Ok(())
    }
    fn on_device_result(&mut self, _token: u64, result: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
        let v = result?;
        ctx.log_info(js::json_stringify(&v));
        let v = normalize_for(&self.base.props, v);
        if compare_value(&self.base.props, Some(&v))? {
            ctx.emit_signal_on("output");
        } else {
            ctx.emit_signal_on("output2");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- deviceInputSetVar

/// `deviceInputSetVar.checkParams`.
pub fn check_device_input_set_var(t: &Value) -> Result<(), String> {
    check_type(t, "deviceInputSetVar")?;
    let p = p_of(t);
    check_did_siid(p)?;
    if has(p, "piid") {
        if !js::is_integer(p.get("piid")) {
            return Err("Invalid piid".into());
        }
        if !str_in(p.get("dtype"), &VAR_DTYPES) {
            return Err("Invalid dtype".into());
        }
        if !is_string(p.get("scope")) {
            return Err("Invalid scope".into());
        }
        if !is_string(p.get("id")) {
            return Err("Invalid var id".into());
        }
        if has(p, "preload") && !matches!(p.get("preload"), Some(Value::Bool(_))) {
            return Err("Invalid preload".into());
        }
    } else {
        if !has(p, "eiid") {
            return Err("Not property nor event".into());
        }
        if !js::is_integer(p.get("eiid")) {
            return Err("Invalid eiid".into());
        }
        let Some(Value::Array(args)) = p.get("arguments") else { return Err("Invalid arguments".into()) };
        for e in args {
            null_read(e, "piid")?;
            if !js::is_integer(e.get("piid")) {
                return Err("Invalid arg piid".into());
            }
            if !str_in(e.get("dtype"), &VAR_DTYPES) {
                return Err("Invalid dtype".into());
            }
            in_operand(e)?;
            if has(e, "scope") {
                if !is_string(e.get("scope")) {
                    return Err("Invalid scope".into());
                }
                if !is_string(e.get("id")) {
                    return Err("Invalid var id".into());
                }
            }
        }
    }
    need_output(t, "output", "No output")
}

/// Copy every device report into variables (no compare, no edge detection).
pub struct DeviceInputSetVar {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_device_input_set_var(mut base: NodeBase) -> Result<Box<dyn Node>, String> {
    base.declare_extra_state("value");
    Ok(Box::new(DeviceInputSetVar { base }))
}

impl Node for DeviceInputSetVar {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn attach(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        subscribe_params(&self.base, ctx);
        Ok(())
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        preload_init(&self.base, ctx);
        Ok(())
    }
    fn eval_state(&mut self, _port: &str, _is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        // A `null` report is not stored, so a signal re-applies the previous value.
        let Some(r) = self.base.extra("value").cloned() else { return Ok(()) };
        let props = self.base.props.clone();
        if has(&props, "piid") {
            let Some(stored) = set_var_value(ctx, &props, Some(&r))? else { return Ok(()) };
            ctx.log_info(js::json_stringify(&stored));
        } else {
            let mut stored = Vec::new();
            let args = match props.get("arguments") {
                Some(Value::Array(a)) => a.as_slice(),
                _ => &[],
            };
            for e in args {
                if !has(e, "scope") {
                    continue;
                }
                let i = arg_value(Some(&r), e.get("piid"));
                if let Some(o) = set_var_value(ctx, e, i.as_ref())? {
                    stored.push(o);
                }
            }
            ctx.log_info(js::json_stringify(&Value::Array(stored)));
        }
        ctx.emit_signal();
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        preload_timer(&self.base, ctx)
    }
    fn on_device_result(&mut self, token: u64, result: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
        if token != TOKEN_PRELOAD {
            return Ok(());
        }
        let Ok(v) = result else { return Ok(()) };
        let v = normalize_for(&self.base.props, v);
        inject_value(self, Val::J(v), ctx)
    }
}

// ---------------------------------------------------------------- deviceGetSetVar

/// `deviceGetSetVar.checkParams`.
pub fn check_device_get_set_var(t: &Value) -> Result<(), String> {
    check_type(t, "deviceGetSetVar")?;
    let p = p_of(t);
    check_did_siid(p)?;
    if !has(p, "piid") {
        return Err("Not a property".into());
    }
    if !js::is_integer(p.get("piid")) {
        return Err("Invalid piid".into());
    }
    if !str_in(p.get("dtype"), &VAR_DTYPES) {
        return Err("Invalid dtype".into());
    }
    if !is_string(p.get("scope")) {
        return Err("Invalid scope".into());
    }
    if !is_string(p.get("id")) {
        return Err("Invalid var id".into());
    }
    need_input(t, "input", "No inputs.input")?;
    need_output(t, "output", "No output")
}

/// Read a property on a signal and store it into a variable.
pub struct DeviceGetSetVar {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_device_get_set_var(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(DeviceGetSetVar { base: base.with_input_types(&[("input", PortKind::Signal)]) }))
}

impl Node for DeviceGetSetVar {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, _port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal {
            return Ok(());
        }
        ctx.device_op(TOKEN_OP, skip_cloud_get(&self.base.props)?);
        Ok(())
    }
    fn on_device_result(&mut self, _token: u64, result: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
        let v = normalize_for(&self.base.props, result?);
        let props = self.base.props.clone();
        if let Some(stored) = set_var_value(ctx, &props, Some(&v))? {
            ctx.log_info(js::json_stringify(&stored));
            ctx.emit_signal();
        }
        Ok(())
    }
}
