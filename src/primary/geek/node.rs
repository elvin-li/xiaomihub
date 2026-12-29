//! Node trait, common node state (`NodeBase`) and the context nodes act through.
//!
//! A node never touches other nodes, files or devices directly. Every side effect goes through
//! [`NodeCtx`], which records [`Effect`]s in call order; the engine applies them right after
//! the callback returns: emissions are delivered depth-first in output-array order, log lines
//! are written in the order they were requested, timers and device operations are queued.
//! Variable reads and writes are immediate (like the synchronous official `VarDB`), and a
//! changed variable is announced to its listeners at the point in the effect list where the
//! write happened.

use super::clock::Clock;
use super::device::DeviceOp;
use super::holiday::{HolidayManager, ERR_NOT_SYNCED};
use super::js;
use super::signal::{PortKind, Tri, Val};
use super::vardb::{VarDb, VarType};
use serde_json::{json, Map, Value};

/// Version reported by `getNodeVersion` for every node type.
pub const NODE_VERSION: u32 = 1;

/// Error thrown inside a node (`err.code ?? -1`, `err.message`).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeError {
    /// Error code written to the `e` line.
    pub code: i64,
    /// Message (`None` prints `error`).
    pub message: Option<String>,
}

impl NodeError {
    /// Error with an explicit code.
    pub fn with_code(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: Some(message.into()) }
    }
}

impl NodeError {
    /// The message JS would print (`error` when the thrown value has none).
    pub fn into_message(self) -> String {
        self.message.unwrap_or_else(|| "error".into())
    }
}

impl From<String> for NodeError {
    fn from(m: String) -> Self {
        Self { code: -1, message: Some(m) }
    }
}

impl From<&str> for NodeError {
    fn from(m: &str) -> Self {
        Self { code: -1, message: Some(m.to_string()) }
    }
}

/// Result type of node callbacks.
pub type NodeResult = Result<(), NodeError>;

/// When a timer fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerAt {
    /// `os.setTimeout(cb, ms)`: relative, monotonic.
    After(u64),
    /// `Alarm.setAlarm(cb, ts)`: absolute wall-clock ms; past times fire immediately.
    At(i64),
}

/// A side effect requested by a node (applied by the engine in order).
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// `emit(value, output)`; an empty output name means the first output key.
    Emit { output: String, value: Val },
    /// `i` log line.
    Info(String),
    /// `e` log line.
    Error(NodeError),
    /// `changeBackup(key, value)` (`Some`) or `deleteBackup(key)` (`None`).
    Backup { key: String, value: Option<Value> },
    /// Arm (or re-arm) node timer `key`.
    SetTimer { key: u32, at: TimerAt },
    /// Cancel node timer `key` (no-op when not armed).
    CancelTimer(u32),
    /// Start an async device operation; the result comes back through
    /// [`Node::on_device_result`] with the same `token`.
    Device { token: u64, op: DeviceOp },
    /// Listen to parameter id (`<did>-<siid>-<piid>`, `<did>-<siid>-<eiid>-e`, var signature…).
    Subscribe(String),
    /// A variable changed: notify listeners of `signature` with `value`.
    VarNotify { signature: String, value: Value },
}

/// Common node state: the node's JSON (`info`) plus live input values.
#[derive(Debug, Clone)]
pub struct NodeBase {
    /// Node id.
    pub id: String,
    /// Node type name.
    pub type_name: String,
    /// `props` object.
    pub props: Value,
    /// Live inputs (`None` = `undefined`, i.e. high-Z after a symbol was stored).
    pub inputs: Vec<(String, Option<Value>)>,
    /// Outputs: name → `"<nodeId>.<port>"` targets, in stored key order.
    pub outputs: Vec<(String, Vec<String>)>,
    /// `cfg.version` (the rest of `cfg` is UI-only and dropped, like official).
    pub cfg_version: i64,
    /// Extra writable states (`extraStates`), e.g. `value` for injected device values.
    pub extra_states: Vec<(String, Option<Value>)>,
    /// Official `inputType` table used by the default `isValidInputType`.
    pub input_types: Vec<(&'static str, PortKind)>,
}

/// Keys and values of an object, or indices of an array (JS `for…in`).
pub fn js_entries(v: &Value) -> Vec<(String, &Value)> {
    match v {
        Value::Object(m) => m.iter().map(|(k, x)| (k.clone(), x)).collect(),
        Value::Array(a) => a.iter().enumerate().map(|(i, x)| (i.to_string(), x)).collect(),
        _ => Vec::new(),
    }
}

/// `NodeBase.checkParams` (spec §2.2). `known` tells whether a type name is registered.
pub fn check_base(t: &Value, known: &dyn Fn(&str) -> bool) -> Result<(), String> {
    if !matches!(t.get("id"), Some(Value::String(_))) {
        return Err("Invliad id".into());
    }
    let Some(ty) = t.get("type").and_then(Value::as_str) else {
        return Err("Invalid type".into());
    };
    if !known(ty) {
        return Err(format!("Unsupported type: {ty}"));
    }
    if !js::is_object_like(t.get("props")) {
        return Err("Invalid props".into());
    }
    if !js::is_object_like(t.get("inputs")) {
        return Err("Invalid inputs".into());
    }
    let Some(outputs) = t.get("outputs").filter(|o| js::is_object_like(Some(o))) else {
        return Err("Invalid outputs".into());
    };
    for (name, targets) in js_entries(outputs) {
        let Value::Array(list) = targets else {
            return Err(format!("Invalid outputs: {name}"));
        };
        for r in list {
            let ok = matches!(r, Value::String(s) if s.split('.').count() == 2);
            if !ok {
                return Err(format!("Invalid connection: {name}->{}", js::to_js_string(Some(r))));
            }
        }
    }
    let Some(cfg) = t.get("cfg").filter(|c| js::is_object_like(Some(c))) else {
        return Err("Invalid cfg".into());
    };
    if !js::is_integer(cfg.get("version")) {
        return Err("Invalid cfg.version".into());
    }
    Ok(())
}

/// `"Wrong type"` check every subclass does first.
pub fn check_type(t: &Value, name: &str) -> Result<(), String> {
    if t.get("type").and_then(Value::as_str) != Some(name) {
        return Err("Wrong type".into());
    }
    Ok(())
}

/// `"<port>" in t.inputs`.
pub fn has_key(v: Option<&Value>, k: &str) -> bool {
    match v {
        Some(Value::Object(m)) => m.contains_key(k),
        Some(Value::Array(a)) => k.parse::<usize>().is_ok_and(|i| i < a.len()),
        _ => false,
    }
}

impl NodeBase {
    /// Build from a node JSON that passed [`check_base`]. Missing parts become empty.
    pub fn from_json(t: &Value) -> Self {
        let inputs = t
            .get("inputs")
            .map(|i| js_entries(i).into_iter().map(|(k, v)| (k, Some(v.clone()))).collect())
            .unwrap_or_default();
        let outputs = t
            .get("outputs")
            .map(|o| {
                js_entries(o)
                    .into_iter()
                    .map(|(k, v)| {
                        let targets = v
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                            .unwrap_or_default();
                        (k, targets)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            id: t.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
            type_name: t.get("type").and_then(Value::as_str).unwrap_or_default().to_string(),
            props: t.get("props").cloned().unwrap_or_else(|| json!({})),
            inputs,
            outputs,
            cfg_version: t.get("cfg").and_then(|c| c.get("version")).and_then(Value::as_f64).unwrap_or(0.0) as i64,
            extra_states: Vec::new(),
            input_types: Vec::new(),
        }
    }

    /// Set the official `inputType` table.
    pub fn with_input_types(mut self, types: &[(&'static str, PortKind)]) -> Self {
        self.input_types = types.to_vec();
        self
    }

    /// Declare an extra state port (e.g. `value`), initially `undefined`.
    pub fn declare_extra_state(&mut self, name: &str) {
        if !self.extra_states.iter().any(|(k, _)| k == name) {
            self.extra_states.push((name.to_string(), None));
        }
    }

    /// A prop by name.
    pub fn prop(&self, k: &str) -> Option<&Value> {
        self.props.get(k)
    }

    /// `port in info.inputs`.
    pub fn has_input(&self, port: &str) -> bool {
        self.inputs.iter().any(|(k, _)| k == port)
    }

    /// Current input value (`None` for undefined or a missing port).
    pub fn input(&self, port: &str) -> Option<&Value> {
        self.inputs.iter().find(|(k, _)| k == port).and_then(|(_, v)| v.as_ref())
    }

    /// Level view of an input.
    pub fn input_tri(&self, port: &str) -> Tri {
        Tri::of(self.input(port))
    }

    /// Overwrite an input (used by `loadBackup` restoring levels).
    pub fn set_input(&mut self, port: &str, v: Option<Value>) {
        if let Some(slot) = self.inputs.iter_mut().find(|(k, _)| k == port) {
            slot.1 = v;
        }
    }

    /// `port in extraStates`.
    pub fn has_extra(&self, port: &str) -> bool {
        self.extra_states.iter().any(|(k, _)| k == port)
    }

    /// Current extra-state value.
    pub fn extra(&self, port: &str) -> Option<&Value> {
        self.extra_states.iter().find(|(k, _)| k == port).and_then(|(_, v)| v.as_ref())
    }

    /// Declared kind of an input in `inputType`.
    pub fn input_kind(&self, port: &str) -> Option<PortKind> {
        self.input_types.iter().find(|(k, _)| *k == port).map(|(_, t)| *t)
    }

    /// Default `isValidInputType`: declared input whose `inputType` equals `kind`.
    pub fn default_is_valid_input_type(&self, port: &str, kind: PortKind) -> bool {
        self.has_input(port) && self.input_kind(port) == Some(kind)
    }

    /// `name in info.outputs`.
    pub fn has_output(&self, name: &str) -> bool {
        self.outputs.iter().any(|(k, _)| k == name)
    }

    /// Resolve an emit output name (`""` = first key) to its targets.
    pub fn output_targets(&self, name: &str) -> Option<(&str, &[String])> {
        // Official `emit()` uses the first key of `outputs`. `serde_json` (without
        // `preserve_order`) keeps keys sorted, and UI graphs always declare `output` as the
        // first key of nodes that use the default emit, so prefer it, then fall back.
        let entry = if name.is_empty() {
            self.outputs.iter().find(|(k, _)| k == "output").or_else(|| self.outputs.first())
        } else {
            self.outputs.iter().find(|(k, _)| k == name)
        };
        entry.map(|(k, t)| (k.as_str(), t.as_slice()))
    }

    /// `setState` storage step: returns `false` when the port is ignored.
    pub(crate) fn store_state(&mut self, port: &str, v: &Val) -> bool {
        let in_inputs = self.has_input(port);
        if !in_inputs && !self.has_extra(port) {
            return false;
        }
        if v.stores() {
            let slot = if in_inputs {
                self.inputs.iter_mut().find(|(k, _)| k == port)
            } else {
                self.extra_states.iter_mut().find(|(k, _)| k == port)
            };
            if let Some(s) = slot {
                s.1 = v.stored();
            }
        }
        true
    }
}

/// Behaviour of one node type. All methods have official-default implementations.
pub trait Node: Send {
    /// Shared state.
    fn base(&self) -> &NodeBase;
    /// Shared state (mutable).
    fn base_mut(&mut self) -> &mut NodeBase;

    /// `isValidInputType(port, kind)`: whether an emission of `kind` into `port` gets an
    /// `l` log line. Default: declared input with matching `inputType`.
    fn is_valid_input_type(&self, port: &str, kind: PortKind) -> bool {
        self.base().default_is_valid_input_type(port, kind)
    }

    /// Constructor side effects (e.g. `ctx.subscribe(param)`), run for every node of a
    /// graph before any `load_backup`/`init`.
    fn attach(&mut self, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// `loadBackup(backup[nodeId])`, before `init`.
    fn load_backup(&mut self, _backup: Option<&Map<String, Value>>) {}

    /// `generateBackup()`: full state for `Backup.replace`.
    fn generate_backup(&self) -> Map<String, Value> {
        Map::new()
    }

    /// `clearBackup()`: delete this node's backup keys (`ctx.delete_backup`).
    fn clear_backup(&mut self, _ctx: &mut NodeCtx) {}

    /// `init()`, in node array order after all nodes exist. An error aborts the graph.
    fn init(&mut self, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// `evalState(port, isSignal)` after `setState` stored the value. Errors become `e` lines.
    fn eval_state(&mut self, _port: &str, _is_signal: bool, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// A timer armed with `ctx.set_timeout`/`ctx.set_alarm` fired. Errors are only traced
    /// (official timer callbacks have no `e` line); call `ctx.log_error` explicitly if needed.
    fn on_timer(&mut self, _key: u32, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// Continuation of an async device operation started with `ctx.device_op(token, ..)`.
    /// Errors become `e` lines (it is the rest of an async `evalState`).
    fn on_device_result(&mut self, _token: u64, _result: Result<Value, NodeError>, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// Timezone/DST changed while this node had a wall-clock alarm pending.
    fn on_time_change(&mut self, _ctx: &mut NodeCtx) -> NodeResult {
        Ok(())
    }

    /// `onDelete()`: default clears the backup. The engine cancels the node's timers and
    /// drops its listeners itself.
    fn on_delete(&mut self, ctx: &mut NodeCtx) {
        self.clear_backup(ctx);
    }
}

/// What a node can do during a callback.
pub struct NodeCtx<'a> {
    graph_id: &'a str,
    node_id: &'a str,
    clock: &'a dyn Clock,
    vars: &'a mut VarDb,
    holiday: Option<&'a HolidayManager>,
    effects: Vec<Effect>,
}

impl<'a> NodeCtx<'a> {
    /// Context for one callback of node `node_id` in graph `graph_id`.
    pub fn new(graph_id: &'a str, node_id: &'a str, clock: &'a dyn Clock, vars: &'a mut VarDb) -> Self {
        Self { graph_id, node_id, clock, vars, holiday: None, effects: Vec::new() }
    }

    /// Attach the holiday table (`HolidayManager.isInHoliday`) for time nodes.
    pub fn with_holiday(mut self, holiday: &'a HolidayManager) -> Self {
        self.holiday = Some(holiday);
        self
    }

    /// `HolidayManager.isInHoliday(ts)`; errors carry the official messages
    /// (`Holiday setting not synced`, `Does not have setting for year <y>`).
    pub fn is_in_holiday(&self, ts_ms: i64) -> Result<bool, NodeError> {
        match self.holiday {
            Some(h) => h.is_in_holiday(ts_ms, self.clock).map_err(NodeError::from),
            None => Err(NodeError::from(ERR_NOT_SYNCED)),
        }
    }

    /// Recorded effects.
    pub fn into_effects(self) -> Vec<Effect> {
        self.effects
    }

    /// Graph id.
    pub fn graph_id(&self) -> &str {
        self.graph_id
    }

    /// Node id.
    pub fn node_id(&self) -> &str {
        self.node_id
    }

    /// `Date.now()`.
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// The engine clock (local offset etc.).
    pub fn clock(&self) -> &dyn Clock {
        self.clock
    }

    /// `emit(value, output)`; `output = ""` is the first output key.
    pub fn emit(&mut self, value: Val, output: &str) {
        self.effects.push(Effect::Emit { output: output.to_string(), value });
    }

    /// `emit()`: signal on the first output.
    pub fn emit_signal(&mut self) {
        self.emit(Val::SIGNAL, "");
    }

    /// `emit(null, output)`.
    pub fn emit_signal_on(&mut self, output: &str) {
        self.emit(Val::SIGNAL, output);
    }

    /// Level convention: `emit(v)`; when `v === true` also `emit()`.
    pub fn emit_level(&mut self, v: Tri) {
        self.emit(Val::from(v), "");
        if v == Tri::True {
            self.emit_signal();
        }
    }

    /// `i` log line.
    pub fn log_info(&mut self, info: impl Into<String>) {
        self.effects.push(Effect::Info(info.into()));
    }

    /// `e` log line.
    pub fn log_error(&mut self, err: NodeError) {
        self.effects.push(Effect::Error(err));
    }

    /// `changeBackup(key, value)`.
    pub fn change_backup(&mut self, key: &str, value: Value) {
        self.effects.push(Effect::Backup { key: key.to_string(), value: Some(value) });
    }

    /// `deleteBackup(key)`.
    pub fn delete_backup(&mut self, key: &str) {
        self.effects.push(Effect::Backup { key: key.to_string(), value: None });
    }

    /// Back up a tri-state: booleans are written, high-Z deletes the key.
    pub fn backup_tri(&mut self, key: &str, v: Tri) {
        match v.as_bool() {
            Some(b) => self.change_backup(key, Value::Bool(b)),
            None => self.delete_backup(key),
        }
    }

    /// `os.setTimeout` with node-local timer `key` (re-arming replaces the old one).
    pub fn set_timeout(&mut self, key: u32, delay_ms: u64) {
        self.effects.push(Effect::SetTimer { key, at: TimerAt::After(delay_ms) });
    }

    /// `Alarm.setAlarm` at absolute wall-clock `at_ms` with node-local timer `key`.
    pub fn set_alarm(&mut self, key: u32, at_ms: i64) {
        self.effects.push(Effect::SetTimer { key, at: TimerAt::At(at_ms) });
    }

    /// Cancel node-local timer `key`.
    pub fn cancel_timer(&mut self, key: u32) {
        self.effects.push(Effect::CancelTimer(key));
    }

    /// Start an async device operation; the result arrives in `on_device_result(token, ..)`.
    pub fn device_op(&mut self, token: u64, op: DeviceOp) {
        self.effects.push(Effect::Device { token, op });
    }

    /// Listen to a parameter id; matching updates arrive as `setState("value", v)`.
    pub fn subscribe(&mut self, param_id: impl Into<String>) {
        self.effects.push(Effect::Subscribe(param_id.into()));
    }

    /// `VarDB.getValue({scope,id})`.
    pub fn var_get(&self, scope: &str, id: &str) -> Result<Value, NodeError> {
        Ok(self.vars.get_value(&json!({"scope": scope, "id": id}))?)
    }

    /// Variable type, `None` when it does not exist.
    pub fn var_type(&self, scope: &str, id: &str) -> Option<VarType> {
        self.vars.var_type(&json!({"scope": scope, "id": id}))
    }

    /// `VarDB.setValue({scope,id,value})`; returns the stored value. A change notifies
    /// listeners (after this callback, in effect order).
    pub fn var_set(&mut self, scope: &str, id: &str, value: Value) -> Result<Value, NodeError> {
        let out = self.vars.set_value(&json!({"scope": scope, "id": id, "value": value}))?;
        if let Some(signature) = out.notify {
            self.effects.push(Effect::VarNotify { signature, value: out.value.clone() });
        }
        Ok(out.value)
    }

    /// Read-only access to the variable database.
    pub fn vars(&self) -> &VarDb {
        self.vars
    }
}

/// Parameter id of a device property.
pub fn property_param_id(did: &str, siid: &Value, piid: &Value) -> String {
    format!("{did}-{}-{}", js::to_js_string(Some(siid)), js::to_js_string(Some(piid)))
}

/// Parameter id of a device event.
pub fn event_param_id(did: &str, siid: &Value, eiid: &Value) -> String {
    format!("{did}-{}-{}-e", js::to_js_string(Some(siid)), js::to_js_string(Some(eiid)))
}

/// Node with no behaviour (unknown types at load time, `nop`, and not-yet-implemented
/// node families).
pub struct PlainNode {
    base: NodeBase,
}

impl PlainNode {
    /// Wrap a base.
    pub fn new(base: NodeBase) -> Self {
        Self { base }
    }

    /// Boxed constructor usable as a registry `create` function.
    pub fn boxed(base: NodeBase) -> Result<Box<dyn Node>, String> {
        Ok(Box::new(Self::new(base)))
    }
}

impl Node for PlainNode {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(_: &str) -> bool {
        true
    }

    #[test]
    fn base_check_errors_are_exact() {
        let ok = json!({"id":"n","type":"nop","props":{},"inputs":{},"outputs":{"output":["a.b"]},"cfg":{"version":1}});
        assert_eq!(check_base(&ok, &known), Ok(()));
        let with = |k: &str, v: Value| {
            let mut x = ok.clone();
            x[k] = v;
            check_base(&x, &known)
        };
        assert_eq!(with("id", json!(1)), Err("Invliad id".into()));
        assert_eq!(with("type", json!(1)), Err("Invalid type".into()));
        assert_eq!(check_base(&json!({"id":"n","type":"zz"}), &|t| t != "zz"), Err("Unsupported type: zz".into()));
        assert_eq!(with("props", Value::Null), Err("Invalid props".into()));
        assert_eq!(with("inputs", json!(3)), Err("Invalid inputs".into()));
        assert_eq!(with("outputs", json!("x")), Err("Invalid outputs".into()));
        assert_eq!(with("outputs", json!({"output":"a.b"})), Err("Invalid outputs: output".into()));
        assert_eq!(with("outputs", json!({"output":["a.b.c"]})), Err("Invalid connection: output->a.b.c".into()));
        assert_eq!(with("outputs", json!({"output":["ab"]})), Err("Invalid connection: output->ab".into()));
        assert_eq!(with("cfg", json!(null)), Err("Invalid cfg".into()));
        assert_eq!(with("cfg", json!({"version":1.5})), Err("Invalid cfg.version".into()));
        assert_eq!(with("cfg", json!({})), Err("Invalid cfg.version".into()));
    }

    #[test]
    fn store_state_rules() {
        let mut b = NodeBase::from_json(&json!({"id":"n","type":"x","props":{},"inputs":{"input":null},"outputs":{},"cfg":{"version":1}}));
        b.declare_extra_state("value");
        assert!(b.store_state("input", &Val::bool(true)));
        assert_eq!(b.input("input"), Some(&json!(true)));
        assert!(b.store_state("input", &Val::SIGNAL), "signals are evaluated but not stored");
        assert_eq!(b.input("input"), Some(&json!(true)));
        assert!(b.store_state("input", &Val::HighZ));
        assert_eq!(b.input("input"), None, "high-Z is stored as undefined");
        assert!(b.store_state("value", &Val::J(json!(5))));
        assert_eq!(b.extra("value"), Some(&json!(5)));
        assert!(!b.store_state("other", &Val::SIGNAL));
    }
}
