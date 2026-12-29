//! Logic family: signalOr, logicOr, logicAnd, logicNot, condition (spec §4.7–§4.11).

use super::checks::{input_n_name_ok, need_input, need_output};
use crate::primary::geek::node::{check_type, js_entries, Node, NodeBase, NodeCtx, NodeResult};
use crate::primary::geek::signal::{PortKind, Tri};
use serde_json::{Map, Value};

// ---------------------------------------------------------------- signalOr

/// `signalOr.checkParams`.
pub fn check_signal_or(t: &Value) -> Result<(), String> {
    check_type(t, "signalOr")?;
    for (name, v) in t.get("inputs").map(js_entries).unwrap_or_default() {
        if !input_n_name_ok(&name) {
            return Err("Invalid input name".into());
        }
        if !v.is_null() {
            return Err(format!("Invalid input {name}"));
        }
    }
    need_output(t, "output", "No output")
}

/// Any signal on a declared input → `emit()`.
pub struct SignalOr {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_signal_or(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(SignalOr { base }))
}

impl Node for SignalOr {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn is_valid_input_type(&self, port: &str, kind: PortKind) -> bool {
        kind == PortKind::Signal && self.base.has_input(port)
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if is_signal && self.base.has_input(port) {
            ctx.emit_signal();
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- logicOr / logicAnd

fn check_gate(t: &Value, name: &str) -> Result<(), String> {
    check_type(t, name)?;
    for (k, v) in t.get("inputs").map(js_entries).unwrap_or_default() {
        if !input_n_name_ok(&k) {
            return Err("Invalid input name".into());
        }
        if !v.is_boolean() && !v.is_null() {
            return Err(format!("Invalid input {k}"));
        }
    }
    need_output(t, "output", "No output")
}

/// `logicOr.checkParams`.
pub fn check_logic_or(t: &Value) -> Result<(), String> {
    check_gate(t, "logicOr")
}

/// `logicAnd.checkParams`.
pub fn check_logic_and(t: &Value) -> Result<(), String> {
    check_gate(t, "logicAnd")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GateOp {
    Or,
    And,
}

/// Tri-state OR / AND gate with edge-triggered output.
pub struct Gate {
    base: NodeBase,
    op: GateOp,
    last: Tri,
}

/// Registry constructor (logicOr).
pub fn create_logic_or(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(Gate { base, op: GateOp::Or, last: Tri::HighZ }))
}

/// Registry constructor (logicAnd).
pub fn create_logic_and(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(Gate { base, op: GateOp::And, last: Tri::HighZ }))
}

impl Node for Gate {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn is_valid_input_type(&self, port: &str, kind: PortKind) -> bool {
        kind == PortKind::TriState && self.base.has_input(port)
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        let Some(b) = b else { return };
        if let Some(Value::Bool(v)) = b.get("lastState") {
            self.last = Tri::from_bool(*v);
        }
        let names: Vec<String> = self.base.inputs.iter().map(|(k, _)| k.clone()).collect();
        for k in names {
            if let Some(Value::Bool(v)) = b.get(&k) {
                self.base.set_input(&k, Some(Value::Bool(*v)));
            }
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(v) = self.last.as_bool() {
            m.insert("lastState".into(), Value::Bool(v));
        }
        for (k, v) in &self.base.inputs {
            if let Some(Value::Bool(b)) = v {
                m.insert(k.clone(), Value::Bool(*b));
            }
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("lastState");
        for (k, _) in &self.base.inputs {
            ctx.delete_backup(k);
        }
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if is_signal {
            return Ok(());
        }
        ctx.backup_tri(port, self.base.input_tri(port));
        let levels = self.base.inputs.iter().map(|(_, v)| Tri::of(v.as_ref()));
        let res = match self.op {
            GateOp::Or => Tri::fold_or(levels),
            GateOp::And => Tri::fold_and(levels),
        };
        if res != self.last {
            self.last = res;
            ctx.emit_level(res);
            ctx.backup_tri("lastState", res);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- logicNot

/// `logicNot.checkParams`.
pub fn check_logic_not(t: &Value) -> Result<(), String> {
    check_type(t, "logicNot")?;
    need_input(t, "input", "No input")?;
    let v = &t["inputs"]["input"];
    if !v.is_boolean() && !v.is_null() {
        return Err("Invalid input".into());
    }
    need_output(t, "output", "No output")
}

/// Tri-state inverter with edge-triggered output.
pub struct LogicNot {
    base: NodeBase,
    last: Tri,
}

/// Registry constructor.
pub fn create_logic_not(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(LogicNot { base: base.with_input_types(&[("input", PortKind::TriState)]), last: Tri::HighZ }))
}

impl Node for LogicNot {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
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
    fn eval_state(&mut self, _port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if is_signal {
            return Ok(());
        }
        let res = self.base.input_tri("input").not();
        if res != self.last {
            self.last = res;
            ctx.emit_level(res);
            ctx.backup_tri("lastState", res);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- condition

/// `SIGNALDELAY`: the trigger is evaluated after a zero-length timeout.
pub const SIGNAL_DELAY_MS: u64 = 0;

/// `condition.checkParams` (the `Invlaid trigger` typo is official).
pub fn check_condition(t: &Value) -> Result<(), String> {
    check_type(t, "condition")?;
    need_input(t, "trigger", "No trigger")?;
    if !t["inputs"]["trigger"].is_null() {
        return Err("Invlaid trigger".into());
    }
    need_input(t, "condition", "No condition")?;
    let c = &t["inputs"]["condition"];
    if !c.is_boolean() && !c.is_null() {
        return Err("Invalid condition".into());
    }
    need_output(t, "met", "No met")?;
    need_output(t, "unmet", "No unmet")
}

/// Gate a trigger signal by a level: `met` when the condition is `true`, else `unmet`.
pub struct Condition {
    base: NodeBase,
    /// Every trigger arms its own zero-delay timer (official `setTimeout` per trigger).
    next_timer: u32,
}

/// Registry constructor.
pub fn create_condition(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let base = base.with_input_types(&[("trigger", PortKind::Signal), ("condition", PortKind::TriState)]);
    Ok(Box::new(Condition { base, next_timer: 0 }))
}

impl Node for Condition {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        if let Some(Value::Bool(v)) = b.and_then(|b| b.get("condition")) {
            self.base.set_input("condition", Some(Value::Bool(*v)));
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(Value::Bool(v)) = self.base.input("condition") {
            m.insert("condition".into(), Value::Bool(*v));
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("condition");
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port == "trigger" && is_signal {
            ctx.set_timeout(self.next_timer, SIGNAL_DELAY_MS);
            self.next_timer = self.next_timer.wrapping_add(1);
        } else if port == "condition" && !is_signal {
            ctx.backup_tri("condition", self.base.input_tri("condition"));
        }
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        if self.base.input_tri("condition") == Tri::True {
            ctx.emit_signal_on("met");
        } else {
            ctx.emit_signal_on("unmet");
        }
        Ok(())
    }
}
