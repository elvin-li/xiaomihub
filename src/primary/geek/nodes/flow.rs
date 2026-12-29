//! Flow family: onlyNTimes, counter, modeSwitch, register (spec §4.13–§4.16).

use super::checks::{need_input, need_output, prop_is_int};
use crate::primary::geek::js;
use crate::primary::geek::node::{check_type, Node, NodeBase, NodeCtx, NodeResult};
use crate::primary::geek::signal::{PortKind, Tri, Val};
use serde_json::{json, Map, Value};

fn check_n_counter(t: &Value, name: &str) -> Result<(), String> {
    check_type(t, name)?;
    let n_ok = prop_is_int(t, "n") && t["props"]["n"].as_f64().is_some_and(|n| n >= 1.0);
    if !n_ok {
        return Err("Invalid n".into());
    }
    need_input(t, "input", "No input")?;
    need_input(t, "zero", "No zero")?;
    need_output(t, "output", "No output")
}

const COUNT_INPUTS: &[(&str, PortKind)] = &[("input", PortKind::Signal), ("zero", PortKind::Signal)];

fn load_counter(b: Option<&Map<String, Value>>, counter: &mut f64) {
    if let Some(Value::Number(n)) = b.and_then(|b| b.get("counter")) {
        *counter = n.as_f64().unwrap_or(*counter);
    }
}

// ---------------------------------------------------------------- onlyNTimes

/// `onlyNTimes.checkParams`.
pub fn check_only_n_times(t: &Value) -> Result<(), String> {
    check_n_counter(t, "onlyNTimes")
}

/// Pass the first `n` signals; `zero` resets.
pub struct OnlyNTimes {
    base: NodeBase,
    n: f64,
    counter: f64,
}

/// Registry constructor.
pub fn create_only_n_times(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let n = js::to_number(base.prop("n"));
    Ok(Box::new(OnlyNTimes { base: base.with_input_types(COUNT_INPUTS), n, counter: 0.0 }))
}

impl Node for OnlyNTimes {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        load_counter(b, &mut self.counter);
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("counter".into(), js::num(self.counter));
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("counter");
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port == "input" && is_signal {
            if self.counter < self.n {
                self.counter += 1.0;
                ctx.change_backup("counter", js::num(self.counter));
                ctx.log_info(js::json_stringify(&json!({"n": js::num(self.counter)})));
                ctx.emit_signal();
            } else {
                ctx.log_info(r#"{"max":true}"#);
            }
        } else if port == "zero" && is_signal {
            self.counter = 0.0;
            ctx.change_backup("counter", js::num(self.counter));
            ctx.log_info(r#"{"n":0}"#);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- counter

/// `counter.checkParams`.
pub fn check_counter(t: &Value) -> Result<(), String> {
    check_n_counter(t, "counter")
}

/// Count signals; output goes `true` exactly when the count reaches `n`, `false` on reset.
///
/// The official counter keeps incrementing past `n` (silently, and the backup grows without
/// bound); here it saturates at `n`: further `input` signals are logged with `{"n":<n>}` and
/// change nothing (no emission, no backup write), so the observable behaviour is the same.
/// A stored count above `n` (older backup, or `n` lowered in the UI) is clamped on load.
pub struct Counter {
    base: NodeBase,
    n: f64,
    counter: f64,
}

/// Registry constructor.
pub fn create_counter(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let n = js::to_number(base.prop("n"));
    Ok(Box::new(Counter { base: base.with_input_types(COUNT_INPUTS), n, counter: 0.0 }))
}

impl Node for Counter {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        load_counter(b, &mut self.counter);
        if self.counter > self.n {
            self.counter = self.n;
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("counter".into(), js::num(self.counter));
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("counter");
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal {
            return Ok(());
        }
        if port == "input" {
            if self.counter >= self.n {
                // Saturated: the official counter would be at n+1, n+2, ... and emit nothing.
                ctx.log_info(js::json_stringify(&json!({"n": js::num(self.counter)})));
                return Ok(());
            }
            self.counter += 1.0;
        } else if port == "zero" {
            self.counter = 0.0;
        }
        ctx.change_backup("counter", js::num(self.counter));
        ctx.log_info(js::json_stringify(&json!({"n": js::num(self.counter)})));
        if self.counter == self.n {
            ctx.emit(Val::bool(true), "");
            ctx.emit_signal();
        } else if self.counter == 0.0 {
            ctx.emit(Val::bool(false), "");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- modeSwitch

/// `modeSwitch.checkParams`: every `output0 … output<K-1>` must exist (K = output count).
pub fn check_mode_switch(t: &Value) -> Result<(), String> {
    check_type(t, "modeSwitch")?;
    need_input(t, "input", "No input")?;
    let k = t.get("outputs").map(|o| crate::primary::geek::node::js_entries(o).len()).unwrap_or(0);
    for r in 0..k {
        need_output(t, &format!("output{r}"), &format!("output{r} missing"))?;
    }
    Ok(())
}

/// Round-robin dispatcher: each signal goes to the next `output<i>`.
pub struct ModeSwitch {
    base: NodeBase,
    total: f64,
    current: f64,
}

/// Registry constructor.
pub fn create_mode_switch(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let total = base.outputs.len() as f64;
    Ok(Box::new(ModeSwitch { base: base.with_input_types(&[("input", PortKind::Signal)]), total, current: -1.0 }))
}

impl Node for ModeSwitch {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        if let Some(Value::Number(n)) = b.and_then(|b| b.get("currentMode")) {
            if let Some(v) = n.as_f64().filter(|v| *v < self.total) {
                self.current = v;
            }
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("currentMode".into(), js::num(self.current));
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("currentMode");
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port == "input" && is_signal {
            // JS `%` (truncated, NaN for K = 0), like official.
            self.current = (self.current + 1.0) % self.total;
            ctx.change_backup("currentMode", js::num(self.current));
            ctx.emit_signal_on(&format!("output{}", js::number_to_string(self.current)));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- register

/// `register.checkParams`.
pub fn check_register(t: &Value) -> Result<(), String> {
    check_type(t, "register")?;
    need_input(t, "setTrue", "No setTrue")?;
    need_input(t, "setFalse", "No setFalse")?;
    need_output(t, "output", "No output")
}

/// Set/reset latch (initially high-Z).
pub struct Register {
    base: NodeBase,
    reg: Tri,
}

/// Registry constructor.
pub fn create_register(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let base = base.with_input_types(&[("setTrue", PortKind::Signal), ("setFalse", PortKind::Signal)]);
    Ok(Box::new(Register { base, reg: Tri::HighZ }))
}

impl Node for Register {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        if let Some(Value::Bool(v)) = b.and_then(|b| b.get("register")) {
            self.reg = Tri::from_bool(*v);
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(v) = self.reg.as_bool() {
            m.insert("register".into(), Value::Bool(v));
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("register");
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port == "setTrue" && is_signal {
            if self.reg != Tri::True {
                self.reg = Tri::True;
                ctx.change_backup("register", Value::Bool(true));
                ctx.emit(Val::bool(true), "");
                ctx.emit_signal();
            }
        } else if port == "setFalse" && is_signal && self.reg != Tri::False {
            self.reg = Tri::False;
            ctx.change_backup("register", Value::Bool(false));
            ctx.emit(Val::bool(false), "");
        }
        Ok(())
    }
}
