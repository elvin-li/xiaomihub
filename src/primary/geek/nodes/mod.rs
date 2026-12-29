//! Node registry (`allNodes`, spec §4) and one module per node family.
//!
//! | file | types | status |
//! |---|---|---|
//! | `logic.rs` | signalOr, logicOr, logicAnd, logicNot, condition | implemented |
//! | `flow.rs` | onlyNTimes, counter, modeSwitch, register | implemented |
//! | `misc.rs` | onLoad, nop | implemented |
//! | `device.rs` | deviceInput, deviceOutput, deviceGet, deviceInputSetVar, deviceGetSetVar | stubs (validate only) |
//! | `time.rs` | alarmClock, timeRange, delay, loop, eventSequence, statusLast | stubs (validate only) |
//! | `var.rs` | varChange, varGet, varSetNumber, varSetString | stubs (validate only) |
//!
//! See `../EXTENDING.md` for how to implement a node.

#[cfg(test)]
mod behaviour;
pub mod device;
pub mod flow;
pub mod logic;
pub mod misc;
pub mod time;
pub mod var;

use super::node::{check_base, Node, NodeBase, PlainNode, NODE_VERSION};
use serde_json::Value;

/// One registered node type.
pub struct NodeSpec {
    /// Type name (`node.type`).
    pub name: &'static str,
    /// `NODE_VERSION` reported by `getNodeVersion`.
    pub version: u32,
    /// Subclass `checkParams` (runs after the common `NodeBase` checks).
    pub check: fn(&Value) -> Result<(), String>,
    /// Construct the node from a checked base.
    pub create: fn(NodeBase) -> Result<Box<dyn Node>, String>,
}

macro_rules! spec {
    ($name:literal, $check:path, $create:path) => {
        NodeSpec { name: $name, version: NODE_VERSION, check: $check, create: $create }
    };
}

/// All node types, in the official `allNodes` order (also `getNodeVersion.nodes` order).
pub static ALL_NODES: [NodeSpec; 26] = [
    spec!("deviceInput", device::check_device_input, device::create_device_input),
    spec!("deviceOutput", device::check_device_output, device::create_device_output),
    spec!("deviceGet", device::check_device_get, device::create_device_get),
    spec!("alarmClock", time::check_alarm_clock, time::create_alarm_clock),
    spec!("timeRange", time::check_time_range, time::create_time_range),
    spec!("delay", time::check_delay, time::create_delay),
    spec!("signalOr", logic::check_signal_or, logic::create_signal_or),
    spec!("logicOr", logic::check_logic_or, logic::create_logic_or),
    spec!("logicAnd", logic::check_logic_and, logic::create_logic_and),
    spec!("logicNot", logic::check_logic_not, logic::create_logic_not),
    spec!("condition", logic::check_condition, logic::create_condition),
    spec!("loop", time::check_loop, time::create_loop),
    spec!("onlyNTimes", flow::check_only_n_times, flow::create_only_n_times),
    spec!("counter", flow::check_counter, flow::create_counter),
    spec!("modeSwitch", flow::check_mode_switch, flow::create_mode_switch),
    spec!("register", flow::check_register, flow::create_register),
    spec!("eventSequence", time::check_event_sequence, time::create_event_sequence),
    spec!("statusLast", time::check_status_last, time::create_status_last),
    spec!("onLoad", misc::check_on_load, misc::create_on_load),
    spec!("nop", misc::check_nop, misc::create_nop),
    spec!("deviceInputSetVar", device::check_device_input_set_var, device::create_device_input_set_var),
    spec!("deviceGetSetVar", device::check_device_get_set_var, device::create_device_get_set_var),
    spec!("varChange", var::check_var_change, var::create_var_change),
    spec!("varGet", var::check_var_get, var::create_var_get),
    spec!("varSetNumber", var::check_var_set_number, var::create_var_set_number),
    spec!("varSetString", var::check_var_set_string, var::create_var_set_string),
];

/// Registered type by name.
pub fn find(name: &str) -> Option<&'static NodeSpec> {
    ALL_NODES.iter().find(|s| s.name == name)
}

/// Whether `name` is a registered type.
pub fn is_known(name: &str) -> bool {
    find(name).is_some()
}

/// Full `checkParams` of a node JSON: common checks, then the type's own checks.
pub fn check_node(t: &Value) -> Result<(), String> {
    check_base(t, &is_known)?;
    let ty = t.get("type").and_then(Value::as_str).unwrap_or_default();
    match find(ty) {
        Some(spec) => (spec.check)(t),
        None => Err(format!("Unsupported type: {ty}")),
    }
}

/// `Graph.createNode`: a registered type is checked and built; an unknown type (only
/// reachable when loading files from disk) becomes a behaviour-less node, like official.
pub fn create_node(t: &Value) -> Result<Box<dyn Node>, String> {
    let ty = t.get("type").and_then(Value::as_str).unwrap_or_default();
    match find(ty) {
        Some(spec) => {
            check_node(t)?;
            (spec.create)(NodeBase::from_json(t))
        }
        None => Ok(Box::new(PlainNode::new(NodeBase::from_json(t)))),
    }
}

/// Shared check helpers for node families.
pub mod checks {
    use super::super::js;
    use super::super::node::has_key;
    use serde_json::Value;

    /// `"<port>" in t.inputs`, else `Err(msg)`.
    pub fn need_input(t: &Value, port: &str, msg: &str) -> Result<(), String> {
        if has_key(t.get("inputs"), port) {
            Ok(())
        } else {
            Err(msg.into())
        }
    }

    /// `"<name>" in t.outputs`, else `Err(msg)`.
    pub fn need_output(t: &Value, name: &str, msg: &str) -> Result<(), String> {
        if has_key(t.get("outputs"), name) {
            Ok(())
        } else {
            Err(msg.into())
        }
    }

    /// `"<k>" in t.props`, else `Err(msg)`.
    pub fn need_prop(t: &Value, k: &str, msg: &str) -> Result<(), String> {
        if has_key(t.get("props"), k) {
            Ok(())
        } else {
            Err(msg.into())
        }
    }

    /// `Number.isInteger(t.props[k])`.
    pub fn prop_is_int(t: &Value, k: &str) -> bool {
        js::is_integer(t.get("props").and_then(|p| p.get(k)))
    }

    /// `input<N>` naming rule shared by signalOr / logicOr / logicAnd.
    pub fn input_n_name_ok(name: &str) -> bool {
        match name.strip_prefix("input") {
            Some(rest) => {
                let n = js::string_to_number(rest);
                n.is_finite() && n.fract() == 0.0
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registry_order_matches_official() {
        let names: Vec<&str> = ALL_NODES.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            [
                "deviceInput", "deviceOutput", "deviceGet", "alarmClock", "timeRange", "delay", "signalOr", "logicOr",
                "logicAnd", "logicNot", "condition", "loop", "onlyNTimes", "counter", "modeSwitch", "register",
                "eventSequence", "statusLast", "onLoad", "nop", "deviceInputSetVar", "deviceGetSetVar", "varChange",
                "varGet", "varSetNumber", "varSetString"
            ]
        );
        assert!(ALL_NODES.iter().all(|s| s.version == 1));
    }

    #[test]
    fn unknown_types_load_as_plain_nodes() {
        let n = create_node(&json!({"id":"x","type":"legacyThing","props":{},"inputs":{},"outputs":{},"cfg":{"version":1}}));
        assert!(n.is_ok());
        assert_eq!(
            check_node(&json!({"id":"x","type":"legacyThing","props":{},"inputs":{},"outputs":{},"cfg":{"version":1}})).err(),
            Some("Unsupported type: legacyThing".into())
        );
        assert!(checks::input_n_name_ok("input"));
        assert!(checks::input_n_name_ok("input12"));
        assert!(!checks::input_n_name_ok("input1.5"));
        assert!(!checks::input_n_name_ok("in1"));
    }
}
