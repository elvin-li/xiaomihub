//! onLoad and nop (spec §4.19 / §4.20).

use super::checks::need_output;
use crate::primary::geek::node::{check_type, Node, NodeBase, NodeCtx, NodeResult};
use serde_json::Value;

/// `onLoad.checkParams`.
pub fn check_on_load(t: &Value) -> Result<(), String> {
    check_type(t, "onLoad")?;
    need_output(t, "output", "No output")
}

/// Emits one signal while its graph is being constructed.
pub struct OnLoad {
    base: NodeBase,
}

/// Registry constructor.
pub fn create_on_load(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(OnLoad { base }))
}

impl Node for OnLoad {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        ctx.emit_signal();
        Ok(())
    }
}

/// `nop` has no `checkParams` of its own: only the common `NodeBase` checks apply.
pub fn check_nop(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// Registry constructor (UI comment / placeholder node, no behaviour).
pub fn create_nop(base: NodeBase) -> Result<Box<dyn Node>, String> {
    crate::primary::geek::node::PlainNode::boxed(base)
}
