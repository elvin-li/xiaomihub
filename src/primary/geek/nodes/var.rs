//! Variable family stubs: varChange, varGet, varSetNumber, varSetString (spec §4.23–§4.26).
//!
//! STUBS: they pass only the common `NodeBase` validation and do nothing at run time.
//! Replace one pair of functions at a time following `../EXTENDING.md`.

use crate::primary::geek::node::{Node, NodeBase, PlainNode};
use serde_json::Value;

/// `varChange.checkParams` (stub: common checks only).
pub fn check_var_change(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `varChange` constructor (stub: behaviour-less node).
pub fn create_var_change(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `varGet.checkParams` (stub: common checks only).
pub fn check_var_get(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `varGet` constructor (stub: behaviour-less node).
pub fn create_var_get(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `varSetNumber.checkParams` (stub: common checks only).
pub fn check_var_set_number(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `varSetNumber` constructor (stub: behaviour-less node).
pub fn create_var_set_number(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `varSetString.checkParams` (stub: common checks only).
pub fn check_var_set_string(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `varSetString` constructor (stub: behaviour-less node).
pub fn create_var_set_string(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}
