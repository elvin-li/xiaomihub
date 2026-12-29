//! Device family stubs: deviceInput, deviceOutput, deviceGet, deviceInputSetVar, deviceGetSetVar (spec §4.1–§4.3, §4.21, §4.22).
//!
//! STUBS: they pass only the common `NodeBase` validation and do nothing at run time.
//! Replace one pair of functions at a time following `../EXTENDING.md`.

use crate::primary::geek::node::{Node, NodeBase, PlainNode};
use serde_json::Value;

/// `deviceInput.checkParams` (stub: common checks only).
pub fn check_device_input(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `deviceInput` constructor (stub: behaviour-less node).
pub fn create_device_input(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `deviceOutput.checkParams` (stub: common checks only).
pub fn check_device_output(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `deviceOutput` constructor (stub: behaviour-less node).
pub fn create_device_output(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `deviceGet.checkParams` (stub: common checks only).
pub fn check_device_get(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `deviceGet` constructor (stub: behaviour-less node).
pub fn create_device_get(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `deviceInputSetVar.checkParams` (stub: common checks only).
pub fn check_device_input_set_var(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `deviceInputSetVar` constructor (stub: behaviour-less node).
pub fn create_device_input_set_var(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `deviceGetSetVar.checkParams` (stub: common checks only).
pub fn check_device_get_set_var(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `deviceGetSetVar` constructor (stub: behaviour-less node).
pub fn create_device_get_set_var(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}
