//! Time family stubs: alarmClock, timeRange, delay, loop, eventSequence, statusLast (spec §4.4–§4.6, §4.12, §4.17, §4.18).
//!
//! STUBS: they pass only the common `NodeBase` validation and do nothing at run time.
//! Replace one pair of functions at a time following `../EXTENDING.md`.

use crate::primary::geek::node::{Node, NodeBase, PlainNode};
use serde_json::Value;

/// `alarmClock.checkParams` (stub: common checks only).
pub fn check_alarm_clock(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `alarmClock` constructor (stub: behaviour-less node).
pub fn create_alarm_clock(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `timeRange.checkParams` (stub: common checks only).
pub fn check_time_range(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `timeRange` constructor (stub: behaviour-less node).
pub fn create_time_range(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `delay.checkParams` (stub: common checks only).
pub fn check_delay(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `delay` constructor (stub: behaviour-less node).
pub fn create_delay(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `loop.checkParams` (stub: common checks only).
pub fn check_loop(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `loop` constructor (stub: behaviour-less node).
pub fn create_loop(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `eventSequence.checkParams` (stub: common checks only).
pub fn check_event_sequence(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `eventSequence` constructor (stub: behaviour-less node).
pub fn create_event_sequence(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}

/// `statusLast.checkParams` (stub: common checks only).
pub fn check_status_last(_t: &Value) -> Result<(), String> {
    Ok(())
}

/// `statusLast` constructor (stub: behaviour-less node).
pub fn create_status_last(base: NodeBase) -> Result<Box<dyn Node>, String> {
    PlainNode::boxed(base)
}
