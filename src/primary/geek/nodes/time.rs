//! Time family: alarmClock, timeRange, delay, loop, eventSequence, statusLast
//! (spec §4.4–§4.6, §4.12, §4.17, §4.18, §5.4).
//!
//! Wall-clock nodes (`alarmClock`, `timeRange`) arm one absolute alarm (`ctx.set_alarm`) and
//! re-arm it from the timer callback or from `on_time_change` (timezone/DST step, detected by
//! the engine every 10 s). Everything else uses relative timers and keeps no persistent state
//! except `timeRange.lastInRange`.
//!
//! Behaviour notes copied from official (spec §10):
//! * alarm timestamps are `now + (target second of day − now second of day [+ 1 day]) · 1000`,
//!   so they keep the sub-second part of "now" and are not DST aware;
//! * an `alarmClock` whose filter throws (`inHoliday` without a holiday table or year) stops
//!   firing for good: the exception skips the re-arm. Only a graph reload revives it;
//! * a `timeRange` with such a filter throws in `init`, so the whole graph fails to load;
//! * a `day` filter applies to the day of each boundary timestamp, so an overnight window
//!   (start > end) with a `day` filter only ends on a day that is itself in the filter;
//! * `statusLast` emits `false` on every non-`true` update and keeps its timer handle after
//!   expiry, so a held `true` fires once until a non-`true` update resets it.

use super::checks::{need_input, need_output, need_prop, prop_is_int};
use crate::primary::geek::clock::{local_civil, Clock, DAY_MS};
use crate::primary::geek::js;
use crate::primary::geek::node::{check_type, has_key, Node, NodeBase, NodeCtx, NodeError, NodeResult};
use crate::primary::geek::signal::{PortKind, Tri, Val};
use crate::primary::geek::sun;
use serde_json::{Map, Value};

/// The single timer slot every node of this family uses.
const TIMER: u32 = 0;

// ------------------------------------------------------------------ shared helpers

fn num(v: Option<&Value>) -> f64 {
    js::to_number(v)
}

fn is_num(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Number(_)))
}

fn out_of(v: Option<&Value>, lo: f64, hi: f64) -> bool {
    let n = num(v);
    n < lo || n > hi
}

/// `AlarmClock.getNextTimestamp`: the next local wall-clock occurrence of `target_sec`
/// (second of day) strictly after `now_ms`.
fn next_timestamp(target_sec: i64, now_ms: i64, clock: &dyn Clock) -> i64 {
    let now_sec = local_civil(clock, now_ms).sec_of_day;
    if target_sec <= now_sec {
        now_ms + 1000 * (target_sec - now_sec + 86_400)
    } else {
        now_ms + 1000 * (target_sec - now_sec)
    }
}

/// `props.filter`: every day, a weekday list (0 = Sunday), or the holiday calendar.
#[derive(Debug, Clone, PartialEq)]
enum Filter {
    All,
    Days(Vec<f64>),
    InHoliday(bool),
}

impl Filter {
    fn from_props(props: &Value) -> Filter {
        let Some(f) = props.get("filter") else { return Filter::All };
        if has_key(Some(f), "day") {
            let days = f.get("day").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_f64).collect());
            Filter::Days(days.unwrap_or_default())
        } else if has_key(Some(f), "inHoliday") {
            Filter::InHoliday(f.get("inHoliday") == Some(&Value::Bool(true)))
        } else {
            Filter::All
        }
    }

    /// `isDateInFilter(filter, new Date(ts))`; the holiday lookup can fail.
    fn matches(&self, ts_ms: i64, ctx: &NodeCtx) -> Result<bool, NodeError> {
        match self {
            Filter::All => Ok(true),
            Filter::Days(d) => Ok(d.contains(&f64::from(local_civil(ctx.clock(), ts_ms).weekday))),
            Filter::InHoliday(want) => Ok(ctx.is_in_holiday(ts_ms)? == *want),
        }
    }
}

/// Shared `filter` validation; the two node types use different messages.
struct FilterMsgs {
    day_not_array: &'static str,
    bad_day: fn(&Value) -> String,
    bad_holiday: &'static str,
}

fn check_filter(props: &Value, m: &FilterMsgs) -> Result<(), String> {
    let f = props.get("filter");
    if !js::is_object_like(f) {
        return Err("Invalid filter".into());
    }
    if has_key(f, "day") {
        if has_key(f, "inHoliday") {
            return Err("Double filter".into());
        }
        let Some(Value::Array(days)) = f.and_then(|f| f.get("day")) else {
            return Err(m.day_not_array.into());
        };
        for d in days {
            let ok = js::is_integer(Some(d)) && num(Some(d)) >= 0.0 && num(Some(d)) <= 6.0;
            if !ok {
                return Err((m.bad_day)(d));
            }
        }
    }
    if has_key(f, "inHoliday") {
        if has_key(f, "day") {
            return Err("Double filter".into());
        }
        if !matches!(f.and_then(|f| f.get("inHoliday")), Some(Value::Bool(_))) {
            return Err(m.bad_holiday.into());
        }
    }
    Ok(())
}

fn timer_ms(v: Option<&Value>) -> u64 {
    let n = num(v);
    if n.is_nan() || n < 0.0 {
        0
    } else {
        n as u64
    }
}

// ------------------------------------------------------------------ alarmClock

fn check_int_range(props: &Value, key: &str, hi: f64, invalid: &str, range: &str) -> Result<(), String> {
    if !js::is_integer(props.get(key)) {
        return Err(invalid.into());
    }
    if out_of(props.get(key), 0.0, hi) {
        return Err(range.into());
    }
    Ok(())
}

fn check_geo(props: &Value, key: &str, lim: f64, invalid: &str, range: &str) -> Result<(), String> {
    if !has_key(Some(props), key) || !is_num(props.get(key)) {
        return Err(invalid.into());
    }
    if out_of(props.get(key), -lim, lim) {
        return Err(range.into());
    }
    Ok(())
}

/// `alarmClock.checkParams`.
pub fn check_alarm_clock(t: &Value) -> Result<(), String> {
    check_type(t, "alarmClock")?;
    let props = &t["props"];
    let msgs = FilterMsgs {
        day_not_array: "Invalid filter.day",
        bad_day: |d| format!("Invalid day:{}", js::to_js_string(Some(d))),
        bad_holiday: "Invliad filter.inHoliday",
    };
    match props.get("type").and_then(Value::as_str) {
        None => return Err("Invalid props.type".into()),
        Some("periodicAlarm") => {
            check_int_range(props, "hour", 23.0, "Invalid hour", "Hour out of range")?;
            check_int_range(props, "minute", 59.0, "Invalid minute", "Minute out of range")?;
            check_int_range(props, "second", 59.0, "Invalid second", "Second out of range")?;
            check_filter(props, &msgs)?;
        }
        Some("sunset") => {
            check_geo(props, "latitude", 90.0, "Invalid latitude", "Latitude out of range")?;
            check_geo(props, "longitude", 180.0, "Invalid longitude", "Longitude out of range")?;
            if !matches!(props.get("isSunset"), Some(Value::Bool(_))) {
                return Err("Invalid isSunset".into());
            }
            if !js::is_integer(props.get("offset")) {
                return Err("Invalid offset".into());
            }
            check_filter(props, &msgs)?;
        }
        Some(_) => return Err("Invalid props.type".into()),
    }
    need_output(t, "output", "No output")
}

#[derive(Debug, Clone, Copy)]
enum AlarmKind {
    Periodic { sec_of_day: i64 },
    Sun { lat: f64, lon: f64, sunset: bool, offset_min: f64 },
}

/// Time-of-day / sunrise / sunset trigger.
pub struct AlarmClock {
    base: NodeBase,
    kind: AlarmKind,
    filter: Filter,
}

/// `alarmClock` constructor.
pub fn create_alarm_clock(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let p = &base.props;
    let kind = if p.get("type").and_then(Value::as_str) == Some("periodicAlarm") {
        let sec = 3600.0 * num(p.get("hour")) + 60.0 * num(p.get("minute")) + num(p.get("second"));
        AlarmKind::Periodic { sec_of_day: sec as i64 }
    } else {
        AlarmKind::Sun {
            lat: num(p.get("latitude")),
            lon: num(p.get("longitude")),
            sunset: p.get("isSunset") == Some(&Value::Bool(true)),
            offset_min: num(p.get("offset")),
        }
    };
    let filter = Filter::from_props(p);
    Ok(Box::new(AlarmClock { base, kind, filter }))
}

impl AlarmClock {
    /// `setTimer`: clear the pending alarm and arm the next occurrence. An error (no sun
    /// event within a year) leaves the node without an alarm.
    fn set_timer(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        ctx.cancel_timer(TIMER);
        let now = ctx.now_ms();
        let at = match self.kind {
            AlarmKind::Periodic { sec_of_day } => next_timestamp(sec_of_day, now, ctx.clock()),
            AlarmKind::Sun { lat, lon, sunset, offset_min } => {
                let off = 60_000.0 * offset_min;
                let ev = if sunset { sun::next_sunset(now, lat, lon, -off) } else { sun::next_sunrise(now, lat, lon, -off) };
                (ev? as f64 + off) as i64
            }
        };
        ctx.set_alarm(TIMER, at);
        Ok(())
    }
}

impl Node for AlarmClock {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        self.set_timer(ctx)
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        // Official quirk: a throwing filter escapes before the re-arm, the node never fires again.
        if self.filter.matches(ctx.now_ms(), ctx)? {
            ctx.emit_signal();
        }
        self.set_timer(ctx)
    }
    fn on_time_change(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        self.set_timer(ctx)
    }
}

// ------------------------------------------------------------------ timeRange

/// Window bound `props.<key>`; `range_head` is the official spelling in the range message
/// (`Start` for the start bound, `end` for the end bound).
fn check_hms(t: &Value, key: &str, range_head: &str) -> Result<(), String> {
    let o = t["props"].get(key);
    if !js::is_object_like(o) {
        return Err(format!("Invalid {key}"));
    }
    for (field, hi) in [("hour", 23.0), ("minute", 59.0), ("second", 59.0)] {
        let v = o.and_then(|o| o.get(field));
        if !js::is_integer(v) {
            return Err(format!("Invalid {key}.{field}"));
        }
        if out_of(v, 0.0, hi) {
            return Err(format!("{range_head}.{field} out of range"));
        }
    }
    Ok(())
}

/// `timeRange.checkParams`.
pub fn check_time_range(t: &Value) -> Result<(), String> {
    check_type(t, "timeRange")?;
    check_hms(t, "start", "Start")?;
    check_hms(t, "end", "end")?;
    let msgs = FilterMsgs {
        day_not_array: "Invalid day filter",
        bad_day: |_| "Invalid day filter".into(),
        bad_holiday: "Invalid holiday filter",
    };
    check_filter(&t["props"], &msgs)?;
    need_output(t, "output", "No output")
}

/// Level node: `true` while the local time is inside the window (and the filter matches).
pub struct TimeRange {
    base: NodeBase,
    start: i64,
    end: i64,
    filter: Filter,
    last_in_range: Option<bool>,
    /// The pending alarm is the window start (`onEdge(true)`), else the end.
    next_is_start: bool,
}

fn hms(p: &Value, key: &str) -> i64 {
    let o = p.get(key);
    let f = |k: &str| num(o.and_then(|o| o.get(k)));
    (3600.0 * f("hour") + 60.0 * f("minute") + f("second")) as i64
}

/// `timeRange` constructor.
pub fn create_time_range(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let (start, end) = (hms(&base.props, "start"), hms(&base.props, "end"));
    let filter = Filter::from_props(&base.props);
    Ok(Box::new(TimeRange { base, start, end, filter, last_in_range: None, next_is_start: false }))
}

impl TimeRange {
    fn always_in_range(&self) -> bool {
        match &self.filter {
            Filter::InHoliday(_) => return false,
            Filter::Days(d) => {
                if (0..7).any(|n| !d.contains(&f64::from(n))) {
                    return false;
                }
            }
            Filter::All => {}
        }
        self.start == self.end
    }

    /// First start (`is_start`) or end boundary within 100 days after `t`.
    fn find_next(&self, t: i64, is_start: bool, ctx: &NodeCtx) -> Result<i64, NodeError> {
        let (target, step) = if is_start { (self.start, -DAY_MS) } else { (self.end, DAY_MS) };
        for k in 0..100 {
            let at = next_timestamp(target, t + DAY_MS * k, ctx.clock());
            if self.filter.matches(at, ctx)? && (self.start != self.end || !self.filter.matches(at + step, ctx)?) {
                return Ok(at);
            }
        }
        Err(NodeError::from(if is_start { "Can not find the next start" } else { "Can not find the next end" }))
    }

    fn is_in_range(&self, t: i64, ctx: &NodeCtx) -> Result<bool, NodeError> {
        Ok(self.find_next(t, true, ctx)? > self.find_next(t, false, ctx)?)
    }

    /// `onEdge(in, at)`: emit on a change, remember the level, arm the next boundary.
    fn on_edge(&mut self, is_in: bool, at: Option<i64>, ctx: &mut NodeCtx) -> NodeResult {
        let at = at.unwrap_or_else(|| ctx.now_ms());
        if is_in {
            if self.last_in_range != Some(true) {
                ctx.emit_level(Tri::True);
            }
        } else if self.last_in_range == Some(true) {
            ctx.emit(Val::bool(false), "");
        }
        self.last_in_range = Some(is_in);
        ctx.change_backup("lastInRange", Value::Bool(is_in));
        ctx.cancel_timer(TIMER);
        let next = self.find_next(at, !is_in, ctx)?;
        self.next_is_start = !is_in;
        ctx.set_alarm(TIMER, next);
        Ok(())
    }
}

impl Node for TimeRange {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn load_backup(&mut self, b: Option<&Map<String, Value>>) {
        if let Some(Value::Bool(v)) = b.and_then(|b| b.get("lastInRange")) {
            self.last_in_range = Some(*v);
        }
    }
    fn generate_backup(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(v) = self.last_in_range {
            m.insert("lastInRange".into(), Value::Bool(v));
        }
        m
    }
    fn clear_backup(&mut self, ctx: &mut NodeCtx) {
        ctx.delete_backup("lastInRange");
    }
    fn init(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        let now = ctx.now_ms();
        if self.always_in_range() {
            // No alarms and no backup write: the level is simply `true` after every load.
            self.last_in_range = Some(true);
            ctx.emit_level(Tri::True);
            return Ok(());
        }
        let is_in = self.is_in_range(now, ctx)?;
        if self.last_in_range.is_none() {
            // Forces an emission on first load.
            self.last_in_range = Some(!is_in);
        }
        self.on_edge(is_in, Some(now), ctx)
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        let to_in = self.next_is_start;
        self.on_edge(to_in, None, ctx)
    }
    fn on_time_change(&mut self, ctx: &mut NodeCtx) -> NodeResult {
        let now = ctx.now_ms();
        let is_in = self.is_in_range(now, ctx)?;
        self.on_edge(is_in, Some(now), ctx)
    }
}

// ------------------------------------------------------------------ delay

/// `delay.checkParams` (no `Wrong type` check in official).
pub fn check_delay(t: &Value) -> Result<(), String> {
    if !prop_is_int(t, "timeout") {
        return Err("Invalid timeout".into());
    }
    need_input(t, "input", "No input")?;
    need_output(t, "output", "No output")
}

/// Retriggerable one-shot: only the last signal fires.
pub struct Delay {
    base: NodeBase,
}

/// `delay` constructor.
pub fn create_delay(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(Delay { base: base.with_input_types(&[("input", PortKind::Signal)]) }))
}

impl Node for Delay {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port == "input" && is_signal {
            ctx.cancel_timer(TIMER);
            ctx.set_timeout(TIMER, timer_ms(self.base.prop("timeout")));
        }
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        ctx.emit_signal();
        Ok(())
    }
}

// ------------------------------------------------------------------ loop

/// `loop.checkParams`.
pub fn check_loop(t: &Value) -> Result<(), String> {
    check_type(t, "loop")?;
    if !prop_is_int(t, "interval") {
        return Err("Invalid interval".into());
    }
    need_input(t, "start", "No start")?;
    need_input(t, "stop", "No stop")?;
    need_output(t, "output", "No output")
}

/// Periodic pulse generator: `start` emits at once, then every `interval` ms until `stop`.
pub struct Loop {
    base: NodeBase,
    running: bool,
}

/// `loop` constructor.
pub fn create_loop(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let base = base.with_input_types(&[("start", PortKind::Signal), ("stop", PortKind::Signal)]);
    Ok(Box::new(Loop { base, running: false }))
}

impl Loop {
    /// `Loop()`: schedule the next round, then emit.
    fn round(&mut self, ctx: &mut NodeCtx) {
        self.running = true;
        ctx.set_timeout(TIMER, timer_ms(self.base.prop("interval")));
        ctx.emit_signal();
    }
}

impl Node for Loop {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal {
            return Ok(());
        }
        if port == "start" {
            if !self.running {
                self.round(ctx);
            }
        } else if port == "stop" {
            ctx.cancel_timer(TIMER);
            self.running = false;
        }
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        self.round(ctx);
        Ok(())
    }
}

// ------------------------------------------------------------------ eventSequence

fn check_positive_timeout(t: &Value) -> Result<(), String> {
    need_prop(t, "timeout", "No timeout")?;
    if !prop_is_int(t, "timeout") || num(t["props"].get("timeout")) <= 0.0 {
        return Err("Invalid timeout".into());
    }
    Ok(())
}

/// `eventSequence.checkParams`.
pub fn check_event_sequence(t: &Value) -> Result<(), String> {
    check_type(t, "eventSequence")?;
    need_input(t, "input1", "No input1")?;
    need_input(t, "input2", "No input2")?;
    check_positive_timeout(t)?;
    need_output(t, "output", "No output")
}

/// `input1` then `input2` within `timeout` ms emits one pulse.
pub struct EventSequence {
    base: NodeBase,
    armed: bool,
}

/// `eventSequence` constructor.
pub fn create_event_sequence(base: NodeBase) -> Result<Box<dyn Node>, String> {
    let base = base.with_input_types(&[("input1", PortKind::Signal), ("input2", PortKind::Signal)]);
    Ok(Box::new(EventSequence { base, armed: false }))
}

impl Node for EventSequence {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if !is_signal {
            return Ok(());
        }
        if port == "input1" {
            ctx.cancel_timer(TIMER);
            ctx.set_timeout(TIMER, timer_ms(self.base.prop("timeout")));
            self.armed = true;
        } else if port == "input2" && self.armed {
            ctx.cancel_timer(TIMER);
            self.armed = false;
            ctx.emit_signal();
        }
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, _ctx: &mut NodeCtx) -> NodeResult {
        self.armed = false;
        Ok(())
    }
}

// ------------------------------------------------------------------ statusLast

/// `statusLast.checkParams`.
pub fn check_status_last(t: &Value) -> Result<(), String> {
    check_type(t, "statusLast")?;
    need_input(t, "input", "No input")?;
    need_output(t, "output", "No output")?;
    check_positive_timeout(t)
}

/// Emits `true` once the input has stayed `true` for `timeout` ms.
pub struct StatusLast {
    base: NodeBase,
    /// Official `timer !== undefined`: set when a hold starts, cleared only by a non-`true`
    /// update (expiry does not clear it).
    holding: bool,
}

/// `statusLast` constructor.
pub fn create_status_last(base: NodeBase) -> Result<Box<dyn Node>, String> {
    Ok(Box::new(StatusLast { base: base.with_input_types(&[("input", PortKind::TriState)]), holding: false }))
}

impl Node for StatusLast {
    fn base(&self) -> &NodeBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut NodeBase {
        &mut self.base
    }
    fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
        if port != "input" || is_signal {
            return Ok(());
        }
        if self.base.input_tri("input") == Tri::True {
            if !self.holding {
                self.holding = true;
                ctx.set_timeout(TIMER, timer_ms(self.base.prop("timeout")));
            }
        } else {
            ctx.cancel_timer(TIMER);
            self.holding = false;
            // Official quirk: always emitted, even when the output already was false.
            ctx.emit(Val::bool(false), "");
        }
        Ok(())
    }
    fn on_timer(&mut self, _key: u32, ctx: &mut NodeCtx) -> NodeResult {
        ctx.emit_level(Tri::True);
        Ok(())
    }
}

#[cfg(test)]
#[path = "time_tests.rs"]
mod tests;
