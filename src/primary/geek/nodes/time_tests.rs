//! Tests of the time family (spec §4.4–§4.6, §4.12, §4.17, §4.18; the fixed official quirks of
//! §10: 6 holiday table, 8 statusLast, 10 timer persistence, plus `loop` interval > 0).
//!
//! The harness clock starts at 2026-01-01 00:00 UTC+8, a Thursday. `sig` sinks log signal
//! links, `lvl` sinks log level links; every node under test feeds both.

use super::super::check_node;
use crate::primary::geek::clock::Clock;
use crate::primary::geek::harness::{node, Harness, T0_MS, UTC8_MS};
use crate::primary::geek::hotkv::TABLE_DEFAULT;
use crate::primary::geek::signal::Val;
use serde_json::{json, Value};

const MIN: u64 = 60_000;
const H: u64 = 3_600_000;
const DAY: u64 = 86_400_000;

fn sig() -> Value {
    node("k", "signalOr", json!({}), json!({"input1": null}), json!({"output": []}))
}

fn lvl() -> Value {
    node("l", "logicOr", json!({}), json!({"input1": null}), json!({"output": []}))
}

fn out() -> Value {
    json!({"output": ["k.input1", "l.input1"]})
}

fn pulse(id: &str) -> String {
    format!("|l|g|{id}.output|k.input1|null")
}

fn level(id: &str, v: bool) -> String {
    format!("|l|g|{id}.output|l.input1|{v}")
}

fn rule_on() -> String {
    r#"|r|g|{"enable":true}"#.to_string()
}

fn alarm(id: &str, props: Value) -> Value {
    node(id, "alarmClock", props, json!({}), out())
}

fn periodic(h: u32, m: u32, s: u32, filter: Value) -> Value {
    json!({"type": "periodicAlarm", "hour": h, "minute": m, "second": s, "filter": filter})
}

fn range(id: &str, start: (u32, u32, u32), end: (u32, u32, u32), filter: Value) -> Value {
    let hms = |t: (u32, u32, u32)| json!({"hour": t.0, "minute": t.1, "second": t.2});
    node(id, "timeRange", json!({"start": hms(start), "end": hms(end), "filter": filter}), json!({}), out())
}

fn start(h: &mut Harness, mut nodes: Vec<Value>) -> Result<(), String> {
    nodes.push(sig());
    nodes.push(lvl());
    h.add_graph("g", nodes)
}

/// Like [`start`] but through `setGraph`, so the graph is on disk for `restart()`.
fn start_persisted(h: &mut Harness, mut nodes: Vec<Value>) {
    nodes.push(sig());
    nodes.push(lvl());
    let id = "g";
    h.engine.api_set_graph(&json!({"id": id, "cfg": {"id": id, "enable": true, "uiType": "t"}, "nodes": nodes})).unwrap();
    h.settle();
}

fn put_holiday(h: &Harness) {
    let dir = h.dir.join("autoLocal/holiday");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("settings.jsonz"), include_bytes!("../testdata/holiday_settings.jsonz")).unwrap();
}

fn at_day(n: u64) -> Harness {
    Harness::at(T0_MS + (n * DAY) as i64, UTC8_MS)
}

fn backup(h: &mut Harness) -> std::collections::BTreeMap<String, String> {
    h.engine.flush_backups();
    h.kv.table(TABLE_DEFAULT)
}

// ------------------------------------------------------------------ validation

fn err(t: Value) -> String {
    check_node(&t).unwrap_err()
}

#[test]
fn alarm_clock_validation_messages() {
    let ok = |p: Value| alarm("a", p);
    assert_eq!(check_node(&ok(periodic(7, 0, 0, json!({})))), Ok(()));
    let mut wrong = ok(periodic(7, 0, 0, json!({})));
    wrong["type"] = json!("nop");
    assert_eq!(super::check_alarm_clock(&wrong), Err("Wrong type".into()));
    assert_eq!(err(ok(json!({}))), "Invalid props.type");
    assert_eq!(err(ok(json!({"type": 3}))), "Invalid props.type");
    assert_eq!(err(ok(json!({"type": "weekly"}))), "Invalid props.type");
    let p = |k: &str, v: Value| {
        let mut p = periodic(7, 0, 0, json!({}));
        p[k] = v;
        err(ok(p))
    };
    assert_eq!(p("hour", json!(1.5)), "Invalid hour");
    assert_eq!(p("hour", json!("7")), "Invalid hour");
    assert_eq!(p("hour", json!(24)), "Hour out of range");
    assert_eq!(p("hour", json!(-1)), "Hour out of range");
    assert_eq!(p("minute", json!(null)), "Invalid minute");
    assert_eq!(p("minute", json!(60)), "Minute out of range");
    assert_eq!(p("second", json!(0.5)), "Invalid second");
    assert_eq!(p("second", json!(60)), "Second out of range");
    assert_eq!(p("filter", json!(null)), "Invalid filter");
    assert_eq!(p("filter", json!(5)), "Invalid filter");
    assert_eq!(p("filter", json!({"day": [1], "inHoliday": true})), "Double filter");
    assert_eq!(p("filter", json!({"inHoliday": true, "day": []})), "Double filter");
    assert_eq!(p("filter", json!({"day": 3})), "Invalid filter.day");
    assert_eq!(p("filter", json!({"day": [1, 7]})), "Invalid day:7");
    assert_eq!(p("filter", json!({"day": [-1]})), "Invalid day:-1");
    assert_eq!(p("filter", json!({"day": ["a"]})), "Invalid day:a");
    assert_eq!(p("filter", json!({"day": [2.5]})), "Invalid day:2.5");
    assert_eq!(p("filter", json!({"inHoliday": 1})), "Invliad filter.inHoliday");
    assert_eq!(check_node(&ok(periodic(0, 0, 0, json!({"day": [0, 6]})))), Ok(()));
    assert_eq!(check_node(&ok(periodic(0, 0, 0, json!({"day": []})))), Ok(()));
    let mut no_out = ok(periodic(7, 0, 0, json!({})));
    no_out["outputs"] = json!({});
    assert_eq!(err(no_out), "No output");

    let sun = |k: &str, v: Value| {
        let mut p = json!({"type": "sunset", "latitude": 39.9, "longitude": 116.4, "isSunset": true, "offset": -30, "filter": {}});
        if k != "-" {
            p[k] = v;
        }
        check_node(&ok(p))
    };
    assert_eq!(sun("-", json!(null)), Ok(()));
    assert_eq!(sun("latitude", json!("39")), Err("Invalid latitude".into()));
    assert_eq!(sun("latitude", json!(91)), Err("Latitude out of range".into()));
    assert_eq!(sun("latitude", json!(-90.5)), Err("Latitude out of range".into()));
    assert_eq!(sun("longitude", json!(null)), Err("Invalid longitude".into()));
    assert_eq!(sun("longitude", json!(180.1)), Err("Longitude out of range".into()));
    assert_eq!(sun("isSunset", json!(1)), Err("Invalid isSunset".into()));
    assert_eq!(sun("offset", json!(1.5)), Err("Invalid offset".into()));
    assert_eq!(sun("filter", json!([])), Ok(()), "arrays are objects in JS");
    assert_eq!(sun("filter", json!(null)), Err("Invalid filter".into()));
    assert_eq!(sun("filter", json!({"day": [1], "inHoliday": false})), Err("Double filter".into()));
    // Missing latitude key is `Invalid latitude`, hour/minute are not looked at for sunset.
    let mut missing = ok(json!({"type": "sunset", "longitude": 1, "isSunset": true, "offset": 0, "filter": {}}));
    assert_eq!(err(missing.clone()), "Invalid latitude");
    missing["props"]["latitude"] = json!(0);
    assert_eq!(check_node(&missing), Ok(()));
}

#[test]
fn time_range_validation_messages() {
    let ok = range("t", (8, 0, 0), (18, 0, 0), json!({}));
    assert_eq!(check_node(&ok), Ok(()));
    let mut wrong = ok.clone();
    wrong["type"] = json!("nop");
    assert_eq!(super::check_time_range(&wrong), Err("Wrong type".into()));
    let with = |path: &[&str], v: Value| {
        let mut t = ok.clone();
        let mut cur = &mut t["props"];
        for k in &path[..path.len() - 1] {
            cur = &mut cur[*k];
        }
        cur[path[path.len() - 1]] = v;
        err(t)
    };
    assert_eq!(with(&["start"], json!(null)), "Invalid start");
    assert_eq!(with(&["start"], json!("x")), "Invalid start");
    assert_eq!(with(&["start", "hour"], json!(1.5)), "Invalid start.hour");
    assert_eq!(with(&["start", "hour"], json!(24)), "Start.hour out of range");
    assert_eq!(with(&["start", "minute"], json!("5")), "Invalid start.minute");
    assert_eq!(with(&["start", "minute"], json!(60)), "Start.minute out of range");
    assert_eq!(with(&["start", "second"], json!(null)), "Invalid start.second");
    assert_eq!(with(&["start", "second"], json!(-1)), "Start.second out of range");
    assert_eq!(with(&["end"], json!(null)), "Invalid end");
    assert_eq!(with(&["end", "hour"], json!(1.5)), "Invalid end.hour");
    assert_eq!(with(&["end", "hour"], json!(24)), "end.hour out of range");
    assert_eq!(with(&["end", "minute"], json!(null)), "Invalid end.minute");
    assert_eq!(with(&["end", "minute"], json!(99)), "end.minute out of range");
    assert_eq!(with(&["end", "second"], json!(null)), "Invalid end.second");
    assert_eq!(with(&["end", "second"], json!(60)), "end.second out of range");
    assert_eq!(with(&["filter"], json!(null)), "Invalid filter");
    assert_eq!(with(&["filter"], json!({"day": [1], "inHoliday": true})), "Double filter");
    assert_eq!(with(&["filter"], json!({"day": "x"})), "Invalid day filter");
    assert_eq!(with(&["filter"], json!({"day": [7]})), "Invalid day filter");
    assert_eq!(with(&["filter"], json!({"day": [1.5]})), "Invalid day filter");
    assert_eq!(with(&["filter"], json!({"inHoliday": "yes"})), "Invalid holiday filter");
    let mut no_out = ok;
    no_out["outputs"] = json!({});
    assert_eq!(err(no_out), "No output");
}

#[test]
fn simple_time_node_validation_messages() {
    let mk = |ty: &str, props: Value, inputs: Value, outputs: Value| node("n", ty, props, inputs, outputs);
    // delay: no `Wrong type` check, so a different type with delay props still goes through.
    assert_eq!(check_node(&mk("delay", json!({"timeout": 5}), json!({"input": null}), json!({"output": []}))), Ok(()));
    assert_eq!(super::check_delay(&mk("nop", json!({"timeout": 5}), json!({"input": null}), json!({"output": []}))), Ok(()));
    assert_eq!(err(mk("delay", json!({"timeout": "5"}), json!({"input": null}), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(mk("delay", json!({"timeout": 1.5}), json!({"input": null}), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(mk("delay", json!({"timeout": 5}), json!({}), json!({"output": []}))), "No input");
    assert_eq!(err(mk("delay", json!({"timeout": 5}), json!({"input": null}), json!({}))), "No output");

    let lp = |p: Value, i: Value, o: Value| mk("loop", p, i, o);
    let ins = json!({"start": null, "stop": null});
    assert_eq!(check_node(&lp(json!({"interval": 10}), ins.clone(), json!({"output": []}))), Ok(()));
    assert_eq!(super::check_loop(&mk("nop", json!({}), json!({}), json!({}))), Err("Wrong type".into()));
    assert_eq!(err(lp(json!({"interval": 1.5}), ins.clone(), json!({"output": []}))), "Invalid interval");
    // Official accepts 0 and negative intervals (a zero interval spins the engine).
    assert_eq!(err(lp(json!({"interval": 0}), ins.clone(), json!({"output": []}))), "Invalid interval");
    assert_eq!(err(lp(json!({"interval": -1000}), ins.clone(), json!({"output": []}))), "Invalid interval");
    assert_eq!(err(lp(json!({}), ins.clone(), json!({"output": []}))), "Invalid interval");
    assert_eq!(err(lp(json!({"interval": 1}), json!({"stop": null}), json!({"output": []}))), "No start");
    assert_eq!(err(lp(json!({"interval": 1}), json!({"start": null}), json!({"output": []}))), "No stop");
    assert_eq!(err(lp(json!({"interval": 1}), ins, json!({}))), "No output");

    let es = |p: Value, i: Value, o: Value| mk("eventSequence", p, i, o);
    let ins = json!({"input1": null, "input2": null});
    assert_eq!(check_node(&es(json!({"timeout": 1}), ins.clone(), json!({"output": []}))), Ok(()));
    assert_eq!(super::check_event_sequence(&mk("nop", json!({}), json!({}), json!({}))), Err("Wrong type".into()));
    assert_eq!(err(es(json!({"timeout": 1}), json!({"input2": null}), json!({"output": []}))), "No input1");
    assert_eq!(err(es(json!({"timeout": 1}), json!({"input1": null}), json!({"output": []}))), "No input2");
    assert_eq!(err(es(json!({}), ins.clone(), json!({"output": []}))), "No timeout");
    assert_eq!(err(es(json!({"timeout": 0}), ins.clone(), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(es(json!({"timeout": -5}), ins.clone(), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(es(json!({"timeout": 1.5}), ins.clone(), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(es(json!({"timeout": 1}), ins, json!({}))), "No output");

    let sl = |p: Value, i: Value, o: Value| mk("statusLast", p, i, o);
    assert_eq!(check_node(&sl(json!({"timeout": 1}), json!({"input": null}), json!({"output": []}))), Ok(()));
    assert_eq!(super::check_status_last(&mk("nop", json!({}), json!({}), json!({}))), Err("Wrong type".into()));
    assert_eq!(err(sl(json!({"timeout": 1}), json!({}), json!({"output": []}))), "No input");
    assert_eq!(err(sl(json!({"timeout": 1}), json!({"input": null}), json!({}))), "No output");
    assert_eq!(err(sl(json!({}), json!({"input": null}), json!({"output": []}))), "No timeout");
    assert_eq!(err(sl(json!({"timeout": 0}), json!({"input": null}), json!({"output": []}))), "Invalid timeout");
    assert_eq!(err(sl(json!({"timeout": "9"}), json!({"input": null}), json!({"output": []}))), "Invalid timeout");
}

// ------------------------------------------------------------------ alarmClock

#[test]
fn periodic_alarm_fires_daily_at_the_wall_clock_time() {
    let mut h = Harness::new();
    start(&mut h, vec![alarm("a", periodic(8, 30, 0, json!({})))]).unwrap();
    h.expect_log(&[&rule_on()]);
    assert_eq!(h.engine.timer_count(), 1);
    h.advance(8 * H + 30 * MIN - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("a")]);
    // Re-armed for the next day, one pulse per day.
    h.advance(DAY - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("a")]);
    h.advance(3 * DAY);
    assert_eq!(h.log_lines().len(), 3);
    assert_eq!(h.engine.timer_count(), 1);
}

#[test]
fn alarm_at_exactly_the_target_second_waits_for_tomorrow() {
    let mut h = Harness::at(T0_MS + (8 * H) as i64, UTC8_MS);
    start(&mut h, vec![alarm("a", periodic(8, 0, 0, json!({})))]).unwrap();
    h.take_log();
    h.advance(DAY - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("a")]);
}

#[test]
fn alarm_keeps_the_subsecond_part_of_now() {
    // Official: `now + (target - nowSeconds) * 1000`, so a start at 00:00:00.500 fires at 08:30:00.500.
    let mut h = Harness::at(T0_MS + 500, UTC8_MS);
    start(&mut h, vec![alarm("a", periodic(8, 30, 0, json!({})))]).unwrap();
    h.take_log();
    h.advance(8 * H + 30 * MIN - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("a")]);
    assert_eq!((h.clock.now_ms() - T0_MS) as u64 % 1000, 500);
}

#[test]
fn alarm_day_filter_uses_get_day_with_sunday_zero() {
    // 2026-01-04 is a Sunday. day [0] fires on Sunday; day [1] waits for Monday.
    let mut h = at_day(3);
    start(
        &mut h,
        vec![alarm("sun", periodic(8, 0, 0, json!({"day": [0]}))), alarm("mon", periodic(8, 0, 0, json!({"day": [1]})))],
    )
    .unwrap();
    h.take_log();
    h.advance(8 * H);
    let got = h.log_lines();
    assert_eq!(got, vec![pulse("sun")]);
    h.advance(DAY);
    assert_eq!(h.log_lines(), vec![pulse("mon")], "Monday: only the Monday filter matches");
    h.advance(DAY);
    assert!(h.log_lines().is_empty(), "Tuesday: nobody");
    assert_eq!(h.engine.timer_count(), 2, "alarms re-arm even on filtered days");
    // Saturday = 6.
    let mut h = at_day(1);
    start(&mut h, vec![alarm("sat", periodic(8, 0, 0, json!({"day": [6]})))]).unwrap();
    h.take_log();
    h.advance(8 * H); // Friday 08:00
    assert!(h.log_lines().is_empty());
    h.advance(DAY); // Saturday 08:00
    assert_eq!(h.log_lines(), vec![pulse("sat")]);
}

#[test]
fn alarm_in_holiday_filter_follows_the_holiday_table() {
    // Real 2026 table: 01-01..01-03 holidays, 01-04 (Sunday) a make-up workday, 01-05..01-09
    // ordinary weekdays, 01-10 / 01-11 plain weekend.
    let mut h = Harness::new();
    put_holiday(&h);
    start(
        &mut h,
        vec![alarm("off", periodic(8, 0, 0, json!({"inHoliday": true}))), alarm("on", periodic(8, 0, 0, json!({"inHoliday": false})))],
    )
    .unwrap();
    h.take_log();
    let mut seen = Vec::new();
    h.advance(8 * H);
    seen.push(h.log_lines());
    for _ in 1..11 {
        h.advance(DAY);
        seen.push(h.log_lines());
    }
    let off = vec![pulse("off")];
    let on = vec![pulse("on")];
    let expect = [
        &off, &off, &off, // 01-01 .. 01-03
        &on,              // 01-04 Sunday made a workday
        &on, &on, &on, &on, &on, // 01-05 .. 01-09
        &off, &off, // 01-10, 01-11 weekend
    ];
    for (i, want) in expect.iter().enumerate() {
        assert_eq!(&&seen[i], want, "day {}", i + 1);
    }
}

#[test]
fn alarm_with_holiday_filter_and_no_table_logs_and_keeps_rearming() {
    let mut h = Harness::new();
    start(&mut h, vec![alarm("a", periodic(8, 0, 0, json!({"inHoliday": true})))]).unwrap();
    h.take_log();
    assert_eq!(h.engine.timer_count(), 1);
    h.advance(8 * H);
    // The lookup failed (`Holiday setting not synced`): no pulse, an `e` line, and the next
    // day's alarm is armed (official: the exception skipped the re-arm for good).
    h.expect_log(&["|e|g|a|-1|Holiday setting not synced"]);
    assert_eq!(h.engine.timer_count(), 1);
    h.advance(DAY);
    h.expect_log(&["|e|g|a|-1|Holiday setting not synced"]);
    // The table appears: 2026-01-03 is a holiday, the node fires normally again.
    put_holiday(&h);
    h.advance(DAY);
    h.expect_log(&[&pulse("a")]);
    assert_eq!(h.engine.timer_count(), 1);
}

#[test]
fn alarm_survives_a_table_that_lacks_the_year_it_fires_in() {
    // 2027-12-31 23:00 → fires 2028-01-01 00:30, the table only has 2026 and 2027.
    let mut h = Harness::at(T0_MS + (730 * DAY) as i64 - H as i64, UTC8_MS);
    put_holiday(&h);
    start(&mut h, vec![alarm("a", periodic(0, 30, 0, json!({"inHoliday": true})))]).unwrap();
    h.take_log();
    h.advance(H + 30 * MIN);
    h.expect_log(&["|e|g|a|-1|Does not have setting for year 2028"]);
    assert_eq!(h.engine.timer_count(), 1, "re-armed for the next day");
    h.advance(DAY);
    h.expect_log(&["|e|g|a|-1|Does not have setting for year 2028"]);
}

#[test]
fn sunrise_and_sunset_alarms_with_offsets() {
    // Beijing 2026-01-01: sunrise ≈ 07:35:55, sunset ≈ 16:59:50 (NOAA), UTC+8.
    let sun = |is_sunset: bool, offset: i64| {
        json!({"type": "sunset", "latitude": 39.9, "longitude": 116.4, "isSunset": is_sunset, "offset": offset, "filter": {}})
    };
    let mut h = Harness::new();
    start(
        &mut h,
        vec![
            alarm("rise", sun(false, 0)),
            alarm("before", sun(false, -30)),
            alarm("after", sun(false, 30)),
            alarm("set", sun(true, 0)),
        ],
    )
    .unwrap();
    h.take_log();
    let at = |h: &mut Harness, hour: u64, min: u64| {
        let target = (hour * 60 + min) * MIN;
        let now = (h.clock.now_ms() - T0_MS) as u64;
        h.advance(target - now);
        h.log_lines()
    };
    assert!(at(&mut h, 7, 3).is_empty());
    assert_eq!(at(&mut h, 7, 8), vec![pulse("before")], "30 minutes before 07:36");
    assert!(at(&mut h, 7, 34).is_empty());
    assert_eq!(at(&mut h, 7, 38), vec![pulse("rise")]);
    assert!(at(&mut h, 8, 4).is_empty());
    assert_eq!(at(&mut h, 8, 8), vec![pulse("after")], "30 minutes after 07:36");
    assert!(at(&mut h, 16, 57).is_empty());
    assert_eq!(at(&mut h, 17, 2), vec![pulse("set")]);
    // Next day each fires once more.
    h.advance(DAY);
    assert_eq!(h.log_lines().len(), 4);
    assert_eq!(h.engine.timer_count(), 4);
}

#[test]
fn sun_alarm_with_no_sun_event_fails_the_graph_load() {
    let mut h = Harness::new();
    let polar = json!({"type": "sunset", "latitude": 90, "longitude": 0, "isSunset": true, "offset": 0, "filter": {}});
    let e = start(&mut h, vec![alarm("a", polar)]).unwrap_err();
    assert!(e.starts_with("Sunset algorithm error: "), "{e}");
    assert!(!h.engine.has_graph("g"));
}

#[test]
fn alarm_reschedules_on_a_timezone_change() {
    let mut h = Harness::new();
    start(&mut h, vec![alarm("a", periodic(8, 30, 0, json!({})))]).unwrap();
    h.take_log();
    // Move to UTC+9: it is 01:00 local, so 08:30 local is 7.5 h away instead of 8.5 h.
    h.clock.set_offset(UTC8_MS + H as i64);
    assert!(h.engine.check_time_change());
    h.advance(7 * H + 29 * MIN);
    h.expect_log(&[]);
    h.advance(MIN);
    h.expect_log(&[&pulse("a")]);
    // Back to UTC+8 (DST ends): now 07:30 local → next 08:30 is 1 h away.
    h.clock.set_offset(UTC8_MS);
    assert!(h.engine.check_time_change());
    h.advance(H - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("a")]);
}

#[test]
fn alarm_survives_a_wall_clock_step() {
    let mut h = Harness::new();
    start(&mut h, vec![alarm("a", periodic(8, 30, 0, json!({})))]).unwrap();
    h.take_log();
    // NTP jumps the wall clock past the target: the absolute alarm fires on the next poll.
    h.set_wall(T0_MS + (9 * H) as i64);
    h.expect_log(&[&pulse("a")]);
    assert_eq!(h.engine.timer_count(), 1);
}

#[test]
fn deleting_a_graph_cancels_alarms() {
    let mut h = Harness::new();
    start(&mut h, vec![alarm("a", periodic(8, 30, 0, json!({})))]).unwrap();
    h.engine.delete_graph("g");
    assert_eq!(h.engine.timer_count(), 0);
}

// ------------------------------------------------------------------ timeRange

#[test]
fn time_range_emits_around_the_window() {
    let mut h = Harness::new();
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({}))]).unwrap();
    // First load always emits the current level (outside → `false`).
    h.expect_log(&[&rule_on(), &level("t", false)]);
    h.advance(8 * H - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("t", true), &pulse("t")]);
    h.advance(10 * H - 1);
    h.expect_log(&[]);
    // Half-open: at the exact end second the output drops.
    h.advance(1);
    h.expect_log(&[&level("t", false)]);
    h.advance(DAY);
    h.expect_log(&[&level("t", true), &pulse("t"), &level("t", false)]);
    assert_eq!(h.engine.timer_count(), 1);
}

#[test]
fn time_range_loaded_inside_the_window_emits_true_once() {
    let mut h = Harness::at(T0_MS + (9 * H) as i64, UTC8_MS);
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
    h.advance(9 * H);
    h.expect_log(&[&level("t", false)]);
}

#[test]
fn time_range_wraps_past_midnight_when_start_is_after_end() {
    let mut h = Harness::new(); // 00:00, inside 22:00 → 06:00
    start(&mut h, vec![range("t", (22, 0, 0), (6, 0, 0), json!({}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
    h.advance(6 * H);
    h.expect_log(&[&level("t", false)]);
    h.advance(16 * H - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("t", true), &pulse("t")]);
    // Crossing midnight does not toggle anything.
    h.advance(2 * H + 5 * H);
    h.expect_log(&[]);
    h.advance(H);
    h.expect_log(&[&level("t", false)]);
}

#[test]
fn time_range_with_second_resolution_and_end_of_day() {
    // "until 24:00" is written as 23:59:59.
    let mut h = Harness::at(T0_MS + (19 * H) as i64, UTC8_MS);
    start(&mut h, vec![range("t", (19, 0, 0), (23, 59, 59), json!({}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
    h.advance(5 * H - 1000 - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("t", false)]);
    h.advance(19 * H + 1000);
    h.expect_log(&[&level("t", true), &pulse("t")]);
}

#[test]
fn time_range_day_filter_follows_the_boundary_day() {
    // Mon–Fri 08:00–18:00; 2026-01-01 is a Thursday.
    let mut h = Harness::new();
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"day": [1, 2, 3, 4, 5]}))]).unwrap();
    h.take_log();
    h.advance(8 * H);
    h.expect_log(&[&level("t", true), &pulse("t")]);
    h.advance(10 * H);
    h.expect_log(&[&level("t", false)]);
    h.advance(DAY); // Friday
    h.expect_log(&[&level("t", true), &pulse("t"), &level("t", false)]);
    h.advance(DAY * 2); // Saturday and Sunday: nothing
    h.expect_log(&[]);
    h.advance(DAY); // Monday
    h.expect_log(&[&level("t", true), &pulse("t"), &level("t", false)]);
}

#[test]
fn time_range_overnight_with_day_filter_extends_over_the_weekend() {
    // Official quirk: the filter is applied to the day of each boundary timestamp, so a
    // Fri 22:00 start has no Sat/Sun 06:00 end and the level stays up until Mon 06:00.
    let mut h = Harness::new(); // Thu 00:00, inside Wed 22:00 → Thu 06:00
    start(&mut h, vec![range("t", (22, 0, 0), (6, 0, 0), json!({"day": [1, 2, 3, 4, 5]}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
    h.advance(6 * H); // Thu 06:00
    h.expect_log(&[&level("t", false)]);
    h.advance(16 * H); // Thu 22:00
    h.expect_log(&[&level("t", true), &pulse("t")]);
    h.advance(8 * H); // Fri 06:00
    h.expect_log(&[&level("t", false)]);
    h.advance(16 * H); // Fri 22:00
    h.expect_log(&[&level("t", true), &pulse("t")]);
    h.advance(2 * DAY + 8 * H - 1); // up to Mon 05:59:59
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("t", false)]);
}

#[test]
fn time_range_in_holiday_filter() {
    // Holiday-only window 08:00–18:00 over the real table (see the alarm test above).
    let mut h = Harness::new();
    put_holiday(&h);
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"inHoliday": true}))]).unwrap();
    h.take_log();
    h.advance(8 * H);
    h.expect_log(&[&level("t", true), &pulse("t")]);
    h.advance(10 * H);
    h.expect_log(&[&level("t", false)]);
    // 01-02 and 01-03 are holidays too, 01-04 (make-up workday) is not.
    h.advance(3 * DAY);
    let day = [level("t", true), pulse("t"), level("t", false)];
    let two_days: Vec<String> = day.iter().chain(day.iter()).cloned().collect();
    assert_eq!(h.log_lines(), two_days);
    // Mon..Fri silent, Saturday 01-10 is a weekend holiday.
    h.advance(6 * DAY);
    assert_eq!(h.log_lines(), day.to_vec());
}

#[test]
fn time_range_with_holiday_filter_and_no_table_loads_and_retries() {
    // Official: `Holiday setting not synced` thrown from `init` fails the whole graph load.
    let mut h = Harness::new();
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"inHoliday": false}))]).unwrap();
    assert!(h.engine.has_graph("g"));
    // One `e` line, no emission (output stays high-Z), a retry alarm is armed.
    h.expect_log(&[&rule_on(), "|e|g|t|-1|Holiday setting not synced"]);
    assert_eq!(h.engine.timer_count(), 1);
    // Further retries while the table is missing stay quiet.
    h.advance(3 * H);
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 1);
    // The table is synced: the next retry resolves the level (01-01 is a holiday: outside the
    // work-day window) and arms the real boundary, the next work day's 08:00 (01-04).
    put_holiday(&h);
    h.advance(super::HOLIDAY_RETRY_MS as u64);
    h.expect_log(&[&level("t", false)]);
    assert_eq!(h.engine.timer_count(), 1);
    h.advance(3 * DAY + 8 * H);
    let got = h.log_lines();
    assert_eq!(got, vec![level("t", true), pulse("t")]);
}

#[test]
fn time_range_with_a_year_missing_from_the_table_loads_and_logs_once() {
    let mut h = Harness::at(T0_MS + (731 * DAY) as i64, UTC8_MS);
    put_holiday(&h);
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"inHoliday": false}))]).unwrap();
    assert!(h.engine.has_graph("g"));
    h.expect_log(&[&rule_on(), "|e|g|t|-1|Does not have setting for year 2028"]);
    h.advance(2 * DAY);
    h.expect_log(&[]);
    // A timezone change re-evaluates immediately; still unknown, still quiet.
    h.clock.set_offset(0);
    h.engine.check_time_change();
    h.settle();
    h.expect_log(&[]);
}

#[test]
fn time_range_hard_errors_still_fail_the_graph() {
    // An empty weekday list never matches: no boundary within 100 days is a real error.
    let mut h = Harness::new();
    let e = start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"day": []}))]).unwrap_err();
    assert_eq!(e, "Can not find the next start");
    assert!(!h.engine.has_graph("g"));
}

#[test]
fn time_range_always_in_range() {
    // start == end with no filter or all seven days: `true` + pulse at load, no timers, no backup.
    for filter in [json!({}), json!({"day": [0, 1, 2, 3, 4, 5, 6]})] {
        let mut h = Harness::new();
        start_persisted(&mut h, vec![range("t", (8, 0, 0), (8, 0, 0), filter)]);
        h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
        assert_eq!(h.engine.timer_count(), 0);
        h.advance(3 * DAY);
        h.expect_log(&[]);
        assert!(!backup(&mut h).contains_key("g|t|lastInRange"));
        // Startup rewrites the backup from live state (`lastInRange: true`), so no `r` line.
        h.restart();
        h.expect_log(&[&level("t", true), &pulse("t")]);
    }
}

#[test]
fn time_range_equal_bounds_with_a_partial_day_filter_spans_whole_days() {
    // 08:00 → 08:00 on Mon–Fri: up from Mon 08:00 until Fri 08:00... of the last filtered day.
    let mut h = Harness::new(); // Thursday: inside the run that started Monday
    start(&mut h, vec![range("t", (8, 0, 0), (8, 0, 0), json!({"day": [1, 2, 3, 4, 5]}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", true), &pulse("t")]);
    h.advance(DAY + 8 * H); // Fri 08:00: the end of the run (Sat is not a filter day)
    h.expect_log(&[&level("t", false)]);
    h.advance(3 * DAY); // Mon 08:00
    h.expect_log(&[&level("t", true), &pulse("t")]);
}

#[test]
fn time_range_without_a_boundary_in_100_days_fails_the_graph() {
    let mut h = Harness::new();
    let e = start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({"day": []}))]).unwrap_err();
    assert_eq!(e, "Can not find the next start");
    assert!(!h.engine.has_graph("g"));
}

#[test]
fn time_range_backup_decides_whether_a_restart_emits() {
    let mut h = Harness::at(T0_MS + (7 * H) as i64, UTC8_MS);
    start_persisted(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({}))]);
    h.expect_log(&[&rule_on(), &level("t", false)]);
    assert_eq!(backup(&mut h).get("g|t|lastInRange").map(String::as_str), Some("false"));
    // Restart in the same state: restored `false`, still outside → silent, alarm re-armed.
    h.restart();
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 1);
    // Down while the window opened: the restored `false` makes the restart announce `true`.
    h.clock.advance(3 * H);
    h.restart();
    h.expect_log(&[&level("t", true), &pulse("t")]);
    assert_eq!(backup(&mut h).get("g|t|lastInRange").map(String::as_str), Some("true"));
    h.restart();
    h.expect_log(&[]);
    // Down while the window closed.
    h.clock.advance(9 * H);
    h.restart();
    h.expect_log(&[&level("t", false)]);
}

#[test]
fn time_range_ignores_a_non_boolean_backup_and_clears_it_on_delete() {
    let mut h = Harness::at(T0_MS + (9 * H) as i64, UTC8_MS);
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({}))]).unwrap();
    h.take_log();
    h.engine.flush_backups();
    h.engine.delete_graph("g");
    h.engine.flush_backups();
    assert!(!backup(&mut h).contains_key("g|t|lastInRange"));
}

#[test]
fn time_range_recomputes_on_a_timezone_change() {
    let mut h = Harness::at(T0_MS + (7 * H) as i64, UTC8_MS);
    start(&mut h, vec![range("t", (8, 0, 0), (18, 0, 0), json!({}))]).unwrap();
    h.expect_log(&[&rule_on(), &level("t", false)]);
    // UTC+10: local time becomes 09:00, inside the window.
    h.clock.set_offset(UTC8_MS + 2 * H as i64);
    assert!(h.engine.check_time_change());
    h.expect_log(&[&level("t", true), &pulse("t")]);
    // The end alarm is re-armed for 18:00 local (9 h away), not for the old wall time.
    h.advance(9 * H - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("t", false)]);
    // Back to UTC+8 (now 17:00 local... after 9 h at +10 it was 18:00; at +8 it is 16:00): inside again.
    h.clock.set_offset(UTC8_MS);
    assert!(h.engine.check_time_change());
    h.expect_log(&[&level("t", true), &pulse("t")]);
}

// ------------------------------------------------------------------ delay

fn delay(timeout: u64) -> Value {
    node("d", "delay", json!({"timeout": timeout}), json!({"input": null}), out())
}

#[test]
fn delay_restarts_on_every_signal() {
    let mut h = Harness::new();
    start(&mut h, vec![delay(1000)]).unwrap();
    h.take_log();
    h.inject_signal("g", "d", "input");
    h.advance(500);
    h.inject_signal("g", "d", "input");
    h.advance(999);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("d")]);
    h.advance(5000);
    h.expect_log(&[]);
    // Levels are not signals.
    h.inject_level("g", "d", "input", true);
    assert_eq!(h.engine.timer_count(), 0);
    // A later signal arms again; zero timeout fires on the next poll.
    h.inject_signal("g", "d", "input");
    h.advance(1000);
    h.expect_log(&[&pulse("d")]);
}

#[test]
fn delay_zero_timeout_fires_immediately_and_deleting_cancels() {
    let mut h = Harness::new();
    start(&mut h, vec![delay(0)]).unwrap();
    h.take_log();
    h.inject_signal("g", "d", "input");
    h.expect_log(&[&pulse("d")]);
    start(&mut h, vec![delay(1000)]).unwrap();
    h.inject_signal("g", "d", "input");
    assert_eq!(h.engine.timer_count(), 1);
    h.engine.delete_graph("g");
    assert_eq!(h.engine.timer_count(), 0);
}

fn deadline_row(h: &mut Harness, node: &str) -> Option<String> {
    backup(h).get(&format!("g|{node}|deadline")).cloned()
}

#[test]
fn delay_survives_a_restart_with_its_remaining_time() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![delay(1000)]);
    h.take_log();
    h.advance(50);
    h.inject_signal("g", "d", "input");
    let deadline = T0_MS + 1050;
    assert_eq!(deadline_row(&mut h, "d"), Some(deadline.to_string()));
    h.advance(400);
    h.restart();
    h.take_log();
    assert_eq!(h.engine.timer_count(), 1, "re-armed by init");
    h.advance(599);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("d")]);
    // Fired: the row is gone and a second restart arms nothing.
    assert_eq!(deadline_row(&mut h, "d"), None);
    h.restart();
    h.take_log();
    assert_eq!(h.engine.timer_count(), 0);
    h.advance(5000);
    h.expect_log(&[]);
}

#[test]
fn delay_retrigger_moves_the_stored_deadline_and_a_resave_clears_it() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![delay(1000)]);
    h.inject_signal("g", "d", "input");
    h.advance(600);
    h.inject_signal("g", "d", "input");
    assert_eq!(deadline_row(&mut h, "d"), Some((T0_MS + 1600).to_string()));
    h.take_log();
    h.restart();
    h.take_log();
    h.advance(999);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("d")]);
    // Re-saving the graph clears node state like every other backup (spec §10.3).
    h.inject_signal("g", "d", "input");
    assert!(deadline_row(&mut h, "d").is_some());
    start_persisted(&mut h, vec![delay(1000)]);
    assert_eq!(deadline_row(&mut h, "d"), None);
}

#[test]
fn delay_due_during_the_restart_fires_once_within_the_grace_and_is_dropped_after_it() {
    let grace = super::RESTORE_GRACE_MS as u64;
    // Due 1 s into the downtime, back within the grace: fires once, right after startup.
    let mut h = Harness::new();
    start_persisted(&mut h, vec![delay(1000)]);
    h.inject_signal("g", "d", "input");
    h.take_log();
    h.clock.advance(1000 + grace);
    h.restart();
    h.expect_log(&[&pulse("d")]);
    assert_eq!(deadline_row(&mut h, "d"), None);
    h.advance(10_000);
    h.expect_log(&[]);

    // One millisecond past the grace: dropped, nothing fires, the row is cleaned up.
    let mut h = Harness::new();
    start_persisted(&mut h, vec![delay(1000)]);
    h.inject_signal("g", "d", "input");
    h.take_log();
    h.clock.advance(1000 + grace + 1);
    h.restart();
    h.expect_log(&[]);
    assert_eq!(deadline_row(&mut h, "d"), None);
    assert_eq!(h.engine.timer_count(), 0);
}

// ------------------------------------------------------------------ loop

fn looper(interval: u64) -> Value {
    node("p", "loop", json!({"interval": interval}), json!({"start": null, "stop": null}), out())
}

#[test]
fn loop_emits_at_once_then_every_interval_until_stopped() {
    let mut h = Harness::new();
    start(&mut h, vec![looper(1000)]).unwrap();
    h.take_log();
    h.inject_signal("g", "p", "start");
    h.expect_log(&[&pulse("p")]);
    h.advance(999);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("p")]);
    h.advance(2000);
    h.expect_log(&[&pulse("p"), &pulse("p")]);
    // A second `start` while running changes nothing.
    h.inject_signal("g", "p", "start");
    h.expect_log(&[]);
    h.advance(1000);
    h.expect_log(&[&pulse("p")]);
    h.inject_signal("g", "p", "stop");
    h.advance(10_000);
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 0);
    // Stop when idle is harmless; start works again and emits at once.
    h.inject_signal("g", "p", "stop");
    h.inject_signal("g", "p", "start");
    h.expect_log(&[&pulse("p")]);
    // Levels do nothing.
    h.inject_level("g", "p", "stop", true);
    h.advance(1000);
    h.expect_log(&[&pulse("p")]);
}

fn loop_rows(h: &mut Harness) -> (Option<String>, Option<String>) {
    let b = backup(h);
    (b.get("g|p|running").cloned(), b.get("g|p|deadline").cloned())
}

#[test]
fn fast_loop_resumes_after_a_restart_without_an_extra_pulse() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![looper(1000)]);
    h.inject_signal("g", "p", "start");
    h.advance(2500);
    h.take_log();
    // Short intervals persist only the running flag (no write per round).
    assert_eq!(loop_rows(&mut h), (Some("true".into()), None));
    h.restart();
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 1);
    h.advance(999);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("p")]);
    h.advance(2000);
    h.expect_log(&[&pulse("p"), &pulse("p")]);
    // `start` while resumed changes nothing; `stop` ends it for good, also across a restart.
    h.inject_signal("g", "p", "start");
    h.expect_log(&[]);
    h.inject_signal("g", "p", "stop");
    assert_eq!(loop_rows(&mut h), (None, None));
    h.restart();
    h.take_log();
    h.advance(5000);
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 0);
}

#[test]
fn long_loop_keeps_its_phase_across_a_restart() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![looper(10 * MIN)]);
    h.inject_signal("g", "p", "start");
    h.advance(4 * MIN);
    h.take_log();
    assert_eq!(loop_rows(&mut h), (Some("true".into()), Some((T0_MS + 10 * MIN as i64).to_string())));
    h.restart();
    h.expect_log(&[]);
    h.advance(6 * MIN - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("p")]);
    h.advance(10 * MIN);
    h.expect_log(&[&pulse("p")]);
}

#[test]
fn long_loop_round_missed_during_the_restart_gives_one_catch_up_pulse_or_none() {
    let grace = super::RESTORE_GRACE_MS as u64;
    // Next round fell due 1 s into the outage, back within the grace: one pulse, then the cadence.
    let mut h = Harness::new();
    start_persisted(&mut h, vec![looper(10 * MIN)]);
    h.inject_signal("g", "p", "start");
    h.take_log();
    h.clock.advance(10 * MIN + grace);
    h.restart();
    h.expect_log(&[&pulse("p")]);
    h.advance(10 * MIN - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("p")]);

    // Missed by more than the grace: no pulse, the loop keeps running on a fresh interval.
    let mut h = Harness::new();
    start_persisted(&mut h, vec![looper(10 * MIN)]);
    h.inject_signal("g", "p", "start");
    h.take_log();
    h.clock.advance(10 * MIN + grace + 1);
    h.restart();
    h.expect_log(&[]);
    h.advance(10 * MIN - 1);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&pulse("p")]);
}

// ------------------------------------------------------------------ eventSequence

fn seq(timeout: u64) -> Value {
    node("e", "eventSequence", json!({"timeout": timeout}), json!({"input1": null, "input2": null}), out())
}

#[test]
fn event_sequence_needs_input2_within_the_timeout() {
    let mut h = Harness::new();
    start(&mut h, vec![seq(1000)]).unwrap();
    h.take_log();
    // input2 alone does nothing.
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
    // input1 then input2 in time.
    h.inject_signal("g", "e", "input1");
    h.advance(999);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[&pulse("e")]);
    // Disarmed: a second input2 is ignored.
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 0);
    // Too late.
    h.inject_signal("g", "e", "input1");
    h.advance(1000);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
    // A repeated input1 restarts the window.
    h.inject_signal("g", "e", "input1");
    h.advance(800);
    h.inject_signal("g", "e", "input1");
    h.advance(800);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[&pulse("e")]);
    // Levels do not count.
    h.inject_level("g", "e", "input1", true);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
}

#[test]
fn event_sequence_window_survives_a_restart_for_its_remaining_time() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![seq(1000)]);
    h.inject_signal("g", "e", "input1");
    h.advance(300);
    assert_eq!(deadline_row(&mut h, "e"), Some((T0_MS + 1000).to_string()));
    h.take_log();
    h.restart();
    h.take_log();
    h.advance(600);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[&pulse("e")]);
    assert_eq!(deadline_row(&mut h, "e"), None, "completing the sequence clears the row");
    // Window still open after the restart, but it runs out.
    h.inject_signal("g", "e", "input1");
    h.restart();
    h.take_log();
    h.advance(1000);
    assert_eq!(deadline_row(&mut h, "e"), None, "expiry clears the row");
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
}

#[test]
fn event_sequence_window_that_closed_during_the_restart_is_gone() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![seq(1000)]);
    h.inject_signal("g", "e", "input1");
    h.take_log();
    h.clock.advance(1500);
    h.restart();
    h.take_log();
    assert_eq!(deadline_row(&mut h, "e"), None);
    h.inject_signal("g", "e", "input2");
    h.expect_log(&[]);
}

// ------------------------------------------------------------------ statusLast

fn status(timeout: u64) -> Value {
    node("s", "statusLast", json!({"timeout": timeout}), json!({"input": null}), out())
}

fn highz(h: &mut Harness, port: &str) {
    h.engine.set_state("g", "s", port, Val::HighZ, 0);
    h.settle();
}

#[test]
fn status_last_emits_true_after_the_hold_time() {
    let mut h = Harness::new();
    start(&mut h, vec![status(1000)]).unwrap();
    h.take_log();
    h.inject_level("g", "s", "input", true);
    h.advance(999);
    h.expect_log(&[]);
    // Repeated `true` does not restart the timer.
    h.inject_level("g", "s", "input", true);
    h.advance(1);
    h.expect_log(&[&level("s", true), &pulse("s")]);
    // The timer handle survives expiry: another `true` fires nothing...
    h.inject_level("g", "s", "input", true);
    h.advance(5000);
    h.expect_log(&[]);
    // ...until a non-true update resets it.
    h.inject_level("g", "s", "input", false);
    h.expect_log(&[&level("s", false)]);
    h.inject_level("g", "s", "input", true);
    h.advance(1000);
    h.expect_log(&[&level("s", true), &pulse("s")]);
}

#[test]
fn status_last_emits_false_only_when_the_output_changes() {
    let mut h = Harness::new();
    start(&mut h, vec![status(1000)]).unwrap();
    h.take_log();
    // The output starts high-Z: the first non-true update is a change, repeats are not
    // (official emitted `false` every time). High-Z counts as non-true as well.
    h.inject_level("g", "s", "input", false);
    h.inject_level("g", "s", "input", false);
    h.expect_log(&[&level("s", false)]);
    highz(&mut h, "input");
    h.expect_log(&[]);
    // A non-true update that cancels a hold changes nothing while the output is already false.
    h.inject_level("g", "s", "input", true);
    h.advance(500);
    h.inject_level("g", "s", "input", false);
    h.expect_log(&[]);
    h.advance(5000);
    h.expect_log(&[]);
    assert_eq!(h.engine.timer_count(), 0);
    // After the output went true, the next non-true update is a real change.
    h.inject_level("g", "s", "input", true);
    h.advance(1000);
    h.expect_log(&[&level("s", true), &pulse("s")]);
    highz(&mut h, "input");
    h.expect_log(&[&level("s", false)]);
    h.inject_level("g", "s", "input", false);
    h.expect_log(&[]);
    // Signals are ignored.
    h.inject_signal("g", "s", "input");
    h.expect_log(&[]);
}

#[test]
fn status_last_hold_survives_a_restart() {
    let mut h = Harness::new();
    start_persisted(&mut h, vec![status(1000)]);
    h.inject_level("g", "s", "input", true);
    h.advance(400);
    assert_eq!(deadline_row(&mut h, "s"), Some((T0_MS + 1000).to_string()));
    h.take_log();
    h.restart();
    h.take_log();
    // The upstream node re-reports `true` after startup: the running hold is not restarted.
    h.inject_level("g", "s", "input", true);
    h.advance(599);
    h.expect_log(&[]);
    h.advance(1);
    h.expect_log(&[&level("s", true), &pulse("s")]);
    assert_eq!(deadline_row(&mut h, "s"), None);
    // A non-true update after the restart cancels a restored hold.
    let mut h = Harness::new();
    start_persisted(&mut h, vec![status(1000)]);
    h.inject_level("g", "s", "input", true);
    h.take_log();
    h.restart();
    h.take_log();
    h.inject_level("g", "s", "input", false);
    h.expect_log(&[&level("s", false)]);
    assert_eq!(deadline_row(&mut h, "s"), None);
    h.advance(5000);
    h.expect_log(&[]);
}

#[test]
fn status_last_hold_due_during_the_restart_fires_within_the_grace_only() {
    let grace = super::RESTORE_GRACE_MS as u64;
    let mut h = Harness::new();
    start_persisted(&mut h, vec![status(1000)]);
    h.inject_level("g", "s", "input", true);
    h.take_log();
    h.clock.advance(1000 + grace);
    h.restart();
    h.expect_log(&[&level("s", true), &pulse("s")]);
    assert_eq!(deadline_row(&mut h, "s"), None);

    let mut h = Harness::new();
    start_persisted(&mut h, vec![status(1000)]);
    h.inject_level("g", "s", "input", true);
    h.take_log();
    h.clock.advance(1000 + grace + 1);
    h.restart();
    h.expect_log(&[]);
    assert_eq!(deadline_row(&mut h, "s"), None);
    // The hold was forgotten: a new `true` starts a fresh one.
    h.inject_level("g", "s", "input", true);
    h.advance(1000);
    h.expect_log(&[&level("s", true), &pulse("s")]);
}
