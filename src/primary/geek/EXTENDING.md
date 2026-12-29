# Implementing a geek node

The node types listed under "Stubs" at the end of this file are registered, pass the common
`NodeBase` validation and do nothing. Each lane replaces one family. Everything you need to
change is in `nodes/<family>.rs`; the registry (`nodes/mod.rs`) already points at the
`check_<type>` / `create_<type>` function pair of every type, so **do not touch the registry**
when you keep those names.

Behaviour source of truth: `ENGINE_SPEC.md` §3 (signals), §4.x (the node), §5 (services),
§10 (quirks: the ones listed under "Fixed official bugs" below are deliberately NOT copied). Reimplement behaviour, error strings and log formats in your own code;
never copy code from the raw pseudo-JS in `re/js/` (read-only detail checks).

## 1. The three pieces of a node

```rust
// nodes/<family>.rs
pub fn check_delay(t: &Value) -> Result<(), String>;            // subclass checkParams
pub fn create_delay(base: NodeBase) -> Result<Box<dyn Node>, String>;
impl Node for Delay { ... }                                      // behaviour
```

1. **`check_<type>(t)`** is the static `checkParams`. It runs after `NodeBase::checkParams`
   (`check_base`: id/type/props/inputs/outputs/cfg, already done for you). Order matters because
   the first failing check names the error:
   `check_type(t, "delay")?` (`"Wrong type"`) first, then props, inputs, outputs, exactly as the
   spec lists them. Return the official message verbatim (typos included, e.g. `Invlaid trigger`).
   Helpers: `checks::{need_input, need_output, need_prop, prop_is_int, input_n_name_ok}`,
   `node::{has_key, js_entries}`, `js::{is_integer, is_number, to_js_string}`.
   Types without their own check (official `nop`, `delay`) use `|_| Ok(())`.
2. **`create_<type>(base)`** builds the node from a validated `NodeBase`. Declare port types
   here with `base.with_input_types(&[("input", PortKind::Signal), ("condition", PortKind::TriState)])`:
   they decide which emissions get an `l` log line (spec §3.3, §7). Nodes with injected device or
   variable values also call `base.declare_extra_state("value")`.
3. **`impl Node`**: override only what the type needs (all methods have official defaults).

## 2. `Node` callbacks

| method | when | notes |
|---|---|---|
| `attach(ctx)` | construction, every node, before backups | `ctx.subscribe(param_id)` goes here (official constructor) |
| `load_backup(Option<&Map>)` | after all nodes exist, before any `init` | restore from the node's backup keys; validate types like the spec says |
| `init(ctx)` | array order, after all backups loaded | `Err` aborts the whole graph; emissions here reach nodes whose `init` has not run yet |
| `eval_state(port, is_signal, ctx)` | `setState` after the value was stored | `is_signal == true` means the wire value was `null`; `Err` becomes an `e` log line |
| `on_timer(key, ctx)` | a timer you armed fired | `Err` is only traced (no `e` line); call `ctx.log_error` yourself when the spec says so |
| `on_device_result(token, result, ctx)` | async device op finished | `Err` becomes an `e` line with `err.code` |
| `on_time_change(ctx)` | UTC offset changed while a wall alarm is pending | alarm nodes re-schedule |
| `generate_backup()` | startup `Backup.replace`, full state | same keys as `change_backup` uses |
| `clear_backup(ctx)` / `on_delete(ctx)` | graph deleted or replaced | default `on_delete` calls `clear_backup`; the engine cancels timers and listeners itself |
| `is_valid_input_type(port, kind)` | each emission into this node | only override for signalOr/logicOr/logicAnd-style rules |

## 3. What a node can do: `NodeCtx`

A node never touches other nodes, files or devices. Every side effect is requested through the
context and applied by the engine **in the order requested** right after the callback returns.

| call | effect |
|---|---|
| `emit(value, "output2")`, `emit_signal()`, `emit_signal_on(name)`, `emit_level(Tri)` | deliver to targets of that output, array order, depth-first. `""` = default output (`output`, else first key). `emit_level(v)` = `emit(v)` then also `emit()` when `v` is true (spec §3.1 convention) |
| `log_info(s)` / `log_error(NodeError)` | `i` / `e` log lines (`info` is the exact official string, e.g. `JSON.stringify` output: use `js::json_stringify`) |
| `change_backup(key, v)`, `delete_backup(key)`, `backup_tri(key, Tri)` | persisted node state (`graph\|node\|key`), batched 1 s |
| `set_timeout(key, ms)` | relative timer (`os.setTimeout`); same `key` re-arms |
| `set_alarm(key, wall_ms)` | absolute wall-clock alarm; past time fires on the next poll |
| `cancel_timer(key)` | no-op when not armed |
| `device_op(token, DeviceOp::{SetProperty,Action,GetProperty})` | async; the reply arrives in `on_device_result(token, ..)`. Everything the node emits after the `await` belongs there |
| `subscribe(param_id)` | `node::property_param_id(did, siid, piid)` / `event_param_id(did, siid, eiid)` / `vardb::signature(scope, id)`; updates arrive as `setState("value", v)` |
| `var_get / var_type / var_set` | immediate `VarDB` access; `var_set` notifies variable listeners after your callback |
| `now_ms()`, `clock()` | wall time; `clock().local_ms(t)` / `utc_offset_ms(t)` for local-time math |

Node-local timer keys are plain `u32`s you choose (one per logical timer). Emitting then
mutating state is **not** the same as the official order: emissions run after your callback, so
update `self` first, then emit.

## 4. State, ports and values

* `self.base.inputs`: live input values (`None` = high-Z/undefined). `self.base.input_tri(port)`
  gives a `Tri`. `self.base.prop("n")` reads props. `self.base.extra("value")` is the injected
  device/variable value (set before `eval_state("value", ..)` runs).
* Numbers: use `js::to_number`, `js::num(f64)` (integral values print without `.0`) and
  `js::number_to_string`, so log lines match JavaScript byte for byte.
* Compare rule for device/variable nodes: `signal::compare_value(&props, Some(&value))`,
  `signal::normalize_boolean` for `dtype: "boolean"`.
* `serde_json` here has no `preserve_order`: object keys are sorted. Never rely on JSON key
  order; the engine resolves the default output as `output`, then the first key.

## 5. Tests

Use the harness (`harness.rs`, test builds only). Pattern (see `nodes/behaviour.rs`):

```rust
let mut h = Harness::new();                       // FixedClock UTC+8 at 2026-01-01 00:00, MockDeviceIo, MemKv, temp dir
h.add_graph("g", vec![node("d", "delay", json!({"timeout": 1500}), json!({"input": null}),
                           json!({"output": ["s.input1"]})), sink])?;
h.inject_signal("g", "d", "input");               // setState(port, null); also inject_level / inject_value / notify(payload)
h.advance(1500);                                  // runs timers in due order, resolves mock device ops
h.expect_log(&["|l|g|d.output|s.input1|null"]);   // lines with the `3|<ms>` prefix removed
h.dev.set_prop("did", 2, 1, json!(21.5));         // mock device state; h.dev.fail_device("did", Some(err)); h.dev.take_calls()
h.clock.set_wall(..); h.clock.set_offset(..);     // NTP step / timezone change; then h.engine.check_time_change()
h.restart();                                      // new engine over the same files and backups, runs the startup sequence
```

For every node write: one test per validation message, one per behaviour note in the spec
(including the §10 notes), and one restart test for each backup key. Keep tests small and
single-threaded friendly (the crate runs with `--test-threads=2`).

## 6. Services still missing (add them in the lane that needs them)

| need | spec | suggested file |
|---|---|---|
| holiday table: done (`holiday.rs`, read-only, reached through `NodeCtx::is_in_holiday`; `testdata/holiday_settings.jsonz` is a real copy) | §5.5 | `holiday.rs` |
| sunrise/sunset: done (`sun.rs`) | §5.6 | `sun.rs` |
| `Calculator.eval` for `varSetNumber` | §5.7 | `calculator.rs` |
| telemetry counters (`stats` on `Engine` only counts errors/links) | §5.9 | later |

Expose a service to nodes through `NodeCtx` (add a method plus the field in `NodeCtx::new` and
`Engine::call_node`), not through globals.

## 7. Stubs (all pass `NodeBase` checks only and do nothing)

| file | types | spec |
|---|---|---|
| `nodes/device.rs` | deviceInput, deviceOutput, deviceGet, deviceInputSetVar, deviceGetSetVar | §4.1–§4.3, §4.21, §4.22 |
| `nodes/var.rs` | varChange, varGet, varSetNumber, varSetString | §4.23–§4.26 |

Hints: `deviceInput` / `varChange` are edge-triggered on the compare result (`lastState`,
backup only for booleans); `delay`, `loop`, `eventSequence` and `statusLast` persist an absolute
`deadline` backup (see `nodes/time.rs`), `condition`'s timer is 0 ms and needs none;
`alarmClock` / `timeRange` use `set_alarm` plus `on_time_change`; device nodes subscribe in
`attach` and read the value from `eval_state("value", ..)`; `deviceOutput` always ends with
`emit()` after the device reply, success or failure. Implemented examples to copy from:
`nodes/logic.rs` (levels, backups, zero-delay timer), `nodes/flow.rs` (counters, restore).

## 8. Fixed official bugs (not copied)

The official engine's mistakes are fixed where the UI and the file formats stay compatible
(spec §10 numbering). Wire formats, file formats, API result shapes and the error strings of
real validation are unchanged.

| §10 | official | here |
|---|---|---|
| 1 | `setGraph` writes files, then constructs; an `init` failure stays on disk | an enabled graph is constructed on a throw-away engine first (`Engine::validate_graph`); failure rejects the call, nothing is written. `changeGraphConfig` enabling a graph does the same before storing the config |
| 4 | `/` etc. in ids accepted by `setGraph` | rejected (`Invalid id`) |
| 5 | `deviceOutput` ignores `min/max/step` | a `dtype: "number"` variable value is clamped to `[min, max]` and rounded to `min + k*step` when `min < max` and `step > 0` |
| 6 | `alarmClock` dies on a holiday lookup error; `timeRange` fails the graph load | alarm: `e` line, firing skipped, re-armed. timeRange: one `e` line, no emission, retry every 10 min and on timezone change |
| 7 | `varChange` full backup writes `lastStatus`, loads `lastState` | one key, `lastState` (`lastStatus` still read as a fallback) |
| 8 | `statusLast` emits `false` on every non-`true` update | only when the output changes |
| 9 | `counter` counts past `n` forever | saturates at `n` (same outputs, no growth, no backup write) |
| 10 | timers of `delay`/`loop`/`eventSequence`/`statusLast` lost on restart | `deadline` backups, see the module docs of `nodes/time.rs` |
| 11 | `getLog` reads whole files | reads at most `LOG_READ_MAX` bytes (newest lines when larger) |
| – | `deviceInput` event without `arguments` throws | fires on every event |
| – | `loop` accepts `interval <= 0` | `Invalid interval` |
| – | `varSetNumber` of `1/0` stored `Infinity` (persisted as `null`) | `e` line `Math error` |
| – | `createVar` accepts a string longer than the 512 limit its setter enforces | `String too long (>512)` |

Still copied on purpose: re-saving a graph clears all node state (§10.3), `changeGraphConfig`
replaces the stored cfg wholesale (§10.2), `counter`'s `zero` always emits `false`.
