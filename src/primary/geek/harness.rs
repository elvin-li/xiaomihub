//! Test harness for engine and node tests (compiled only for tests).
//!
//! One [`Harness`] owns an in-memory clock ([`FixedClock`], UTC+8 by default), a mock device
//! executor ([`MockDeviceIo`]), an in-memory hot store ([`MemKv`]), a temporary storage
//! directory and an [`Engine`] wired to all of them. Device requests are resolved
//! synchronously by [`Harness::settle`], timers by [`Harness::advance`].
//!
//! ```ignore
//! let mut h = Harness::new();
//! h.add_graph("g1", vec![node_json]).unwrap();   // validates, constructs, runs init
//! h.inject_signal("g1", "n1", "input");          // setState(port, null)
//! h.advance(1_500);                              // runs timers that fall due
//! h.expect_log(&["|l|g1|n1.output|n2.input|null"]); // lines without the `3|<ms>` prefix
//! ```

use super::clock::{Clock, FixedClock};
use super::device::MockDeviceIo;
use super::engine::{Engine, EngineParts};
use super::hotkv::{HotKv, MemKv};
use super::logger::RuleLogger;
use super::signal::Val;
use super::storage::Storage;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 2026-01-01 00:00:00 UTC+8 (a Thursday) in epoch milliseconds.
pub const T0_MS: i64 = 1_767_196_800_000;
/// UTC+8 in milliseconds.
pub const UTC8_MS: i64 = 8 * 3_600_000;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Engine plus fakes.
pub struct Harness {
    /// The engine under test.
    pub engine: Engine,
    /// Test clock.
    pub clock: Arc<FixedClock>,
    /// Mock device backend.
    pub dev: Arc<MockDeviceIo>,
    /// In-memory hot store (variables, backups).
    pub kv: Arc<MemKv>,
    /// Temporary data directory (removed on drop).
    pub dir: PathBuf,
}

impl Harness {
    /// Fresh harness; the clock starts at [`T0_MS`], offset UTC+8.
    pub fn new() -> Self {
        Self::at(T0_MS, UTC8_MS)
    }

    /// Fresh harness with an explicit start time and UTC offset.
    pub fn at(now_ms: i64, offset_ms: i64) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("geek-harness-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let clock = FixedClock::new(now_ms, offset_ms);
        let kv = MemKv::shared();
        let dev = MockDeviceIo::shared();
        let engine = Self::build_engine(&dir, &clock, &kv);
        Self { engine, clock, dev, kv, dir }
    }

    fn build_engine(dir: &std::path::Path, clock: &Arc<FixedClock>, kv: &Arc<MemKv>) -> Engine {
        let mut logger = RuleLogger::open(&dir.join("log"));
        logger.enable_capture();
        Engine::new(EngineParts {
            clock: Arc::clone(clock) as Arc<dyn Clock>,
            storage: Storage::new(dir.join("autoLocal")),
            kv: Some(Arc::clone(kv) as Arc<dyn HotKv>),
            logger,
        })
    }

    /// Simulate a service restart: flush backups, drop the engine, build a new one over the
    /// same storage and hot store, and run the official startup sequence.
    pub fn restart(&mut self) {
        self.engine.flush_backups();
        self.engine = Self::build_engine(&self.dir, &self.clock, &self.kv);
        self.engine.startup("");
        self.settle();
    }

    /// Build a graph content `{id, nodes}` and add it as the API does (no backup).
    pub fn add_graph(&mut self, id: &str, nodes: Vec<Value>) -> Result<(), String> {
        let r = self.engine.add_graph(&json!({"id": id, "nodes": nodes}), None);
        self.settle();
        r
    }

    /// `setState(port, null)` on a node.
    pub fn inject_signal(&mut self, graph: &str, node: &str, port: &str) {
        self.engine.set_state(graph, node, port, Val::SIGNAL, 0);
        self.settle();
    }

    /// `setState(port, true|false)` on a node.
    pub fn inject_level(&mut self, graph: &str, node: &str, port: &str, level: bool) {
        self.engine.set_state(graph, node, port, Val::bool(level), 0);
        self.settle();
    }

    /// `Graph.inject(graph, node, value)`: a device or variable value reaching `extraStates.value`.
    pub fn inject_value(&mut self, graph: &str, node: &str, value: Value) {
        self.engine.inject(graph, node, Val::J(value));
        self.settle();
    }

    /// Feed an appMsg notification payload.
    pub fn notify(&mut self, payload: Value) -> bool {
        let r = self.engine.on_device_notification(&payload);
        self.settle();
        r
    }

    /// Run everything that is due right now: zero-delay timers and mock device replies.
    pub fn settle(&mut self) {
        for _ in 0..10_000 {
            let mut progress = self.engine.fire_due() > 0;
            for req in self.engine.take_device_requests() {
                progress = true;
                let r = self.dev.resolve(&req.op);
                self.engine.complete_device(&req, r);
            }
            if !progress {
                return;
            }
        }
        panic!("settle() did not converge");
    }

    /// Advance time by `ms`, firing timers at their due instants (in order).
    pub fn advance(&mut self, ms: u64) {
        let mut left = ms;
        loop {
            self.settle();
            let step = match self.engine.next_timer_ms() {
                Some(d) if d <= left => d,
                _ => left,
            };
            if step == 0 && left == 0 {
                return;
            }
            self.clock.advance(step);
            left -= step;
            if left == 0 {
                self.settle();
                return;
            }
        }
    }

    /// Jump the wall clock only (NTP step), leaving monotonic time alone.
    pub fn set_wall(&mut self, now_ms: i64) {
        self.clock.set_wall(now_ms);
        self.settle();
    }

    /// Captured log lines since the last call (raw, with the `3|<ms>` prefix).
    pub fn take_log(&mut self) -> Vec<String> {
        self.engine.logger_mut().take_captured()
    }

    /// Captured log lines with the `3|<ms>` prefix removed (each starts with `|`).
    pub fn log_lines(&mut self) -> Vec<String> {
        self.take_log()
            .into_iter()
            .map(|l| {
                let mut it = l.splitn(3, '|');
                let _ = (it.next(), it.next());
                format!("|{}", it.next().unwrap_or(""))
            })
            .collect()
    }

    /// Assert that the captured lines (prefix removed) equal `expected`, then clear them.
    #[track_caller]
    pub fn expect_log(&mut self, expected: &[&str]) {
        let got = self.log_lines();
        assert_eq!(got, expected.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "log lines");
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Node JSON in the UI's shape (`cfg.version` 1).
pub fn node(id: &str, ty: &str, props: Value, inputs: Value, outputs: Value) -> Value {
    json!({"id": id, "type": ty, "props": props, "inputs": inputs, "outputs": outputs, "cfg": {"version": 1}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advance_fires_in_order_and_logs_prefix() {
        let mut h = Harness::new();
        h.add_graph("g", vec![node("n", "nop", json!({}), json!({}), json!({}))]).unwrap();
        let raw = h.take_log();
        assert_eq!(raw.len(), 1);
        assert!(raw[0].starts_with(&format!("3|{T0_MS}|r|g|")), "{raw:?}");
        h.advance(5);
        assert_eq!(h.clock.now_ms(), T0_MS + 5);
    }
}
